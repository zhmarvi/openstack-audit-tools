#!/usr/bin/env python3
"""Read-only audit of Nova instances against Glance images.

Checks (select with --check, default: missing and unused):

  missing  Instances whose Glance image is gone or unusable (not found,
           deleted, pending_delete, killed, deactivated).  These break
           rebuild, evacuate, and some resize/cold-migrate paths.  Use
           remediation/fix_backing_image.py to restore them.
  unused   Active images that no instance references (INFO).
  zombie   Image data still present in a store although the image is
           deleted or has no Glance record.  Stores: file (local, NFS),
           rbd (Ceph), s3 (Ceph RGW, AWS), swift.

Volume-backed instances have no image reference and are counted separately.

Genestack with Rook Ceph: pass the rbd command through the toolbox, e.g.
  --rbd-command "kubectl -n rook-ceph exec deploy/rook-ceph-tools -- rbd"

Ported from ops-scripts image_check.py (script-updates branch).
Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import UUID_PATTERN, UUID_RE, AuditError, add_finding, normalize, parse_time  # noqa: E402

TOOL = "glance_image_audit"
SEGMENT_RE = re.compile(rf"^({UUID_PATTERN})(-\d+)?$", re.IGNORECASE)
BAD_IMAGE_STATUSES = {"deleted", "pending_delete", "deactivated", "killed"}
ZOMBIE_STATUSES = {"deleted", "pending_delete"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--check", action="append", choices=("missing", "unused", "zombie"), help="check to run (repeatable; default: missing, unused)")
    parser.add_argument("--store", action="append", default=[], choices=("file", "rbd", "s3", "swift"), help="store to scan for the zombie check (repeatable)")
    parser.add_argument("--file-path", action="append", default=[], help="filesystem_store_datadir to scan (repeatable)")
    parser.add_argument("--rbd-pool", help="Ceph pool used by Glance")
    parser.add_argument("--rbd-id", help='cephx user id (without "client.")')
    parser.add_argument("--rbd-conf", help="ceph.conf path")
    parser.add_argument("--rbd-keyring", help="keyring path")
    parser.add_argument("--rbd-command", default="rbd", help='rbd command, e.g. "kubectl -n rook-ceph exec deploy/rook-ceph-tools -- rbd"')
    parser.add_argument("--s3-bucket", help="bucket used by Glance")
    parser.add_argument("--s3-endpoint", help="S3 endpoint URL (e.g. Ceph RGW)")
    parser.add_argument("--swift-container", action="append", default=[], help="Swift container used by Glance (repeatable; default: glance)")
    parser.add_argument("--swift-cloud", help="clouds.yaml entry for the account that owns the Glance Swift store (default: --os-cloud)")
    parser.add_argument("--min-age-hours", type=float, default=24.0, help="ignore store objects newer than this (default: 24)")
    parser.add_argument("--own-project", action="store_true", help="only list servers of the authenticated project (non-admin users)")
    common.add_output_args(parser)
    return parser


def _server_image_id(server: dict[str, Any]) -> str:
    image = server.get("image")
    if isinstance(image, dict):
        return normalize(image.get("id")) or ""
    if isinstance(image, str):
        return normalize(image) or ""
    return ""


def _lookup_factory(conn: Any, known: dict[str, dict[str, Any]]) -> Callable[[str], dict[str, Any] | None]:
    cache: dict[str, dict[str, Any] | None] = {}

    def lookup(image_id: str) -> dict[str, Any] | None:
        if image_id in known:
            return known[image_id]
        if image_id not in cache:
            from openstack import exceptions

            try:
                image = conn.image.get_image(image_id)
                cache[image_id] = {"name": image.name, "status": image.status, "owner": image.owner}
            except exceptions.NotFoundException:
                cache[image_id] = None
            except exceptions.SDKException as error:
                # Unknown is not the same as missing; never report it as missing.
                raise AuditError(f"cannot look up image {image_id}: {common.sanitize_error(error)}") from error
        return cache[image_id]

    return lookup


# ---------------------------------------------------------------- stores


def _list_file_store(path: str, min_age_hours: float) -> set[str]:
    """Image files directly in filesystem_store_datadir (no recursion, so
    Glance's os_glance_* staging directories are skipped)."""

    if not os.path.isdir(path):
        raise AuditError(f"file store path not found: {path}")
    cutoff = time.time() - min_age_hours * 3600
    found = set()
    with os.scandir(path) as entries:
        for entry in entries:
            if entry.is_file(follow_symlinks=False) and UUID_RE.match(entry.name) and entry.stat(follow_symlinks=False).st_mtime <= cutoff:
                found.add(entry.name.lower())
    return found


def _list_rbd_store(args: argparse.Namespace) -> set[str]:
    command = shlex.split(args.rbd_command)
    if args.rbd_conf:
        command += ["--conf", args.rbd_conf]
    if args.rbd_id:
        command += ["--id", args.rbd_id]
    if args.rbd_keyring:
        command += ["--keyring", args.rbd_keyring]
    command += ["-p", args.rbd_pool, "ls", "--format", "json"]
    try:
        output = subprocess.run(command, check=True, capture_output=True, text=True, timeout=600).stdout
    except FileNotFoundError as error:
        raise AuditError(f"{command[0]} not found") from error
    except subprocess.CalledProcessError as error:
        raise AuditError(f"rbd ls failed: {error.stderr.strip()[:300]}") from error
    except subprocess.TimeoutExpired as error:
        raise AuditError("rbd ls timed out") from error
    try:
        names = json.loads(output)
    except ValueError as error:
        raise AuditError("unexpected rbd output") from error
    return {name.lower() for name in names if UUID_RE.match(name)}


def _list_s3_store(bucket: str, endpoint: str | None, min_age_hours: float) -> set[str]:
    try:
        import boto3
    except ImportError as error:
        raise AuditError("boto3 is required for --store s3") from error
    client = boto3.client("s3", endpoint_url=endpoint)
    cutoff = time.time() - min_age_hours * 3600
    found = set()
    try:
        for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for item in page.get("Contents", []):
                match = SEGMENT_RE.match(item["Key"])
                if match and item["LastModified"].timestamp() <= cutoff:
                    found.add(match.group(1).lower())
    except Exception as error:
        raise AuditError(f"s3 listing failed: {common.sanitize_error(error)}") from error
    return found


def _list_swift_store(conn: Any, container: str, min_age_hours: float) -> set[str]:
    """Glance's Swift store names objects <image_id> (or <image_id>-NNNNN
    segments for large images)."""

    cutoff = time.time() - min_age_hours * 3600
    found = set()
    try:
        for item in conn.object_store.objects(container):
            name = getattr(item, "name", None) or item.get("name")
            match = SEGMENT_RE.match(name or "")
            if not match:
                continue
            modified = parse_time(getattr(item, "last_modified_at", None) or getattr(item, "last_modified", None))
            if modified is not None and modified.timestamp() > cutoff:
                continue
            found.add(match.group(1).lower())
    except Exception as error:
        raise AuditError(f"swift listing of {container} failed: {common.sanitize_error(error)}") from error
    return found


def _stored_ids(args: argparse.Namespace) -> dict[str, set[str]]:
    stored: dict[str, set[str]] = {}
    for store in args.store:
        if store == "file":
            if not args.file_path:
                raise AuditError("--store file needs at least one --file-path")
            for path in args.file_path:
                stored[f"file:{path}"] = _list_file_store(path, args.min_age_hours)
        elif store == "rbd":
            if not args.rbd_pool:
                raise AuditError("--store rbd needs --rbd-pool")
            stored[f"rbd:{args.rbd_pool}"] = _list_rbd_store(args)
        elif store == "s3":
            if not args.s3_bucket:
                raise AuditError("--store s3 needs --s3-bucket")
            stored[f"s3:{args.s3_bucket}"] = _list_s3_store(args.s3_bucket, args.s3_endpoint, args.min_age_hours)
        elif store == "swift":
            swift_conn = osclient.connect(args.swift_cloud or args.os_cloud)
            for container in args.swift_container or ["glance"]:
                stored[f"swift:{container}"] = _list_swift_store(swift_conn, container, args.min_age_hours)
    return stored


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    checks = set(args.check or ["missing", "unused"])
    if "zombie" in checks and not args.store:
        raise AuditError("the zombie check needs at least one --store")
    conn = osclient.connect(args.os_cloud)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud, "checks": sorted(checks), "stores": args.store})

    log.info("listing servers and images")
    servers = osclient.collect(None, "servers", lambda: conn.compute.servers(details=True, all_projects=not args.own_project), required=True) or []
    images = {
        normalize(item["id"]): {"name": item.get("name"), "status": item.get("status"), "owner": item.get("owner") or item.get("owner_id")}
        for item in osclient.collect(None, "images", lambda: conn.image.images(), required=True) or []
    }
    lookup = _lookup_factory(conn, images)
    report["summary"].update({"servers": len(servers), "images": len(images)})

    if "missing" in checks:
        volume_backed = 0
        for server in servers:
            image_id = _server_image_id(server)
            if not image_id:
                volume_backed += 1
                continue
            info = lookup(image_id)
            if info is not None and (normalize(info.get("status")) or "") not in BAD_IMAGE_STATUSES:
                continue
            reason = "image not found" if info is None else f"image status {info.get('status')}"
            severity = "WARN" if info is not None and normalize(info.get("status")) == "deactivated" else "ERROR"
            add_finding(report, severity, "INSTANCE_IMAGE_MISSING", f"Instance image is unusable: {reason}", resource_type="server", resource_id=server.get("id"), name=server.get("name"), project_id=server.get("project_id"), host=server.get("compute_host"), image_id=image_id)
        report["summary"]["volume_backed_servers"] = volume_backed

    if "unused" in checks:
        used = {_server_image_id(server) for server in servers}
        for image_id, info in sorted(images.items()):
            if info.get("status") == "active" and image_id not in used:
                add_finding(report, "INFO", "IMAGE_UNUSED", "Active image is not referenced by any instance", resource_type="image", resource_id=image_id, name=info.get("name"), owner=info.get("owner"))

    if "zombie" in checks:
        log.info("listing store contents")
        for label, ids in sorted(_stored_ids(args).items()):
            report["summary"][f"objects_{label}"] = len(ids)
            for image_id in sorted(ids):
                info = lookup(image_id)
                if info is None:
                    add_finding(report, "WARN", "IMAGE_DATA_WITHOUT_RECORD", "Store holds data for an image Glance does not know", resource_type="image", resource_id=image_id, store=label)
                elif (normalize(info.get("status")) or "") in ZOMBIE_STATUSES:
                    add_finding(report, "WARN", "IMAGE_DATA_FOR_DELETED_IMAGE", f"Store holds data for an image in status {info.get('status')}", resource_type="image", resource_id=image_id, store=label)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
