#!/usr/bin/env python3
"""REMEDIATION: restore a deleted Glance image from a running instance's
backing file, under the original image UUID.

Problem: an instance runs, but its Glance image was deleted, so rebuild,
evacuate, and some resize paths fail.  The instance's qcow2 disk still has
the original image as its backing file on the compute node
(<instances_path>/_base/<sha1(image_id)>).  This tool uploads that file to
Glance again with the same UUID.  Find candidates with
``scripts/glance_image_audit.py --check missing``.

!! This MODIFIES THE GLANCE DATABASE (renames rows of the deleted image so
!! the UUID is free) and creates a Glance image.  Back up the Glance DB.

Guardrails:
  * Dry run by default: every check runs, nothing changes.
  * --execute also requires --yes-im-really-sure.
  * --max-instances (default 1) caps how many instances one run may change.
  * A lock file prevents concurrent runs.
  * Before any change the deleted image's rows are written to --backup-dir
    (mode 0600).  Every action is appended to a JSON-lines audit log.
  * If anything fails after the rows are moved, the partial image is
    deleted and the original rows are moved back automatically.

Transports to reach the compute disk:
  --transport ssh      (openstack-ansible) key-based SSH to the Nova host
  --transport kubectl  (Genestack) kubectl exec into the node's libvirt pod

Exit status: 0 done / nothing to do, 1 error, 2 dry run found work,
3 --execute and at least one instance failed.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import time
import uuid as uuidlib
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, db  # noqa: E402
from openstack_audit.common import (  # noqa: E402
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_REMEDIATION_FAILED,
    UUID_RE,
    Log,
    add_finding,
)
from openstack_audit.k8s import Kubectl  # noqa: E402

TOOL = "fix_backing_image"
CHILD_TABLES = ("image_properties", "image_locations", "image_members", "image_tags")
CHUNK = 1024 * 1024


class FixError(Exception):
    pass


# ----------------------------------------------------------------- transport


class Remote:
    """Run read-only commands and stream a file from a compute node."""

    def __init__(self, args: argparse.Namespace, host: str, kubectl: Kubectl | None, pods: dict[str, str]) -> None:
        self.args = args
        self.host = host
        self.kubectl = kubectl
        if kubectl is not None:
            short = host.split(".", 1)[0]
            self.pod = pods.get(host) or pods.get(short)
            if not self.pod:
                raise FixError(f"no Running libvirt pod on node {host}")

    def _argv(self, command: list[str]) -> list[str]:
        if self.kubectl is not None:
            return self.kubectl._base() + ["exec", "-n", self.kubectl.namespace, self.pod, "-c", self.args.libvirt_container, "--", *command]
        target = f"{self.args.ssh_user}@{self.host}" if self.args.ssh_user else self.host
        return ["ssh", "-o", "BatchMode=yes", *self.args.ssh_opt, target, "--", " ".join(shlex.quote(part) for part in command)]

    def run(self, command: list[str], timeout: int = 300) -> str:
        try:
            process = subprocess.run(self._argv(command), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise FixError(f"timed out running {command[0]} on {self.host}") from error
        if process.returncode != 0:
            raise FixError(f"{command[0]} on {self.host} failed ({process.returncode}): {process.stderr.strip()[:300]}")
        return process.stdout

    def open_stream(self, path: str) -> subprocess.Popen:
        return subprocess.Popen(self._argv(["cat", "--", path]), stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def qemu_info(remote: Remote, path: str) -> dict[str, Any]:
    output = remote.run(["qemu-img", "info", "--force-share", "--output=json", path])
    try:
        return json.loads(output)
    except ValueError as error:
        raise FixError(f"unparseable qemu-img output for {path}") from error


def find_backing(remote: Remote, instances_path: str, instance_uuid: str) -> tuple[str, str, int]:
    disk = f"{instances_path.rstrip('/')}/{instance_uuid}/disk"
    info = qemu_info(remote, disk)
    backing = info.get("full-backing-filename") or info.get("backing-filename")
    if not backing:
        raise FixError(f"{disk} has no backing file (volume-backed, rbd, or flat disk?)")
    if not backing.startswith("/") or "\n" in backing:
        raise FixError(f"unexpected backing file path {backing!r}")
    base = qemu_info(remote, backing)
    if base.get("backing-filename"):
        raise FixError(f"backing file {backing} has its own backing file; refusing")
    fmt = base.get("format")
    if fmt not in ("raw", "qcow2"):
        raise FixError(f"backing file format {fmt!r} is not raw or qcow2")
    size = int(remote.run(["stat", "-c", "%s", backing]).strip())
    if size <= 0:
        raise FixError(f"backing file {backing} is empty")
    return backing, fmt, size


def expected_cache_name(image_id: str) -> str:
    """Nova names the cached base file sha1(image_id)."""

    return hashlib.sha1(image_id.encode("utf-8")).hexdigest()  # noqa: S324 - Nova's naming, not security


class StreamBody:
    """Upload body with a known length; md5 is computed while sending."""

    def __init__(self, stream: Any, size: int) -> None:
        self._stream = stream
        self._size = size
        self.sent = 0
        try:
            self.md5 = hashlib.md5(usedforsecurity=False)  # novermin - guarded below
        except TypeError:  # Python 3.8
            self.md5 = hashlib.md5()  # noqa: S324 - Glance's checksum is md5

    def __len__(self) -> int:
        return self._size

    def read(self, n: int = -1) -> bytes:
        data = self._stream.read(CHUNK if n is None or n < 0 else n)
        self.sent += len(data)
        self.md5.update(data)
        return data

    def __iter__(self):
        while True:
            data = self.read(CHUNK)
            if not data:
                return
            yield data


# ----------------------------------------------------------------- database


def tombstone(prefix: str) -> str:
    value = prefix + uuidlib.uuid4().hex[:32]
    assert len(value) == 36  # images.id is varchar(36)
    return value


def existing_child_tables(cursor: Any) -> list[str]:
    cursor.execute("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()")
    have = {row[0] for row in cursor.fetchall()}
    return [table for table in CHILD_TABLES if table in have]


def rename_image_id(cursor: Any, children: list[str], old: str, new: str) -> int:
    """Rename an image id in images and its child tables; caller commits."""

    cursor.execute("SET SESSION foreign_key_checks=0")
    for table in children:
        cursor.execute(f"UPDATE `{table}` SET image_id=%s WHERE image_id=%s", (new, old))
    cursor.execute("UPDATE images SET id=%s WHERE id=%s", (new, old))
    return cursor.rowcount


def backup_rows(cursor: Any, children: list[str], image_id: str, path: Path) -> Path:
    data: dict[str, Any] = {}
    for table, column in [("images", "id")] + [(child, "image_id") for child in children]:
        cursor.execute(f"SELECT * FROM `{table}` WHERE `{column}`=%s", (image_id,))
        names = [item[0] for item in cursor.description]
        data[table] = [dict(zip(names, row)) for row in cursor.fetchall()]
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(data, handle, indent=2, default=str)
    return path


# ----------------------------------------------------------------- workflow


class AuditLog:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path

    def write(self, **event: Any) -> None:
        event["at"] = common.utcnow().isoformat(timespec="seconds")
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(common.json_safe(event), sort_keys=True) + "\n")
        os.chmod(self.path, 0o600)


def image_in_api(conn: Any, image_id: str) -> Any:
    from openstack import exceptions

    try:
        return conn.image.get_image(image_id)
    except exceptions.NotFoundException:
        return None


def restore_after_failure(conn: Any, dbconn: Any, children: list[str], image_id: str, tomb: str, log: Log, audit: AuditLog) -> None:
    log.warn("rolling back: removing the partial image and restoring the original rows")
    try:
        conn.image.delete_image(image_id, ignore_missing=True)
    except Exception as error:
        log.warn(f"could not delete the partial image through the API: {common.sanitize_error(error)}")
    cursor = dbconn.cursor()
    try:
        cursor.execute("SELECT COUNT(*) FROM images WHERE id=%s", (image_id,))
        if cursor.fetchone()[0]:
            failed = tombstone("yyy-")
            rename_image_id(cursor, children, image_id, failed)
            log.warn(f"failed image row kept as {failed}")
        if rename_image_id(cursor, children, tomb, image_id) != 1:
            raise FixError(f"original row {tomb} not found")
        dbconn.commit()
        audit.write(action="rollback", image_id=image_id, tombstone=tomb, result="restored")
    except Exception as error:
        dbconn.rollback()
        audit.write(action="rollback", image_id=image_id, tombstone=tomb, result="FAILED", error=str(error))
        raise FixError(
            f"AUTOMATIC ROLLBACK FAILED ({error}); manual fix: rename glance.images id {tomb} back to "
            f"{image_id} and the same image_id in {', '.join(children)}"
        ) from error


def fix_one(conn: Any, dbconn: Any, args: argparse.Namespace, instance_uuid: str, transport: tuple[Kubectl | None, dict[str, str]], log: Log, audit: AuditLog) -> tuple[str, dict[str, Any]]:
    """Return (result, details): result is fixed, skipped, or would_fix."""

    from openstack import exceptions

    if not UUID_RE.match(instance_uuid):
        raise FixError(f"not a UUID: {instance_uuid!r}")
    try:
        server = conn.compute.get_server(instance_uuid)
    except exceptions.NotFoundException as error:
        raise FixError("instance not found") from error
    image = getattr(server, "image", None)
    image_id = image.get("id") if isinstance(image, dict) else getattr(image, "id", None)
    if not image_id:
        raise FixError("instance is volume-backed (no image reference)")
    host = getattr(server, "hypervisor_hostname", None) if args.transport == "ssh" else getattr(server, "compute_host", None)
    host = host or getattr(server, "compute_host", None) or getattr(server, "hypervisor_hostname", None)
    if not host:
        raise FixError("cannot determine the compute host (admin rights needed)")
    details: dict[str, Any] = {"image_id": image_id, "host": host}
    current = image_in_api(conn, image_id)
    if current is not None and current.status != "deleted":
        return "skipped", dict(details, reason=f"image exists (status {current.status})")

    remote = Remote(args, host, *transport)
    backing, fmt, size = find_backing(remote, args.instances_path, instance_uuid)
    details.update({"backing_file": backing, "format": fmt, "size": size})
    if not os.path.basename(backing).startswith(expected_cache_name(image_id)):
        message = f"backing file name does not match sha1({image_id}); it may belong to another image"
        if not args.force:
            raise FixError(message + " (use --force to override)")
        log.warn(message)

    cursor = dbconn.cursor()
    cursor.execute("SELECT name, checksum, status, deleted FROM images WHERE id=%s", (image_id,))
    row = cursor.fetchone()
    if not row:
        raise FixError(f"no row for image {image_id} in the Glance database")
    name, old_checksum, status, deleted = row
    if not deleted:
        raise FixError(f"image {image_id} is not marked deleted in the Glance database (status {status})")
    children = existing_child_tables(cursor)
    details["image_name"] = name
    if not args.execute:
        return "would_fix", details

    backup = Path(args.backup_dir) / f"glance-image-{image_id}-{int(time.time())}-{uuidlib.uuid4().hex[:6]}.json"
    backup_rows(cursor, children, image_id, backup)
    audit.write(action="backup", instance=instance_uuid, image_id=image_id, path=str(backup))
    tomb = tombstone("xxx-")
    try:
        if rename_image_id(cursor, children, image_id, tomb) != 1:
            raise FixError("expected to rename exactly one images row")
        dbconn.commit()
    except Exception:
        dbconn.rollback()
        raise
    audit.write(action="move_deleted_rows", instance=instance_uuid, image_id=image_id, tombstone=tomb)
    local_md5 = None
    try:
        body = {"id": image_id, "name": name, "disk_format": fmt, "container_format": "bare", "visibility": args.visibility}
        response = conn.image.post("/images", json=body)
        if response.status_code not in (200, 201):
            raise FixError(f"image create failed: HTTP {response.status_code} {response.text[:200]}")
        process = remote.open_stream(backing)
        stream = StreamBody(process.stdout, size)
        headers = {"Content-Type": "application/octet-stream"}
        if args.store:
            headers["X-Image-Meta-Store"] = args.store
        log.info(f"  uploading {size} bytes")
        response = conn.image.put(f"/images/{image_id}/file", data=stream, headers=headers)
        rc = process.wait()
        stderr = process.stderr.read().decode(errors="replace").strip()
        if response.status_code not in (200, 204):
            raise FixError(f"upload failed: HTTP {response.status_code} {response.text[:200]}")
        if rc != 0 or stream.sent != size:
            raise FixError(f"stream problem (rc={rc}, sent {stream.sent} of {size}): {stderr[:200]}")
        new = image_in_api(conn, image_id)
        if new is None or new.status != "active":
            raise FixError(f"image not active after upload (status {new.status if new else None})")
        if new.size is not None and int(new.size) != size:
            raise FixError(f"size mismatch: glance {new.size}, file {size}")
        local_md5 = stream.md5.hexdigest()
        if new.checksum and new.checksum != local_md5:
            raise FixError(f"checksum mismatch: glance {new.checksum}, sent {local_md5}")
    except BaseException as error:
        restore_after_failure(conn, dbconn, children, image_id, tomb, log, audit)
        if isinstance(error, FixError):
            raise
        raise FixError(f"{type(error).__name__}: {error}") from error
    details["md5"] = local_md5
    if old_checksum and old_checksum != local_md5:
        details["note"] = "md5 differs from the deleted image; expected if Nova converted the base file (force_raw_images)"
    audit.write(action="restored", instance=instance_uuid, image_id=image_id, md5=local_md5)
    return "fixed", details


def read_uuids(items: list[str]) -> list[str]:
    output: list[str] = []
    for item in items:
        lines = sys.stdin.read().splitlines() if item == "-" else [item]
        for line in lines:
            line = line.strip()
            if line and not line.startswith("#"):
                output.append(line.lower())
    return list(dict.fromkeys(output))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("uuids", nargs="+", metavar="UUID", help="instance UUIDs, or '-' to read them from stdin")
    parser.add_argument("--execute", action="store_true", help="make changes (also needs --yes-im-really-sure)")
    parser.add_argument("--yes-im-really-sure", action="store_true", help="confirm --execute")
    parser.add_argument("--max-instances", type=int, default=1, help="refuse to change more than this many instances (default: 1)")
    common.add_cloud_args(parser)
    db.add_db_args(parser, "glance", "Glance", "GLANCE_DB_URL")
    parser.add_argument("--transport", choices=("ssh", "kubectl"), default="ssh", help="ssh (openstack-ansible) or kubectl (Genestack)")
    parser.add_argument("--ssh-user", help="SSH user for compute nodes")
    parser.add_argument("--ssh-opt", action="append", default=[], help='extra ssh option, e.g. -oProxyJump=bastion (repeatable)')
    parser.add_argument("--kubectl-command", default="kubectl")
    parser.add_argument("--kube-context")
    parser.add_argument("--namespace", default="openstack")
    parser.add_argument("--libvirt-selector", default="application=libvirt,component=libvirt")
    parser.add_argument("--libvirt-container", default="libvirt")
    parser.add_argument("--instances-path", default="/var/lib/nova/instances")
    parser.add_argument("--visibility", default="private", choices=("public", "community", "shared", "private"), help="visibility of the restored image (default: private)")
    parser.add_argument("--store", help="Glance store id to upload to (multi-store)")
    parser.add_argument("--backup-dir", default="remediation-backups", help="where row backups are written (default: ./remediation-backups)")
    parser.add_argument("--audit-log", default=None, help="JSON-lines audit log (default: <backup-dir>/fix_backing_image.jsonl)")
    parser.add_argument("--lock-file", default="/tmp/openstack-audit-fix_backing_image.lock")
    parser.add_argument("--force", action="store_true", help="continue when the backing file name does not match the image id")
    common.add_output_args(parser, formats=("table", "text", "json"))
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    log = Log(args.quiet)
    if args.execute and not args.yes_im_really_sure:
        parser.error("--execute requires --yes-im-really-sure")
    uuids = read_uuids(args.uuids)
    if not uuids:
        parser.error("no instance UUIDs given")
    if args.execute and len(uuids) > args.max_instances:
        parser.error(f"{len(uuids)} instances given but --max-instances is {args.max_instances}")

    lock = open(args.lock_file, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print("ERROR: another fix_backing_image run holds the lock", file=sys.stderr)
        return EXIT_ERROR

    report = common.new_report(TOOL, read_only=not args.execute, scope={"mode": "EXECUTE" if args.execute else "DRY RUN", "instances": len(uuids), "transport": args.transport})
    try:
        import openstack
        import pymysql  # noqa: F401 - the Glance URL normally uses mysql+pymysql
    except ImportError as error:
        print(f"ERROR: missing dependency: {error}", file=sys.stderr)
        return EXIT_ERROR
    try:
        urls = db.resolve_urls(args.glance_db_url, args.glance_db_url_file, "GLANCE_DB_URL", log)
    except common.AuditError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return EXIT_ERROR
    if len(urls) != 1:
        print("ERROR: give exactly one Glance database URL (--glance-db-url-file or GLANCE_DB_URL)", file=sys.stderr)
        return EXIT_ERROR
    Path(args.backup_dir).mkdir(parents=True, exist_ok=True, mode=0o700)
    audit = AuditLog(Path(args.audit_log or Path(args.backup_dir) / "fix_backing_image.jsonl"))

    try:
        conn = openstack.connect(cloud=args.os_cloud)
        # Writes are the point of this tool, so this engine is not read-only.
        engine = db._sqlalchemy().create_engine(urls[0], poolclass=db._sqlalchemy().pool.NullPool)
        dbconn = engine.raw_connection()
        kubectl = None
        pods: dict[str, str] = {}
        if args.transport == "kubectl":
            kubectl = Kubectl(args.kubectl_command, args.namespace, args.kube_context)
            pods = kubectl.running_pods_by_node(args.libvirt_selector)
    except Exception as error:
        print(f"ERROR: connection failed: {common.sanitize_error(error)}", file=sys.stderr)
        return EXIT_ERROR

    audit.write(action="start", mode="EXECUTE" if args.execute else "DRY_RUN", instances=uuids, user=os.environ.get("USER"))
    counts = {"fixed": 0, "skipped": 0, "would_fix": 0, "failed": 0}
    for instance_uuid in uuids:
        log.info(instance_uuid)
        try:
            result, details = fix_one(conn, dbconn, args, instance_uuid, (kubectl, pods), log, audit)
        except Exception as error:
            counts["failed"] += 1
            try:
                dbconn.rollback()
            except Exception:
                pass
            add_finding(report, "ERROR", "FAILED", common.sanitize_error(error), resource_type="server", resource_id=instance_uuid)
            audit.write(action="failed", instance=instance_uuid, error=common.sanitize_error(error))
            continue
        counts[result] += 1
        severity, message = {
            "fixed": ("INFO", "Image restored"),
            "skipped": ("INFO", "Nothing to do"),
            "would_fix": ("WARN", "Dry run: image would be restored"),
        }[result]
        add_finding(report, severity, result.upper(), message, resource_type="server", resource_id=instance_uuid, **details)
    dbconn.close()
    engine.dispose()
    audit.write(action="end", **counts)
    common.finalize(report, **counts)
    args.include_info = True
    common.print_report(report, args)
    if counts["failed"]:
        return EXIT_REMEDIATION_FAILED if args.execute else EXIT_ERROR
    if counts["would_fix"]:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
