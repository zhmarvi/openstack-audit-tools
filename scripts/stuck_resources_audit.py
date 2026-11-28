#!/usr/bin/env python3
"""Read-only report of servers, volumes, snapshots, and backups that are
stuck in BUILD/ERROR or a transitional state.

Age is measured from the resource's ``updated_at`` (falling back to
``created_at``).  The default threshold is one hour (--min-age-hours).

Servers:  BUILD, a non-empty task_state, ERROR, and VERIFY_RESIZE that has
          not been confirmed (--verify-resize-hours, default 24).
Volumes:  transitional states (creating, attaching, detaching, deleting,
          extending, reserved, retyping, ...), error states, stuck
          migrations, ``in-use`` without attachments, ``available`` with
          attachments, and attachments to servers that no longer exist.
Snapshots and backups: transitional and error states.

Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
Needs an admin credential.  Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import add_finding, age_hours, normalize  # noqa: E402

TOOL = "stuck_resources_audit"

VOLUME_TRANSITIONAL = {
    "creating", "attaching", "detaching", "deleting", "extending", "reserved",
    "downloading", "uploading", "backing-up", "restoring-backup", "retyping",
    "maintenance", "awaiting-transfer",
}
VOLUME_ERROR = {"error", "error_deleting", "error_extending", "error_restoring", "error_managing", "error_backing-up"}
VOLUME_MIGRATION_ACTIVE = {"starting", "migrating", "completing"}
SNAPSHOT_TRANSITIONAL = {"creating", "deleting", "restoring", "unmanaging", "backing-up"}
SNAPSHOT_ERROR = {"error", "error_deleting"}
BACKUP_TRANSITIONAL = {"creating", "deleting", "restoring"}
BACKUP_ERROR = {"error", "error_deleting", "error_restoring"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--min-age-hours", type=float, default=1.0, help="minimum age before a state counts as stuck (default: 1)")
    parser.add_argument("--verify-resize-hours", type=float, default=24.0, help="age before VERIFY_RESIZE is reported (default: 24)")
    parser.add_argument("--project-id", help="limit to one project")
    parser.add_argument("--skip", action="append", default=[], choices=("servers", "volumes", "snapshots", "backups"))
    parser.add_argument("--compute-api-version", default="2.53")
    common.add_output_args(parser)
    return parser


def _age(item: dict[str, Any]) -> float | None:
    return age_hours(item.get("updated_at") or item.get("created_at"))


def _server_checks(report: dict[str, Any], servers: list[dict[str, Any]], args: argparse.Namespace) -> None:
    for server in servers:
        age = _age(server)
        if age is None or age < args.min_age_hours:
            continue
        status = str(server.get("status") or "").upper()
        task_state = server.get("task_state")
        fault = server.get("fault") or {}
        details = {
            "name": server.get("name"),
            "project_id": server.get("project_id"),
            "host": server.get("compute_host"),
            "status": status,
            "task_state": task_state,
            "vm_state": server.get("vm_state"),
            "age_hours": age,
            "fault": (fault.get("message") if isinstance(fault, dict) else None),
        }
        if status == "BUILD":
            add_finding(report, "ERROR", "SERVER_STUCK_BUILD", "Server has been in BUILD longer than the threshold", resource_type="server", resource_id=server.get("id"), **details)
        elif task_state:
            add_finding(report, "ERROR", "SERVER_TASK_STATE_STUCK", f"Server task_state '{task_state}' has not cleared", resource_type="server", resource_id=server.get("id"), **details)
        elif status == "ERROR":
            add_finding(report, "WARN", "SERVER_IN_ERROR", "Server is in ERROR", resource_type="server", resource_id=server.get("id"), **details)
        elif status == "VERIFY_RESIZE" and age >= args.verify_resize_hours:
            add_finding(report, "WARN", "SERVER_RESIZE_NOT_CONFIRMED", "Resize/migration is waiting for confirm or revert", resource_type="server", resource_id=server.get("id"), **details)


def _volume_checks(report: dict[str, Any], conn: Any, volumes: list[dict[str, Any]], server_ids: set[str] | None, args: argparse.Namespace) -> None:
    missing_cache: dict[str, bool] = {}

    def server_missing(server_id: str) -> bool:
        if server_ids is None or server_id in server_ids:
            return False
        if server_id not in missing_cache:
            try:
                missing_cache[server_id] = conn.compute.find_server(server_id, ignore_missing=True, all_projects=True) is None
            except Exception:
                missing_cache[server_id] = False
        return missing_cache[server_id]

    for volume in volumes:
        status = normalize(volume.get("status")) or ""
        age = _age(volume)
        attachments = volume.get("attachments") or []
        details = {
            "name": volume.get("name"),
            "project_id": volume.get("project_id"),
            "status": status,
            "backend_host": volume.get("host"),
            "size_gb": volume.get("size"),
            "age_hours": age,
        }
        old = age is not None and age >= args.min_age_hours
        if status in VOLUME_TRANSITIONAL and old:
            add_finding(report, "ERROR", "VOLUME_STUCK_TRANSITIONAL", f"Volume has been '{status}' longer than the threshold", resource_type="volume", resource_id=volume.get("id"), **details)
        elif status in VOLUME_ERROR:
            severity = "ERROR" if status == "error_deleting" else "WARN"
            add_finding(report, severity, "VOLUME_ERROR_STATE", f"Volume is in '{status}'", resource_type="volume", resource_id=volume.get("id"), **details)
        migration = normalize(volume.get("migration_status"))
        if migration in VOLUME_MIGRATION_ACTIVE and old:
            add_finding(report, "WARN", "VOLUME_MIGRATION_STUCK", f"Volume migration_status '{migration}' has not completed", resource_type="volume", resource_id=volume.get("id"), **details)
        if status == "in-use" and not attachments:
            add_finding(report, "ERROR", "VOLUME_IN_USE_NO_ATTACHMENTS", "Volume is in-use but Cinder lists no attachments", resource_type="volume", resource_id=volume.get("id"), **details)
        if status == "available" and attachments:
            add_finding(report, "ERROR", "VOLUME_AVAILABLE_WITH_ATTACHMENTS", "Volume is available but still lists attachments", resource_type="volume", resource_id=volume.get("id"), attachments=attachments, **details)
        for attachment in attachments:
            server_id = normalize(attachment.get("server_id"))
            if server_id and server_missing(server_id):
                add_finding(report, "ERROR", "VOLUME_ATTACHED_TO_MISSING_SERVER", "Volume attachment references a server that does not exist", resource_type="volume", resource_id=volume.get("id"), server_id=server_id, attachment_id=attachment.get("attachment_id"), **details)


def _simple_state_checks(report: dict[str, Any], items: list[dict[str, Any]], kind: str, transitional: set[str], errors: set[str], args: argparse.Namespace) -> None:
    for item in items:
        status = normalize(item.get("status")) or ""
        age = _age(item)
        details = {"name": item.get("name"), "project_id": item.get("project_id"), "volume_id": item.get("volume_id"), "status": status, "age_hours": age}
        if status in transitional and age is not None and age >= args.min_age_hours:
            add_finding(report, "ERROR", f"{kind.upper()}_STUCK_TRANSITIONAL", f"{kind.capitalize()} has been '{status}' longer than the threshold", resource_type=kind, resource_id=item.get("id"), **details)
        elif status in errors:
            add_finding(report, "WARN", f"{kind.upper()}_ERROR_STATE", f"{kind.capitalize()} is in '{status}'", resource_type=kind, resource_id=item.get("id"), **details)


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    if args.min_age_hours < 0:
        raise common.AuditError("--min-age-hours must be >= 0")
    conn = osclient.connect(args.os_cloud, compute_api_version=args.compute_api_version)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud, "project_id": args.project_id, "min_age_hours": args.min_age_hours})
    query: dict[str, Any] = {"all_projects": True}
    if args.project_id:
        query["project_id"] = args.project_id

    server_ids: set[str] | None = None
    if "servers" not in args.skip or "volumes" not in args.skip:
        log.info("listing servers")
        servers = osclient.collect(report, "servers", lambda: conn.compute.servers(details=True, **query))
        if servers is not None:
            report["summary"]["servers"] = len(servers)
            server_ids = {normalize(s.get("id")) for s in servers}
            if "servers" not in args.skip:
                _server_checks(report, servers, args)
            if args.project_id:
                # Attachments may reference servers in other projects.
                server_ids = None
    if not osclient.has_block_storage(conn):
        report["summary"]["block_storage"] = "not in catalog; volume checks skipped"
        args.skip.extend(["volumes", "snapshots", "backups"])
    if "volumes" not in args.skip:
        log.info("listing volumes")
        volumes = osclient.collect(report, "volumes", lambda: conn.block_storage.volumes(details=True, **query))
        if volumes is not None:
            report["summary"]["volumes"] = len(volumes)
            _volume_checks(report, conn, volumes, server_ids, args)
    if "snapshots" not in args.skip:
        log.info("listing snapshots")
        snapshots = osclient.collect(report, "snapshots", lambda: conn.block_storage.snapshots(details=True, **query))
        if snapshots is not None:
            report["summary"]["snapshots"] = len(snapshots)
            _simple_state_checks(report, snapshots, "snapshot", SNAPSHOT_TRANSITIONAL, SNAPSHOT_ERROR, args)
    if "backups" not in args.skip:
        log.info("listing backups")
        backups = osclient.collect(report, "backups", lambda: conn.block_storage.backups(details=True, **query))
        if backups is not None:
            report["summary"]["backups"] = len(backups)
            _simple_state_checks(report, backups, "backup", BACKUP_TRANSITIONAL, BACKUP_ERROR, args)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
