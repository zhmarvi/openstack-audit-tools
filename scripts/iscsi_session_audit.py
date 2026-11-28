#!/usr/bin/env python3
"""Read-only analysis of iSCSI sessions and multipath maps on computes.

Input: JSON files from playbooks/collect_iscsi.yml (openstack-ansible) or
genestack/collect_iscsi.py (Genestack), one per compute.

Checks per compute:
  * sessions not LOGGED IN, and attached SCSI disks not ``running``;
  * sessions with no attached LUNs (left behind by an incomplete detach);
  * multipath maps with failed paths, all paths failed, or no paths;
  * with --os-cloud: sessions whose target IQN names a Cinder volume
    (``...:volume-<uuid>``, the LVM/LIO convention) that is not attached to
    any server on that compute.  Backends with shared target IQNs (NetApp,
    Pure, ...) cannot be mapped this way and are only counted.

This tool never logs out sessions or flushes maps; the findings describe
what an operator should verify before doing so.
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import UUID_PATTERN, AuditError, add_finding, normalize  # noqa: E402

TOOL = "iscsi_session_audit"
VOLUME_IQN_RE = re.compile(rf"volume-({UUID_PATTERN})", re.IGNORECASE)
PATH_RE = re.compile(r"(\d+:\d+:\d+:\d+)\s+(\S+)\s+(\d+:\d+)\s+(\S+)\s+(\S+)\s+(\S+)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--collection-dir", type=Path, default=Path("audit-data/iscsi"), help="directory of collector JSON files")
    parser.add_argument("--os-cloud", help="cloud name; enables the Cinder/Nova attachment cross-check")
    common.add_output_args(parser)
    return parser


def parse_sessions(text: str) -> list[dict[str, Any]]:
    sessions: list[dict[str, Any]] = []
    target = None
    current: dict[str, Any] | None = None
    lun = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("Target:"):
            target = line.split(":", 1)[1].strip().split(" ")[0]
            current = None
        elif line.startswith("Current Portal:"):
            current = {"target": target, "portal": line.split(":", 1)[1].strip(), "connection_state": None, "session_state": None, "sid": None, "disks": []}
            sessions.append(current)
        elif current is None:
            continue
        elif line.startswith("SID:"):
            current["sid"] = line.split(":", 1)[1].strip()
        elif line.startswith("iSCSI Connection State:"):
            current["connection_state"] = line.split(":", 1)[1].strip()
        elif line.startswith("iSCSI Session State:"):
            current["session_state"] = line.split(":", 1)[1].strip()
        elif "Lun:" in line and line.startswith("scsi"):
            lun = line.rsplit("Lun:", 1)[1].strip()
        elif line.startswith("Attached scsi disk"):
            match = re.match(r"Attached scsi disk (\S+)\s+State:\s*(\S+)", line)
            if match:
                current["disks"].append({"lun": lun, "device": match.group(1), "state": match.group(2)})
    return sessions


def parse_multipath(text: str) -> list[dict[str, Any]]:
    maps: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw[0] not in " |`" and not raw.startswith("size=") and not raw.lower().startswith(("dm multipath", "error", "warning")):
            parts = raw.split()
            current = {"name": parts[0], "dm": next((p for p in parts if p.startswith("dm-")), None), "header": raw.strip(), "paths": []}
            maps.append(current)
            continue
        if current is None:
            continue
        match = PATH_RE.search(raw)
        if match:
            current["paths"].append({"hctl": match.group(1), "device": match.group(2), "dm_state": match.group(4), "path_state": match.group(5), "online": match.group(6)})
    return maps


def _not_available(rc: Any, stderr: str) -> bool:
    return rc in (127, "127") or "No such file" in (stderr or "") or "not found" in (stderr or "").lower()


def _short(value: Any) -> str:
    return (normalize(value) or "").rstrip(".").split(".", 1)[0]


def _attached_by_host(conn: Any) -> dict[str, set[str]]:
    result: dict[str, set[str]] = defaultdict(set)
    for server in osclient.collect(None, "servers", lambda: conn.compute.servers(details=True, all_projects=True), required=True) or []:
        host = _short(server.get("compute_host"))
        for volume in server.get("attached_volumes") or []:
            volume_id = normalize(volume.get("id") if isinstance(volume, dict) else volume)
            if host and volume_id:
                result[host].add(volume_id)
    return result


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    files = sorted(args.collection_dir.glob("*.json"))
    if not files:
        raise AuditError(f"no collection files in {args.collection_dir}")
    report = common.new_report(TOOL, scope={"collection_dir": str(args.collection_dir), "cross_check": bool(args.os_cloud)})
    attached = None
    if args.os_cloud:
        log.info("reading server volume attachments")
        attached = _attached_by_host(osclient.connect(args.os_cloud))

    totals = {"hosts": 0, "sessions": 0, "multipath_maps": 0, "unmapped_target_sessions": 0}
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            common.add_error(report, str(path), error)
            continue
        host = data.get("inventory_hostname") or path.stem
        names = {_short(host)} | {_short(line.split("\t", 1)[-1]) for line in data.get("host_names", []) if "\t" in line}
        totals["hosts"] += 1

        iscsi_rc = data.get("iscsi_rc")
        if _not_available(iscsi_rc, data.get("iscsi_stderr", "")):
            add_finding(report, "INFO", "ISCSI_TOOLS_NOT_AVAILABLE", "iscsiadm is not available (iSCSI not used on this compute?)", resource_type="host", resource_id=host)
            sessions = []
        elif iscsi_rc in (21, "21"):
            sessions = []
        elif iscsi_rc not in (0, "0"):
            common.add_error(report, host, f"iscsiadm failed rc={iscsi_rc}: {str(data.get('iscsi_stderr', ''))[:200]}")
            sessions = []
        else:
            sessions = parse_sessions(data.get("iscsi_sessions", ""))
        totals["sessions"] += len(sessions)

        host_attached: set[str] | None = None
        if attached is not None:
            host_attached = set()
            for name in names:
                host_attached |= attached.get(name, set())

        for session in sessions:
            rid = f"{host}:{session['target']}@{session['portal']}"
            if (session.get("connection_state") or "").upper() != "LOGGED IN" or (session.get("session_state") or "").upper() != "LOGGED_IN":
                add_finding(report, "ERROR", "ISCSI_SESSION_NOT_LOGGED_IN", "iSCSI session is not logged in", resource_type="iscsi_session", resource_id=rid, connection_state=session.get("connection_state"), session_state=session.get("session_state"))
            if not session["disks"]:
                add_finding(report, "WARN", "ISCSI_SESSION_WITHOUT_LUNS", "iSCSI session has no attached SCSI disks (stale after a detach?)", resource_type="iscsi_session", resource_id=rid)
            for disk in session["disks"]:
                if (disk.get("state") or "").lower() != "running":
                    add_finding(report, "ERROR", "ISCSI_DISK_NOT_RUNNING", f"SCSI disk {disk['device']} is {disk['state']}", resource_type="iscsi_session", resource_id=rid, lun=disk.get("lun"))
            match = VOLUME_IQN_RE.search(session.get("target") or "")
            if not match:
                totals["unmapped_target_sessions"] += 1
            elif host_attached is not None and match.group(1).lower() not in host_attached:
                add_finding(report, "WARN", "ISCSI_SESSION_FOR_UNATTACHED_VOLUME", "Session targets a Cinder volume that no server on this compute has attached", resource_type="iscsi_session", resource_id=rid, volume_id=match.group(1).lower())

        mp_rc = data.get("multipath_rc")
        if _not_available(mp_rc, data.get("multipath_stderr", "")) or mp_rc not in (0, "0"):
            if sessions:
                add_finding(report, "INFO", "MULTIPATH_NOT_AVAILABLE", "multipath -ll did not run on a host with iSCSI sessions", resource_type="host", resource_id=host, rc=mp_rc)
            continue
        maps = parse_multipath(data.get("multipath", ""))
        totals["multipath_maps"] += len(maps)
        for item in maps:
            rid = f"{host}:{item['name']}"
            paths = item["paths"]
            failed = [p for p in paths if p["dm_state"] == "failed" or p["path_state"] in {"faulty", "shaky"} or p["online"] != "running"]
            if not paths:
                add_finding(report, "WARN", "MULTIPATH_MAP_WITHOUT_PATHS", "Multipath map has no paths (stale map?)", resource_type="multipath_map", resource_id=rid, dm=item.get("dm"))
            elif len(failed) == len(paths):
                add_finding(report, "ERROR", "MULTIPATH_ALL_PATHS_FAILED", "Every path of the multipath map is failed", resource_type="multipath_map", resource_id=rid, dm=item.get("dm"), paths=paths)
            elif failed:
                add_finding(report, "WARN", "MULTIPATH_PATH_FAILED", f"{len(failed)} of {len(paths)} paths are failed", resource_type="multipath_map", resource_id=rid, dm=item.get("dm"), failed=failed)
    report["summary"].update(totals)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
