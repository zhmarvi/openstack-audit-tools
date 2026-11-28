#!/usr/bin/env python3
"""Read-only report of resources owned by projects that no longer exist.

Deleting a Keystone project does not delete its resources.  This tool lists
every project (all domains), then reports servers, volumes, snapshots,
backups, images, networks, routers, ports, floating IPs, security groups,
and Octavia load balancers whose owner is not a current project.  It also
reports L3 HA networks ("HA network tenant <project>") left behind for
deleted projects, which is common with ML2/OVS and Linux bridge routers.

Resources owned by disabled projects are reported as INFO.

Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
Needs an admin credential that can list projects in every domain.
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import UUID_PATTERN, AuditError, add_finding, normalize  # noqa: E402

TOOL = "deleted_project_leftovers_audit"
HA_NETWORK_RE = re.compile(rf"^HA network tenant (?P<project>{UUID_PATTERN}|[0-9a-f]{{32}})$", re.IGNORECASE)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--skip", action="append", default=[], help="resource type to skip (e.g. images, ports)")
    common.add_output_args(parser)
    return parser


def _owner(item: dict[str, Any], *keys: str) -> str | None:
    for key in keys:
        value = normalize(item.get(key))
        if value:
            return value.replace("-", "")
    return None


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    conn = osclient.connect(args.os_cloud)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud})

    log.info("listing projects")
    projects = osclient.collect(None, "projects", lambda: conn.identity.projects(), required=True) or []
    if not projects:
        raise AuditError("Keystone returned no projects; refusing to treat every resource as orphaned")
    # Keystone IDs are 32 hex characters; some services store them with dashes.
    active = {normalize(p["id"]).replace("-", "") for p in projects if p.get("is_enabled", True)}
    disabled = {normalize(p["id"]).replace("-", "") for p in projects if not p.get("is_enabled", True)}
    known = active | disabled
    report["summary"]["projects"] = len(projects)
    report["summary"]["disabled_projects"] = len(disabled)

    block_storage = osclient.has_block_storage(conn)
    has_lb = osclient.has_service(conn, "load-balancer")
    sources: list[tuple[str, Callable[[], Iterable[Any]], tuple[str, ...]]] = [
        ("server", lambda: conn.compute.servers(details=True, all_projects=True), ("project_id",)),
        ("image", lambda: conn.image.images(), ("owner", "owner_id")),
        ("network", lambda: conn.network.networks(), ("project_id",)),
        ("router", lambda: conn.network.routers(), ("project_id",)),
        ("port", lambda: conn.network.ports(), ("project_id",)),
        ("floating_ip", lambda: conn.network.ips(), ("project_id",)),
        ("security_group", lambda: conn.network.security_groups(), ("project_id",)),
    ]
    if block_storage:
        sources += [
            ("volume", lambda: conn.block_storage.volumes(details=True, all_projects=True), ("project_id",)),
            ("snapshot", lambda: conn.block_storage.snapshots(details=True, all_projects=True), ("project_id",)),
            ("backup", lambda: conn.block_storage.backups(details=True, all_projects=True), ("project_id",)),
        ]
    if has_lb:
        sources.append(("load_balancer", lambda: conn.load_balancer.load_balancers(), ("project_id",)))

    per_project: Counter[str] = Counter()
    for kind, factory, owner_keys in sources:
        if kind in args.skip or f"{kind}s" in args.skip:
            continue
        log.info(f"listing {kind}s")
        items = osclient.collect(report, f"{kind}s", factory)
        if items is None:
            continue
        report["summary"][f"{kind}s"] = len(items)
        for item in items:
            owner = _owner(item, *owner_keys)
            if kind == "network":
                match = HA_NETWORK_RE.match(item.get("name") or "")
                if match:
                    ha_owner = match.group("project").lower().replace("-", "")
                    if ha_owner not in known:
                        per_project[ha_owner] += 1
                        add_finding(report, "WARN", "HA_NETWORK_FOR_DELETED_PROJECT", "L3 HA network belongs to a deleted project", resource_type="network", resource_id=item.get("id"), name=item.get("name"), project_id=ha_owner)
                    continue
            if not owner:
                continue
            name = item.get("name") or item.get("floating_ip_address")
            if owner not in known:
                per_project[owner] += 1
                add_finding(report, "WARN", f"{kind.upper()}_OWNED_BY_DELETED_PROJECT", f"{kind.replace('_', ' ').capitalize()} belongs to a project that no longer exists", resource_type=kind, resource_id=item.get("id"), name=name, project_id=owner, status=item.get("status"), visibility=item.get("visibility"))
            elif owner in disabled:
                add_finding(report, "INFO", f"{kind.upper()}_OWNED_BY_DISABLED_PROJECT", f"{kind.replace('_', ' ').capitalize()} belongs to a disabled project", resource_type=kind, resource_id=item.get("id"), name=name, project_id=owner)
    report["summary"]["deleted_projects_with_leftovers"] = len(per_project)
    report["summary"]["leftovers_by_project"] = dict(per_project.most_common())
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
