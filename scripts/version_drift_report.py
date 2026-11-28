#!/usr/bin/env python3
"""Version inventory and drift report from per-host collection files.

Input: playbooks/version_report.yml (openstack-ansible) or
genestack/collect_versions.py (Genestack), one JSON file per host.

For every host role (compute, network, storage, control plane, ...) it
compares kernel, OS, package versions, OpenStack venv tags (OSA), and
DaemonSet container images (Genestack) between hosts of that role and
reports each item with more than one value (VERSION_DRIFT, WARN).  An item
present on some hosts of a role and absent on others is reported as
VERSION_MISSING (INFO).

--show-hosts prints the full per-host inventory as a table.
Exit status: 0 no drift, 1 error, 2 drift found.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common  # noqa: E402
from openstack_audit.common import AuditError, add_finding  # noqa: E402

TOOL = "version_drift_report"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--collection-dir", type=Path, default=Path("audit-data/versions"))
    parser.add_argument("--ignore", action="append", default=[], help="item to ignore, e.g. kernel or package:python3 (repeatable)")
    parser.add_argument("--show-hosts", action="store_true", help="print the per-host inventory table (table format)")
    common.add_output_args(parser)
    return parser


def _items(data: dict[str, Any]) -> dict[str, str]:
    items: dict[str, str] = {}
    if data.get("raw") is not None:  # Ansible collector
        for line in str(data.get("raw", "")).splitlines():
            parts = line.split("\t")
            if parts[0] == "KERNEL" and len(parts) > 1:
                items["kernel"] = parts[1]
            elif parts[0] == "OS" and len(parts) > 1:
                items["os"] = parts[1]
            elif parts[0] == "PKG" and len(parts) > 2:
                items[f"package:{parts[1]}"] = parts[2]
            elif parts[0] == "VENV" and len(parts) > 2:
                items[f"venv:{parts[1]}"] = parts[2]
    else:  # Genestack collector
        for key in ("kernel", "os"):
            if data.get(key):
                items[key] = data[key]
        for name, version in (data.get("packages") or {}).items():
            if version:
                items[f"package:{name}"] = version
        for name, image in (data.get("images") or {}).items():
            items[f"image:{name}"] = image
    return items


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    files = sorted(args.collection_dir.glob("*.json"))
    if not files:
        raise AuditError(f"no collection files in {args.collection_dir}")
    report = common.new_report(TOOL, scope={"collection_dir": str(args.collection_dir)})
    hosts: dict[str, dict[str, Any]] = {}
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            common.add_error(report, str(path), error)
            continue
        name = data.get("inventory_hostname") or path.stem
        hosts[name] = {"role": data.get("role") or "other", "items": {k: v for k, v in _items(data).items() if k not in args.ignore}}

    by_role: dict[str, list[str]] = defaultdict(list)
    for name, host in hosts.items():
        by_role[host["role"]].append(name)
    inventory: dict[str, dict[str, dict[str, list[str]]]] = {}
    for role, members in sorted(by_role.items()):
        keys = sorted({key for member in members for key in hosts[member]["items"]})
        inventory[role] = {}
        for key in keys:
            values: dict[str, list[str]] = defaultdict(list)
            missing = []
            for member in sorted(members):
                value = hosts[member]["items"].get(key)
                if value is None:
                    missing.append(member)
                else:
                    values[value].append(member)
            inventory[role][key] = dict(values)
            if len(values) > 1:
                add_finding(report, "WARN", "VERSION_DRIFT", f"{len(values)} different values across {role} hosts", resource_type=role, resource_id=key, values={value: (names if len(names) <= 5 else f"{len(names)} hosts") for value, names in values.items()})
            if missing and len(members) > 1:
                add_finding(report, "INFO", "VERSION_MISSING", f"Not present on {len(missing)} of {len(members)} {role} hosts", resource_type=role, resource_id=key, hosts=missing[:10])
    report["summary"].update({"hosts": len(hosts), "roles": {role: len(members) for role, members in by_role.items()}})
    report["inventory"] = inventory
    report["hosts"] = hosts
    if args.show_hosts and args.format == "table":
        keys = sorted({key for host in hosts.values() for key in host["items"]})
        rows = [[name, hosts[name]["role"], "\n".join(f"{k}={hosts[name]['items'].get(k, '-')}" for k in keys)] for name in sorted(hosts)]
        print(common.render_table(("Host", "Role", "Versions"), rows, {"Host": 30, "Role": 22, "Versions": 110}, common.terminal_width(args.width)))
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
