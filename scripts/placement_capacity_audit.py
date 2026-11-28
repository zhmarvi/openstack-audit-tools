#!/usr/bin/env python3
"""Read-only Placement capacity and inventory drift report.

For every resource provider it reads inventories and usages and reports:

* usage above capacity, where capacity = (total - reserved) * allocation_ratio
  (ERROR), and utilization at or above --warn-percent (WARN);
* allocation_ratio drift: a compute provider whose ratio differs from the
  fleet majority, or from --expected-ratio CLASS=VALUE when given;
* compute providers with no reserved host memory, or without MEMORY_MB;
* usage recorded for a resource class that has no inventory;
* compute providers (VCPU inventory) that match no Nova hypervisor, which
  usually means a stale provider left after a node was removed.

The summary carries fleet totals per resource class for capacity planning.
Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import AuditError, add_finding, normalize  # noqa: E402

TOOL = "placement_capacity_audit"
FLEET_CLASSES = ("VCPU", "MEMORY_MB", "DISK_GB", "PCPU")


def _ratio_arg(value: str) -> tuple[str, float]:
    name, sep, number = value.partition("=")
    if not sep:
        raise argparse.ArgumentTypeError("use CLASS=VALUE, e.g. VCPU=4.0")
    try:
        return name.strip().upper(), float(number)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid ratio {number!r}") from error


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--placement-api-version", default="1.28")
    parser.add_argument("--compute-api-version", default="2.53")
    parser.add_argument("--warn-percent", type=float, default=95.0, help="utilization that triggers a WARN (default: 95)")
    parser.add_argument("--expected-ratio", type=_ratio_arg, action="append", default=[], metavar="CLASS=VALUE", help="expected allocation ratio, e.g. VCPU=4.0 (repeatable)")
    common.add_output_args(parser)
    return parser


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    conn = osclient.connect(args.os_cloud, compute_api_version=args.compute_api_version, placement_api_version=args.placement_api_version)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud, "placement_api_version": args.placement_api_version})
    expected = dict(args.expected_ratio)

    providers = osclient.collect(None, "resource providers", lambda: conn.placement.resource_providers(), required=True) or []
    hypervisors = osclient.collect(report, "hypervisors", lambda: conn.compute.hypervisors(details=False))
    hypervisor_ids = {normalize(h.get("id")) for h in hypervisors or []}
    hypervisor_names = {normalize(h.get("name")) for h in hypervisors or []}
    log.info(f"reading inventories and usages for {len(providers)} providers")

    data: dict[str, dict[str, Any]] = {}
    for provider in providers:
        uuid = normalize(provider.get("id") or provider.get("uuid"))
        if not uuid:
            continue
        try:
            inventories = osclient.placement_get(conn, f"/resource_providers/{uuid}/inventories", args.placement_api_version).get("inventories", {})
            usages = osclient.placement_get(conn, f"/resource_providers/{uuid}/usages", args.placement_api_version).get("usages", {})
        except AuditError as error:
            common.add_error(report, f"provider {provider.get('name')}", error)
            continue
        data[uuid] = {"name": provider.get("name"), "inventories": inventories, "usages": usages}

    compute = {uuid: item for uuid, item in data.items() if "VCPU" in item["inventories"] or "PCPU" in item["inventories"]}
    ratios: dict[str, Counter[float]] = defaultdict(Counter)
    for item in compute.values():
        for rc, inv in item["inventories"].items():
            ratios[rc][float(inv.get("allocation_ratio", 1.0))] += 1
    majority = {rc: counter.most_common(1)[0][0] for rc, counter in ratios.items() if counter}

    fleet: dict[str, dict[str, float]] = defaultdict(lambda: {"capacity": 0.0, "used": 0.0})
    for uuid, item in data.items():
        name = item["name"]
        inventories, usages = item["inventories"], item["usages"]
        is_compute = uuid in compute
        for rc, used in usages.items():
            if used and rc not in inventories:
                add_finding(report, "ERROR", "USAGE_WITHOUT_INVENTORY", f"{rc} has usage but no inventory", resource_type="resource_provider", resource_id=uuid, name=name, resource_class=rc, used=used)
        for rc, inv in inventories.items():
            total = float(inv.get("total", 0))
            reserved = float(inv.get("reserved", 0))
            ratio = float(inv.get("allocation_ratio", 1.0))
            capacity = max(0.0, (total - reserved) * ratio)
            used = float(usages.get(rc, 0))
            if rc in FLEET_CLASSES and is_compute:
                fleet[rc]["capacity"] += capacity
                fleet[rc]["used"] += used
            details = {"name": name, "resource_class": rc, "total": total, "reserved": reserved, "allocation_ratio": ratio, "capacity": capacity, "used": used}
            if used > capacity:
                add_finding(report, "ERROR", "USAGE_OVER_CAPACITY", f"{rc} usage exceeds capacity", resource_type="resource_provider", resource_id=uuid, **details)
            elif capacity and used / capacity * 100 >= args.warn_percent:
                add_finding(report, "WARN", "HIGH_UTILIZATION", f"{rc} utilization is at or above {args.warn_percent:g}%", resource_type="resource_provider", resource_id=uuid, percent=round(used / capacity * 100, 1), **details)
            if is_compute:
                want = expected.get(rc)
                if want is not None and abs(ratio - want) > 1e-9:
                    add_finding(report, "WARN", "ALLOCATION_RATIO_UNEXPECTED", f"{rc} allocation_ratio differs from the expected value", resource_type="resource_provider", resource_id=uuid, expected=want, **details)
                elif want is None and rc in majority and abs(ratio - majority[rc]) > 1e-9:
                    add_finding(report, "WARN", "ALLOCATION_RATIO_DRIFT", f"{rc} allocation_ratio differs from the fleet majority", resource_type="resource_provider", resource_id=uuid, fleet_majority=majority[rc], **details)
        if is_compute:
            memory = inventories.get("MEMORY_MB")
            if memory is None:
                add_finding(report, "WARN", "COMPUTE_PROVIDER_WITHOUT_MEMORY", "Compute provider has CPU inventory but no MEMORY_MB", resource_type="resource_provider", resource_id=uuid, name=name)
            elif not memory.get("reserved"):
                add_finding(report, "WARN", "NO_RESERVED_HOST_MEMORY", "MEMORY_MB reserved is 0; the host OS and services can be starved", resource_type="resource_provider", resource_id=uuid, name=name)
            if hypervisors is not None and uuid not in hypervisor_ids and normalize(name) not in hypervisor_names:
                add_finding(report, "WARN", "COMPUTE_PROVIDER_WITHOUT_HYPERVISOR", "Compute provider matches no Nova hypervisor (stale provider?)", resource_type="resource_provider", resource_id=uuid, name=name, usages=usages)

    report["summary"].update(
        {
            "resource_providers": len(providers),
            "compute_providers": len(compute),
            "fleet_allocation_ratio_majority": majority,
            "fleet_capacity": {
                rc: {"capacity": round(v["capacity"], 1), "used": round(v["used"], 1), "percent": round(v["used"] / v["capacity"] * 100, 1) if v["capacity"] else None}
                for rc, v in sorted(fleet.items())
            },
        }
    )
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
