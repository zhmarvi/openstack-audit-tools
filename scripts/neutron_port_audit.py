#!/usr/bin/env python3
"""Read-only Neutron port and floating IP consistency report.

Compute ports (device_owner compute:*):
  * the server in device_id no longer exists;
  * binding:host_id differs from the server's Nova host;
  * binding:vif_type is binding_failed, or unbound while the server is ACTIVE;
  * status DOWN while the server is ACTIVE;
  * bound to a host with no live L2 agent (Open vSwitch, Linux bridge, or
    OVN controller).
Router ports whose router no longer exists.
Duplicate fixed IPs within a subnet.
Floating IPs that point at a missing port (ERROR) or are unassociated (INFO).
Ports with no device_owner/device_id older than --unused-days (INFO).

Works with ML2/OVS, Linux bridge, and ML2/OVN on openstack-ansible (Zed and
later) and Genestack (2024.1-2026.1).  Needs an admin credential.
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import add_finding, age_hours, normalize  # noqa: E402

TOOL = "neutron_port_audit"
L2_AGENT_TYPES = {"open vswitch agent", "linux bridge agent", "ovn controller agent", "ovn controller gateway agent"}
TRANSITIONAL_TASK_STATES = {"migrating", "resize_migrating", "resize_migrated", "resize_finish", "rebuilding", "unshelving", "spawning", "networking", "scheduling", "block_device_mapping"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--unused-days", type=float, default=30.0, help="age before an unowned port is reported (default: 30)")
    parser.add_argument("--compute-api-version", default="2.53")
    common.add_output_args(parser)
    return parser


def _short(host: Any) -> str:
    return (normalize(host) or "").rstrip(".").split(".", 1)[0]


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    conn = osclient.connect(args.os_cloud, compute_api_version=args.compute_api_version)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud})

    log.info("listing servers, ports, routers, agents, floating IPs")
    servers = osclient.collect(None, "servers", lambda: conn.compute.servers(details=True, all_projects=True), required=True) or []
    ports = osclient.collect(None, "ports", lambda: conn.network.ports(), required=True) or []
    routers = osclient.collect(report, "routers", lambda: conn.network.routers())
    agents = osclient.collect(report, "network agents", lambda: conn.network.agents())
    fips = osclient.collect(report, "floating IPs", lambda: conn.network.ips())

    by_server = {normalize(s.get("id")): s for s in servers}
    port_ids = {normalize(p.get("id")) for p in ports}
    router_ids = {normalize(r.get("id")) for r in routers} if routers is not None else None
    live_l2_hosts: set[str] | None = None
    if agents is not None:
        live_l2_hosts = {
            _short(a.get("host"))
            for a in agents
            if (normalize(a.get("agent_type")) or "") in L2_AGENT_TYPES and a.get("is_alive")
        }
    report["summary"].update({"servers": len(servers), "ports": len(ports), "routers": len(routers or []), "floating_ips": len(fips or [])})

    missing_cache: dict[str, bool] = {}

    def server_missing(server_id: str) -> bool:
        if server_id in by_server:
            return False
        if server_id not in missing_cache:
            try:
                missing_cache[server_id] = conn.compute.find_server(server_id, ignore_missing=True, all_projects=True) is None
            except Exception:
                missing_cache[server_id] = False
        return missing_cache[server_id]

    ips_by_subnet: dict[tuple[str, str], list[str]] = defaultdict(list)
    for port in ports:
        port_id = port.get("id")
        owner = port.get("device_owner") or ""
        device_id = normalize(port.get("device_id"))
        host = port.get("binding_host_id")
        vif_type = normalize(port.get("binding_vif_type"))
        base = {"network_id": port.get("network_id"), "project_id": port.get("project_id"), "device_owner": owner, "device_id": device_id, "binding_host": host, "status": port.get("status")}
        for fixed in port.get("fixed_ips") or []:
            if fixed.get("subnet_id") and fixed.get("ip_address"):
                ips_by_subnet[(fixed["subnet_id"], fixed["ip_address"])].append(port_id)

        if owner.startswith("compute:"):
            if not device_id:
                add_finding(report, "WARN", "COMPUTE_PORT_WITHOUT_DEVICE", "Port has a compute device_owner but no device_id", resource_type="port", resource_id=port_id, **base)
                continue
            server = by_server.get(device_id)
            if server is None:
                if server_missing(device_id):
                    add_finding(report, "ERROR", "PORT_SERVER_MISSING", "Port is owned by a server that no longer exists", resource_type="port", resource_id=port_id, **base)
                continue
            server_status = str(server.get("status") or "").upper()
            transitional = (normalize(server.get("task_state")) or "") in TRANSITIONAL_TASK_STATES or server_status in {"MIGRATING", "RESIZE", "VERIFY_RESIZE", "BUILD", "REBUILD"}
            nova_host = server.get("compute_host")
            details = dict(base, server_status=server_status, nova_host=nova_host, task_state=server.get("task_state"))
            if vif_type == "binding_failed":
                add_finding(report, "ERROR", "PORT_BINDING_FAILED", "Port binding failed", resource_type="port", resource_id=port_id, **details)
            elif vif_type == "unbound" and server_status == "ACTIVE":
                add_finding(report, "ERROR", "PORT_UNBOUND_SERVER_ACTIVE", "Port is unbound while its server is ACTIVE", resource_type="port", resource_id=port_id, **details)
            if host and nova_host and _short(host) != _short(nova_host) and not transitional:
                add_finding(report, "ERROR", "PORT_BINDING_HOST_MISMATCH", "Port is bound to a different host than the server's Nova host", resource_type="port", resource_id=port_id, **details)
            if normalize(port.get("status")) == "down" and server_status == "ACTIVE" and not transitional:
                add_finding(report, "WARN", "PORT_DOWN_SERVER_ACTIVE", "Port is DOWN while its server is ACTIVE", resource_type="port", resource_id=port_id, **details)
            if host and live_l2_hosts is not None and _short(host) not in live_l2_hosts:
                add_finding(report, "WARN", "PORT_HOST_WITHOUT_LIVE_L2_AGENT", "Port is bound to a host with no live L2 agent", resource_type="port", resource_id=port_id, **details)
        elif owner in {"network:router_interface", "network:router_gateway", "network:ha_router_replicated_interface", "network:router_interface_distributed", "network:router_ha_interface"}:
            if router_ids is not None and device_id and device_id not in router_ids:
                add_finding(report, "ERROR", "ROUTER_PORT_ROUTER_MISSING", "Router port references a router that no longer exists", resource_type="port", resource_id=port_id, **base)
        elif not owner and not device_id:
            age = age_hours(port.get("created_at"))
            if age is not None and age >= args.unused_days * 24:
                add_finding(report, "INFO", "UNUSED_PORT", "Port has no owner and no device", resource_type="port", resource_id=port_id, age_days=round(age / 24, 1), **base)

    for (subnet_id, address), owners in ips_by_subnet.items():
        if len(owners) > 1:
            add_finding(report, "ERROR", "DUPLICATE_FIXED_IP", "The same fixed IP is allocated to more than one port in a subnet", resource_type="subnet", resource_id=subnet_id, ip_address=address, ports=owners)

    for fip in fips or []:
        port_id = normalize(fip.get("port_id"))
        details = {"address": fip.get("floating_ip_address"), "project_id": fip.get("project_id"), "status": fip.get("status")}
        if port_id and port_id not in port_ids:
            add_finding(report, "ERROR", "FLOATING_IP_PORT_MISSING", "Floating IP is associated with a port that does not exist", resource_type="floating_ip", resource_id=fip.get("id"), port_id=port_id, **details)
        elif not port_id:
            age = age_hours(fip.get("updated_at") or fip.get("created_at"))
            add_finding(report, "INFO", "FLOATING_IP_UNASSOCIATED", "Floating IP is allocated but not associated", resource_type="floating_ip", resource_id=fip.get("id"), idle_days=round(age / 24, 1) if age is not None else None, **details)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
