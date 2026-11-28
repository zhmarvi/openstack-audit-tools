#!/usr/bin/env python3
"""Read-only Neutron agent audit for ML2/OVS and Linux bridge clouds
(openstack-ansible, Zed and later).

For ML2/OVN (Genestack, or OSA with OVN) use
genestack/ovn_chassis_audit.py instead; OVN has no DHCP/L3
agents and this tool reports that and stops.

Checks:
* every nova-compute host has a live L2 agent (Open vSwitch or Linux
  bridge); clouds running both agent types are reported (INFO);
* every network with a DHCP-enabled subnet is hosted by at least
  --dhcp-agents-per-network live DHCP agents;
* every router is scheduled on a live L3 agent; a non-HA router is hosted
  once; an HA router has exactly one ``active`` instance and no instance on
  a dead agent;
* every host running DHCP or L3 agents also runs a live metadata agent.

Needs an admin credential.  Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import add_finding, normalize  # noqa: E402

TOOL = "network_agent_audit"
L2_TYPES = {"open vswitch agent", "linux bridge agent"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--dhcp-agents-per-network", type=int, default=1, help="expected live DHCP agents per network; match neutron.conf dhcp_agents_per_network (default: 1)")
    parser.add_argument("--skip-routers", action="store_true", help="skip L3/HA router checks (one API call per HA router)")
    common.add_output_args(parser)
    return parser


def _short(host: Any) -> str:
    return (normalize(host) or "").rstrip(".").split(".", 1)[0]


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    conn = osclient.connect(args.os_cloud)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud})
    agents = osclient.collect(None, "network agents", lambda: conn.network.agents(), required=True) or []
    types = {normalize(a.get("agent_type")) or "" for a in agents}
    report["summary"]["agents"] = len(agents)
    report["summary"]["agent_types"] = sorted(types)

    if not types & (L2_TYPES | {"dhcp agent", "l3 agent"}):
        add_finding(report, "INFO", "NO_OVS_OR_LINUXBRIDGE_AGENTS", "No Open vSwitch, Linux bridge, DHCP, or L3 agents found; this looks like ML2/OVN. Use ovn_chassis_audit.py")
        return common.finalize(report)

    l2_types_present = types & L2_TYPES
    if len(l2_types_present) > 1:
        add_finding(report, "INFO", "MIXED_L2_AGENTS", "Both Open vSwitch and Linux bridge agents are registered (expected only during a migration)", types=sorted(l2_types_present))

    by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for agent in agents:
        by_type[normalize(agent.get("agent_type")) or ""].append(agent)
    live_l2_hosts = {_short(a.get("host")) for t in L2_TYPES for a in by_type.get(t, []) if a.get("is_alive")}

    # L2 coverage on compute hosts
    services = osclient.collect(report, "compute services", lambda: conn.compute.services())
    if services is not None:
        for service in services:
            if service.get("binary") != "nova-compute" or normalize(service.get("status")) != "enabled":
                continue
            if _short(service.get("host")) not in live_l2_hosts:
                add_finding(report, "ERROR", "COMPUTE_HOST_WITHOUT_LIVE_L2_AGENT", "Enabled nova-compute host has no live Open vSwitch or Linux bridge agent", resource_type="host", resource_id=service.get("host"), compute_state=service.get("state"))

    # Metadata agent coverage
    metadata_hosts = {_short(a.get("host")) for a in by_type.get("metadata agent", []) if a.get("is_alive")}
    for agent_type in ("dhcp agent", "l3 agent"):
        for agent in by_type.get(agent_type, []):
            if agent.get("is_admin_state_up") and _short(agent.get("host")) not in metadata_hosts:
                add_finding(report, "WARN", "HOST_WITHOUT_LIVE_METADATA_AGENT", f"Host runs a {agent_type} but no live metadata agent", resource_type="host", resource_id=agent.get("host"))

    # DHCP
    subnets = osclient.collect(report, "subnets", lambda: conn.network.subnets())
    networks = osclient.collect(report, "networks", lambda: conn.network.networks())
    if subnets is not None and networks is not None and by_type.get("dhcp agent"):
        dhcp_networks = {normalize(s.get("network_id")) for s in subnets if s.get("is_dhcp_enabled")}
        hosting: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for agent in by_type["dhcp agent"]:
            hosted = osclient.collect(report, f"networks on DHCP agent {agent.get('host')}", lambda a=agent: conn.network.dhcp_agent_hosting_networks(a["id"]))
            for network in hosted or []:
                hosting[normalize(network.get("id"))].append(agent)
        names = {normalize(n.get("id")): n.get("name") for n in networks}
        for network_id in sorted(n for n in dhcp_networks if n):
            agents_for = hosting.get(network_id, [])
            alive = [a for a in agents_for if a.get("is_alive") and a.get("is_admin_state_up")]
            details = {"name": names.get(network_id), "hosts": [a.get("host") for a in agents_for], "live": len(alive)}
            if not agents_for:
                add_finding(report, "ERROR", "NETWORK_WITHOUT_DHCP_AGENT", "Network has DHCP-enabled subnets but no DHCP agent", resource_type="network", resource_id=network_id, **details)
            elif not alive:
                add_finding(report, "ERROR", "NETWORK_DHCP_AGENTS_ALL_DOWN", "Every DHCP agent hosting this network is down", resource_type="network", resource_id=network_id, **details)
            elif len(alive) < args.dhcp_agents_per_network:
                add_finding(report, "WARN", "NETWORK_DHCP_UNDER_REPLICATED", f"Network has fewer than {args.dhcp_agents_per_network} live DHCP agents", resource_type="network", resource_id=network_id, **details)
        report["summary"]["dhcp_networks"] = len(dhcp_networks)

    # L3
    if not args.skip_routers and by_type.get("l3 agent"):
        routers = osclient.collect(report, "routers", lambda: conn.network.routers())
        hosting_l3: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for agent in by_type["l3 agent"]:
            hosted = osclient.collect(report, f"routers on L3 agent {agent.get('host')}", lambda a=agent: conn.network.agent_hosted_routers(a["id"]))
            for router in hosted or []:
                hosting_l3[normalize(router.get("id"))].append(agent)
        for router in routers or []:
            router_id = normalize(router.get("id"))
            agents_for = hosting_l3.get(router_id, [])
            alive = [a for a in agents_for if a.get("is_alive") and a.get("is_admin_state_up")]
            details = {"name": router.get("name"), "project_id": router.get("project_id"), "ha": router.get("is_ha"), "distributed": router.get("is_distributed"), "hosts": [a.get("host") for a in agents_for]}
            if not agents_for:
                add_finding(report, "ERROR", "ROUTER_NOT_SCHEDULED", "Router is not hosted by any L3 agent", resource_type="router", resource_id=router_id, **details)
                continue
            if not alive:
                add_finding(report, "ERROR", "ROUTER_AGENTS_ALL_DOWN", "Every L3 agent hosting this router is down", resource_type="router", resource_id=router_id, **details)
                continue
            if not router.get("is_ha"):
                if len(agents_for) > 1 and not router.get("is_distributed"):
                    add_finding(report, "ERROR", "LEGACY_ROUTER_ON_MULTIPLE_AGENTS", "Non-HA router is hosted by more than one L3 agent", resource_type="router", resource_id=router_id, **details)
                continue
            states = osclient.collect(report, f"L3 agents for router {router_id}", lambda r=router_id: conn.network.routers_hosting_l3_agents(r))
            if states is None:
                continue
            active = [s for s in states if normalize(s.get("ha_state")) == "active"]
            dead = [s for s in states if not s.get("is_alive")]
            details["ha_states"] = {s.get("host"): s.get("ha_state") for s in states}
            if len(active) != 1:
                code = "HA_ROUTER_NO_ACTIVE" if not active else "HA_ROUTER_MULTIPLE_ACTIVE"
                add_finding(report, "ERROR", code, f"HA router has {len(active)} active instances (expected 1)", resource_type="router", resource_id=router_id, **details)
            if dead:
                add_finding(report, "WARN", "HA_ROUTER_INSTANCE_ON_DEAD_AGENT", "HA router has an instance on a dead L3 agent", resource_type="router", resource_id=router_id, dead_hosts=[s.get("host") for s in dead], **details)
        report["summary"]["routers"] = len(routers or [])
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
