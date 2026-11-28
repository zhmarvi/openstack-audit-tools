#!/usr/bin/env python3
"""Read-only OVN southbound / chassis audit for Genestack (Kube-OVN + ML2/OVN).

Complements Genestack's ops-tools/ovn (which compares Neutron with the OVN
northbound DB and Kube-OVN IP CRDs) by looking at the southbound side and
the chassis layer, which those tools do not cover:

Chassis
  * duplicate chassis hostnames (a node re-registered with a new system-id);
  * chassis whose hostname is not a Kubernetes node (left after removal);
  * chassis whose ovn-controller stopped acknowledging nb_cfg
    (Chassis_Private.nb_cfg_timestamp older than --stale-minutes);
  * enabled nova-compute hosts with no chassis (needs --os-cloud).
Gateways
  * chassisredirect (router gateway) ports not bound to any chassis;
  * HA chassis groups with fewer than two members (no gateway failover);
  * active gateway ports concentrated on one chassis (INFO/WARN imbalance).
Port bindings (needs --os-cloud)
  * a VM port bound to a different chassis than the server's Nova host;
  * a VM port not claimed by any chassis, or not up, while the server is
    ACTIVE.
Raft
  * NB and SB cluster members not in "cluster member" status or without
    a known leader.

Uses ``kubectl ko`` (the Kube-OVN kubectl plugin) from the Genestack
controller.  Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import AuditError, add_finding, normalize  # noqa: E402
from openstack_audit.k8s import Kubectl, add_kubectl_args  # noqa: E402

TOOL = "ovn_chassis_audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_kubectl_args(parser)
    parser.add_argument("--ko-command", default="kubectl ko", help='Kube-OVN plugin command (default: "kubectl ko")')
    parser.add_argument("--os-cloud", help="cloud name; enables Nova/Neutron cross-checks")
    parser.add_argument("--stale-minutes", type=float, default=10.0, help="nb_cfg acknowledgement age that marks a chassis stale (default: 10)")
    parser.add_argument("--skip-raft", action="store_true", help="skip NB/SB raft status checks")
    common.add_output_args(parser)
    return parser


def _ko(args: argparse.Namespace, *argv: str) -> str:
    # kubectl does not accept global flags before a plugin name, so
    # --kube-context only applies to the plain kubectl calls; select the
    # context for "kubectl ko" with `kubectl config use-context`.
    command = shlex.split(args.ko_command)
    try:
        result = subprocess.run(command + list(argv), capture_output=True, text=True, timeout=args.command_timeout)
    except FileNotFoundError as error:
        raise AuditError(f"{command[0]} not found") from error
    except subprocess.TimeoutExpired as error:
        raise AuditError(f"{args.ko_command} {' '.join(argv[:2])} timed out") from error
    if result.returncode != 0:
        raise AuditError(f"{args.ko_command} {' '.join(argv[:2])} failed: {result.stderr.strip()[:300]}")
    return result.stdout


def _decode(value: Any) -> Any:
    """Decode OVSDB JSON values (uuid/set/map) into Python values."""

    if isinstance(value, list) and len(value) == 2 and value[0] in {"uuid", "named-uuid"}:
        return value[1]
    if isinstance(value, list) and len(value) == 2 and value[0] == "set":
        return [_decode(item) for item in value[1]]
    if isinstance(value, list) and len(value) == 2 and value[0] == "map":
        return {str(k): _decode(v) for k, v in value[1]}
    return value


def _as_list(value: Any) -> list[Any]:
    if value in (None, "", []):
        return []
    return value if isinstance(value, list) else [value]


def sb_list(args: argparse.Namespace, table: str, columns: str) -> list[dict[str, Any]]:
    output = _ko(args, "sbctl", "--format=json", f"--columns={columns}", "list", table)
    try:
        data = json.loads(output)
    except ValueError as error:
        raise AuditError(f"ovn-sbctl list {table} returned invalid JSON") from error
    headings = data.get("headings", [])
    return [{heading: _decode(cell) for heading, cell in zip(headings, row)} for row in data.get("data", [])]


def _short(value: Any) -> str:
    return (normalize(value) or "").rstrip(".").split(".", 1)[0]


def _raft(report: dict[str, Any], args: argparse.Namespace, database: str) -> None:
    try:
        output = _ko(args, database, "status")
    except AuditError as error:
        common.add_error(report, f"{database} raft status", error)
        return
    statuses = [line.split(":", 1)[1].strip() for line in output.splitlines() if line.strip().startswith("Status:")]
    leaders = [line.split(":", 1)[1].strip() for line in output.splitlines() if line.strip().startswith("Leader:")]
    if not statuses:
        common.add_error(report, f"{database} raft status", "could not parse cluster status output")
        return
    for status in statuses:
        if status != "cluster member":
            add_finding(report, "ERROR", f"OVN_{database.upper()}_RAFT_MEMBER_UNHEALTHY", f"OVN {database.upper()} raft member status is '{status}'", resource_type="ovn_db", resource_id=database)
    if any(leader in {"unknown", ""} for leader in leaders):
        add_finding(report, "ERROR", f"OVN_{database.upper()}_NO_LEADER", f"OVN {database.upper()} raft cluster has no known leader", resource_type="ovn_db", resource_id=database)
    report["summary"][f"{database}_raft_members_reporting"] = len(statuses)


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    report = common.new_report(TOOL, scope={"namespace": args.namespace, "cross_check": bool(args.os_cloud)})
    kubectl = Kubectl.from_args(args)

    log.info("reading OVN southbound chassis and port bindings")
    chassis = sb_list(args, "Chassis", "_uuid,name,hostname,other_config")
    try:
        private = {row["name"]: row for row in sb_list(args, "Chassis_Private", "name,nb_cfg,nb_cfg_timestamp")}
    except AuditError as error:
        private = {}
        common.add_error(report, "Chassis_Private", error)
    bindings = sb_list(args, "Port_Binding", "logical_port,chassis,type,up")
    ha_groups = sb_list(args, "HA_Chassis_Group", "name,ha_chassis")
    by_uuid = {row["_uuid"]: row for row in chassis}
    report["summary"].update({"chassis": len(chassis), "port_bindings": len(bindings), "ha_chassis_groups": len(ha_groups)})

    # Chassis layer
    hostnames = Counter(_short(row.get("hostname")) for row in chassis)
    for host, count in hostnames.items():
        if count > 1:
            add_finding(report, "ERROR", "DUPLICATE_CHASSIS_HOSTNAME", f"{count} chassis rows share this hostname (old system-id left behind)", resource_type="ovn_chassis", resource_id=host, chassis=[r["name"] for r in chassis if _short(r.get("hostname")) == host])
    try:
        nodes = {_short(item["metadata"]["name"]) for item in kubectl.get_cluster_json("nodes").get("items", [])}
    except AuditError as error:
        nodes = None
        common.add_error(report, "kubernetes nodes", error)
    now_ms = time.time() * 1000
    for row in chassis:
        host = _short(row.get("hostname"))
        if nodes is not None and host and host not in nodes:
            add_finding(report, "WARN", "CHASSIS_NOT_A_K8S_NODE", "Chassis hostname is not a Kubernetes node (stale chassis?)", resource_type="ovn_chassis", resource_id=row.get("name"), hostname=row.get("hostname"))
        info = private.get(row.get("name"))
        if private and info is None:
            add_finding(report, "WARN", "CHASSIS_WITHOUT_PRIVATE_ROW", "Chassis has no Chassis_Private row; ovn-controller may not be running", resource_type="ovn_chassis", resource_id=row.get("name"), hostname=row.get("hostname"))
        elif info and info.get("nb_cfg_timestamp"):
            age_min = (now_ms - float(info["nb_cfg_timestamp"])) / 60000
            if age_min > args.stale_minutes:
                add_finding(report, "WARN", "CHASSIS_NOT_ACKNOWLEDGING", f"ovn-controller last acknowledged nb_cfg {age_min:.0f} minutes ago", resource_type="ovn_chassis", resource_id=row.get("name"), hostname=row.get("hostname"), nb_cfg=info.get("nb_cfg"))

    # Gateways
    active_gateways: Counter[str] = Counter()
    for binding in bindings:
        if binding.get("type") != "chassisredirect":
            continue
        bound = _as_list(binding.get("chassis"))
        if not bound:
            add_finding(report, "ERROR", "GATEWAY_PORT_UNBOUND", "Router gateway (chassisredirect) port is not bound to any chassis", resource_type="ovn_port_binding", resource_id=binding.get("logical_port"))
        else:
            active_gateways[_short(by_uuid.get(bound[0], {}).get("hostname")) or bound[0]] += 1
    for group in ha_groups:
        members = _as_list(group.get("ha_chassis"))
        if len(members) < 2:
            add_finding(report, "WARN", "GATEWAY_NOT_REDUNDANT", f"HA chassis group has {len(members)} member(s); the router gateway cannot fail over", resource_type="ovn_ha_chassis_group", resource_id=group.get("name"))
    if active_gateways:
        mean = sum(active_gateways.values()) / len(active_gateways)
        busiest, count = active_gateways.most_common(1)[0]
        report["summary"]["active_gateways_per_chassis"] = dict(active_gateways.most_common())
        if len(active_gateways) > 1 and count > 2 * mean and count >= 10:
            add_finding(report, "WARN", "GATEWAY_IMBALANCE", f"{busiest} hosts {count} active gateways (mean {mean:.1f})", resource_type="ovn_chassis", resource_id=busiest)

    # Nova / Neutron cross-checks
    if args.os_cloud:
        log.info("reading Nova and Neutron state")
        conn = osclient.connect(args.os_cloud, compute_api_version="2.53")
        chassis_hosts = {_short(row.get("hostname")) for row in chassis}
        services = osclient.collect(report, "compute services", lambda: conn.compute.services())
        for service in services or []:
            if service.get("binary") == "nova-compute" and normalize(service.get("status")) == "enabled" and _short(service.get("host")) not in chassis_hosts:
                add_finding(report, "ERROR", "COMPUTE_WITHOUT_OVN_CHASSIS", "Enabled nova-compute host has no OVN chassis", resource_type="host", resource_id=service.get("host"))
        servers = osclient.collect(report, "servers", lambda: conn.compute.servers(details=True, all_projects=True))
        ports = osclient.collect(report, "ports", lambda: conn.network.ports())
        if servers is not None and ports is not None:
            server_by_id = {normalize(s.get("id")): s for s in servers}
            binding_by_port = {normalize(b.get("logical_port")): b for b in bindings}
            checked = 0
            for port in ports:
                if not (port.get("device_owner") or "").startswith("compute:"):
                    continue
                server = server_by_id.get(normalize(port.get("device_id")))
                if not server or str(server.get("status")).upper() != "ACTIVE" or server.get("task_state"):
                    continue
                checked += 1
                binding = binding_by_port.get(normalize(port.get("id")))
                details = {"server_id": server.get("id"), "nova_host": server.get("compute_host"), "neutron_host": port.get("binding_host_id")}
                if binding is None:
                    add_finding(report, "ERROR", "PORT_MISSING_IN_SOUTHBOUND", "ACTIVE server port has no southbound Port_Binding", resource_type="port", resource_id=port.get("id"), **details)
                    continue
                bound = _as_list(binding.get("chassis"))
                if not bound:
                    add_finding(report, "ERROR", "PORT_NOT_CLAIMED", "ACTIVE server port is not claimed by any chassis", resource_type="port", resource_id=port.get("id"), **details)
                    continue
                chassis_host = _short(by_uuid.get(bound[0], {}).get("hostname"))
                if chassis_host and chassis_host != _short(server.get("compute_host")):
                    add_finding(report, "ERROR", "PORT_ON_WRONG_CHASSIS", "Port is claimed by a different chassis than the server's Nova host", resource_type="port", resource_id=port.get("id"), chassis_host=chassis_host, **details)
                if _as_list(binding.get("up")) == [False]:
                    add_finding(report, "WARN", "PORT_BINDING_NOT_UP", "Southbound Port_Binding up=false for an ACTIVE server", resource_type="port", resource_id=port.get("id"), **details)
            report["summary"]["vm_ports_checked"] = checked

    if not args.skip_raft:
        _raft(report, args, "nb")
        _raft(report, args, "sb")
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
