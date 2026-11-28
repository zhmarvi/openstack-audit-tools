#!/usr/bin/env python3
"""Read-only health report for OpenStack services and agents.

Checks:

* Nova services: down while enabled, disabled without a reason, forced
  down, duplicate nova-compute services per host, nova-compute services with
  no hypervisor (often left over after a node rename) and hypervisors with no
  nova-compute service.
* Cinder services: down while enabled, disabled without a reason.
* Neutron agents: not alive while admin-up, admin-down agents.
* Optional (--check-endpoints): every catalog endpoint for one interface
  answers HTTP (any status below 500 counts as reachable).

Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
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
from openstack_audit.common import add_finding, normalize, sanitize_error  # noqa: E402

TOOL = "service_health_audit"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--compute-api-version", default="2.53", help="compute microversion (default: 2.53)")
    parser.add_argument("--check-endpoints", action="store_true", help="probe every catalog endpoint")
    parser.add_argument(
        "--interface",
        default="internal",
        choices=("public", "internal", "admin"),
        help="endpoint interface to probe (default: internal)",
    )
    parser.add_argument("--endpoint-timeout", type=float, default=10.0, help="seconds per endpoint probe")
    parser.add_argument("--skip", action="append", default=[], choices=("compute", "volume", "network"), help="skip a service")
    common.add_output_args(parser)
    return parser


def _service_checks(report: dict[str, Any], services: list[dict[str, Any]], kind: str) -> None:
    for service in services:
        binary = service.get("binary")
        host = service.get("host")
        resource_id = f"{binary}@{host}"
        state = normalize(service.get("state"))
        status = normalize(service.get("status"))
        details = {
            "zone": service.get("availability_zone"),
            "updated_at": service.get("updated_at"),
            "disabled_reason": service.get("disabled_reason"),
        }
        if state == "down" and status == "enabled":
            add_finding(report, "ERROR", f"{kind.upper()}_SERVICE_DOWN", "Service is enabled but reported down", resource_type=f"{kind}_service", resource_id=resource_id, **details)
        elif state == "down":
            add_finding(report, "INFO", f"{kind.upper()}_SERVICE_DOWN_DISABLED", "Service is down and disabled", resource_type=f"{kind}_service", resource_id=resource_id, **details)
        if status == "disabled" and not (service.get("disabled_reason") or "").strip():
            add_finding(report, "WARN", f"{kind.upper()}_SERVICE_DISABLED_NO_REASON", "Service is disabled without a reason; record why it was disabled", resource_type=f"{kind}_service", resource_id=resource_id, **details)
        if service.get("is_forced_down"):
            add_finding(report, "WARN", "COMPUTE_SERVICE_FORCED_DOWN", "Service has forced_down=true (set during evacuation; clear it once the host is back)", resource_type=f"{kind}_service", resource_id=resource_id, **details)


def _compute_checks(report: dict[str, Any], conn: Any) -> None:
    services = osclient.collect(report, "compute services", lambda: conn.compute.services())
    hypervisors = osclient.collect(report, "hypervisors", lambda: conn.compute.hypervisors(details=True))
    if services is None:
        return
    _service_checks(report, services, "compute")
    compute_services = [s for s in services if s.get("binary") == "nova-compute"]
    by_host: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for service in compute_services:
        by_host[normalize(service.get("host")) or ""].append(service)
    for host, items in by_host.items():
        if len(items) > 1:
            add_finding(report, "WARN", "DUPLICATE_COMPUTE_SERVICE", "More than one nova-compute service record exists for this host", resource_type="compute_service", resource_id=host, ids=[i.get("id") for i in items])
    report["summary"]["compute_services"] = len(services)
    if hypervisors is None:
        return
    report["summary"]["hypervisors"] = len(hypervisors)
    hypervisor_hosts: set[str] = set()
    for hypervisor in hypervisors:
        details = hypervisor.get("service_details") or {}
        host = normalize(details.get("host") if isinstance(details, dict) else None)
        if host:
            hypervisor_hosts.add(host)
        else:
            add_finding(report, "WARN", "HYPERVISOR_WITHOUT_SERVICE", "Hypervisor record has no nova-compute service", resource_type="hypervisor", resource_id=hypervisor.get("name") or hypervisor.get("id"))
    for host, items in by_host.items():
        if host and host not in hypervisor_hosts:
            add_finding(report, "WARN", "COMPUTE_SERVICE_WITHOUT_HYPERVISOR", "nova-compute service has no hypervisor; often a stale record after a host rename or removal", resource_type="compute_service", resource_id=host, state=items[0].get("state"), updated_at=items[0].get("updated_at"))


def _volume_checks(report: dict[str, Any], conn: Any) -> None:
    if not osclient.has_block_storage(conn):
        report["summary"]["volume_services"] = "not in catalog"
        return
    services = osclient.collect(report, "volume services", lambda: conn.block_storage.services())
    if services is None:
        return
    report["summary"]["volume_services"] = len(services)
    _service_checks(report, services, "volume")


def _network_checks(report: dict[str, Any], conn: Any) -> None:
    agents = osclient.collect(report, "network agents", lambda: conn.network.agents())
    if agents is None:
        return
    report["summary"]["network_agents"] = len(agents)
    for agent in agents:
        resource_id = f"{agent.get('binary')}@{agent.get('host')}"
        details = {"agent_type": agent.get("agent_type"), "last_heartbeat_at": agent.get("last_heartbeat_at"), "id": agent.get("id")}
        if not agent.get("is_alive") and agent.get("is_admin_state_up"):
            add_finding(report, "ERROR", "NETWORK_AGENT_DOWN", "Agent is admin-up but not alive", resource_type="network_agent", resource_id=resource_id, **details)
        elif not agent.get("is_admin_state_up"):
            add_finding(report, "INFO", "NETWORK_AGENT_ADMIN_DOWN", "Agent is administratively down", resource_type="network_agent", resource_id=resource_id, alive=agent.get("is_alive"), **details)


def _endpoint_checks(report: dict[str, Any], conn: Any, interface: str, timeout: float) -> None:
    try:
        catalog = conn.session.auth.get_access(conn.session).service_catalog.catalog
    except Exception as error:
        common.add_error(report, "service catalog", sanitize_error(error))
        return
    checked = 0
    for service in catalog:
        for endpoint in service.get("endpoints", []):
            if endpoint.get("interface") != interface:
                continue
            url = endpoint.get("url")
            checked += 1
            resource = f"{service.get('type')}:{service.get('name')}"
            try:
                response = conn.session.get(url, authenticated=False, raise_exc=False, timeout=timeout)
                if response.status_code >= 500:
                    add_finding(report, "ERROR", "ENDPOINT_HTTP_5XX", "Endpoint answered with a server error", resource_type="endpoint", resource_id=resource, url=url, status=response.status_code, region=endpoint.get("region"))
            except Exception as error:
                add_finding(report, "ERROR", "ENDPOINT_UNREACHABLE", "Endpoint did not answer", resource_type="endpoint", resource_id=resource, url=url, error=sanitize_error(error, 200), region=endpoint.get("region"))
    report["summary"][f"{interface}_endpoints_checked"] = checked


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    conn = osclient.connect(args.os_cloud, compute_api_version=args.compute_api_version)
    report = common.new_report(TOOL, scope={"cloud": args.os_cloud})
    if "compute" not in args.skip:
        log.info("checking Nova services and hypervisors")
        _compute_checks(report, conn)
    if "volume" not in args.skip:
        log.info("checking Cinder services")
        _volume_checks(report, conn)
    if "network" not in args.skip:
        log.info("checking Neutron agents")
        _network_checks(report, conn)
    if args.check_endpoints:
        log.info(f"probing {args.interface} endpoints")
        _endpoint_checks(report, conn, args.interface, args.endpoint_timeout)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
