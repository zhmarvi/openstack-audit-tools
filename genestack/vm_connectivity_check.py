#!/usr/bin/env python3
"""Layered connectivity check for one VM on Genestack (Kube-OVN + ML2/OVN).

Nothing is created or changed: the tool runs ovn-trace (simulation) and
sends ICMP echo requests.  Layers, in order:

1. Port binding  The VM port's southbound Port_Binding is claimed by the
                 chassis of the server's Nova host and is up.
2. Underlay      The VM's chassis can reach the Geneve tunnel endpoint
                 (Encap IP) of a second chassis on the same network.
3. ovn-trace     East-west: the metadata port -> VM (the same packet the real
                 ping sends) passes the logical switch and security groups.
                 North-south: VM -> --external-ip through the router, SNAT,
                 and out of the external network's localnet port.
4. Real pings    From the network's ovnmeta-<network> namespace on the VM's
                 own compute (local delivery) and on another compute
                 (across the Geneve tunnel), to the VM and to the router
                 gateway IP.  Namespaces are entered through the libvirt pod
                 (root, host /run), which needs no SSH.
5. Floating IP   Ping the VM's floating IP from where this tool runs.

The VM's own outbound traffic cannot be observed without guest access; layer
3 shows whether the logical path allows it.  To prove it for real, run
active-tests/probe_vm_egress.py.

ICMP must be allowed by the VM's security groups (from the metadata port IP
for layer 4, from this host for layer 5), and the guest firewall must answer
pings; the summary separates these causes from datapath faults.

Exit status: 0 every layer passed, 1 error, 2 at least one layer failed.
"""

from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, icmp, osclient, ovn  # noqa: E402
from openstack_audit.common import AuditError, add_finding, normalize  # noqa: E402
from openstack_audit.k8s import Kubectl, add_kubectl_args  # noqa: E402

TOOL = "vm_connectivity_check"
ROUTER_INTERFACE_OWNERS = {"network:router_interface", "network:router_interface_distributed", "network:ha_router_replicated_interface"}

NETNS_PING = r'''
ns="$1"; shift
if [ -n "$ns" ]; then
  ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$ns" || { echo "NETNS_MISSING $ns"; exit 3; }
fi
PY=""
for p in python3 /var/lib/openstack/bin/python3 /usr/bin/python3; do
  if command -v "$p" >/dev/null 2>&1; then PY=$(command -v "$p"); break; fi
done
[ -n "$PY" ] || { echo "NO_PYTHON"; exit 4; }
if [ -n "$ns" ]; then exec ip netns exec "$ns" "$PY" -c "$@"; else exec "$PY" -c "$@"; fi
'''


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("server", help="server UUID or name")
    common.add_cloud_args(parser)
    add_kubectl_args(parser)
    parser.add_argument("--port", help="only check this port of the server (default: every port)")
    parser.add_argument("--external-ip", default="8.8.8.8", help="destination for the north-south trace (default: 8.8.8.8)")
    parser.add_argument("--remote-node", help="node to use as the cross-tunnel vantage point (default: auto)")
    parser.add_argument("--count", type=int, default=3, help="echo requests per ping (default: 3)")
    parser.add_argument("--ping-timeout", type=float, default=2.0, help="seconds to wait per echo (default: 2)")
    parser.add_argument("--skip", action="append", default=[], choices=("binding", "underlay", "trace", "ping", "fip"))
    parser.add_argument("--ovn-namespace", default="kube-system", help="namespace of ovn-central (default: kube-system)")
    parser.add_argument("--libvirt-selector", default="application=libvirt,component=libvirt")
    parser.add_argument("--libvirt-container", default="libvirt")
    common.add_output_args(parser)
    return parser


def _short(value: Any) -> str:
    return (normalize(value) or "").rstrip(".").split(".", 1)[0]


def _pick_ip(fixed_ips: list[dict[str, Any]], subnet_id: str | None = None) -> tuple[str | None, str | None]:
    """Prefer IPv4; return (ip, subnet_id)."""

    candidates = [f for f in fixed_ips if f.get("ip_address") and (subnet_id is None or f.get("subnet_id") == subnet_id)]
    candidates.sort(key=lambda f: ipaddress.ip_address(f["ip_address"]).version)
    if not candidates:
        return None, None
    return candidates[0]["ip_address"], candidates[0].get("subnet_id")


def _microflow(inport: str, src_mac: str, dst_mac: str, src_ip: str, dst_ip: str) -> str:
    if ipaddress.ip_address(src_ip).version == 6:
        return (f'inport == "{inport}" && eth.src == {src_mac} && eth.dst == {dst_mac} && '
                f"ip6.src == {src_ip} && ip6.dst == {dst_ip} && ip.ttl == 64 && icmp6.type == 128 && icmp6.code == 0")
    return (f'inport == "{inport}" && eth.src == {src_mac} && eth.dst == {dst_mac} && '
            f"ip4.src == {src_ip} && ip4.dst == {dst_ip} && ip.ttl == 64 && icmp4.type == 8 && icmp4.code == 0")


class Checker:
    def __init__(self, args: argparse.Namespace, log: common.Log) -> None:
        self.args = args
        self.log = log
        self.kubectl = Kubectl.from_args(args)
        self.central = ovn.OvnCentral(self.kubectl, args.ovn_namespace)
        self.report = common.new_report(TOOL, scope={"server": args.server, "external_ip": args.external_ip})
        self.layers: dict[str, dict[str, Any]] = {}
        self._libvirt: dict[str, str] | None = None
        self._chassis: list[dict[str, Any]] | None = None

    # ------------------------------------------------------------ helpers
    def layer(self, name: str, status: str, **details: Any) -> None:
        self.layers[name] = {"status": status, **{k: v for k, v in details.items() if v is not None}}

    @property
    def libvirt_pods(self) -> dict[str, str]:
        if self._libvirt is None:
            pods = self.kubectl.running_pods_by_node(self.args.libvirt_selector)
            self._libvirt = {_short(node): pod for node, pod in pods.items()}
        return self._libvirt

    @property
    def chassis(self) -> list[dict[str, Any]]:
        if self._chassis is None:
            self._chassis = self.central.sb_find("Chassis", "_uuid,name,hostname")
        return self._chassis

    def chassis_for(self, node: str) -> dict[str, Any] | None:
        return next((c for c in self.chassis if _short(c.get("hostname")) == _short(node)), None)

    def ping_from_node(self, node: str, namespace: str, destination: str) -> dict[str, Any]:
        pod = self.libvirt_pods.get(_short(node))
        if not pod:
            return {"received": 0, "error": f"no Running libvirt pod on {node}"}
        argv = ["sh", "-c", NETNS_PING, "sh", namespace, icmp.PINGER_SOURCE, destination, str(self.args.count), str(self.args.ping_timeout)]
        timeout = int(self.args.count * (self.args.ping_timeout + 1) + 30)
        result = self.kubectl.exec(pod, self.args.libvirt_container, argv, timeout=timeout)
        output = result.stdout + result.stderr
        if result.returncode == 3 or "NETNS_MISSING" in output:
            return {"received": 0, "error": f"namespace {namespace} not present on {node}", "missing_namespace": True}
        if result.returncode == 4 or "NO_PYTHON" in output:
            return {"received": 0, "error": f"no python3 in {pod}; cannot send ICMP"}
        parsed = icmp.parse_result(output)
        parsed.update({"node": node, "pod": pod, "namespace": namespace or "host", "destination": destination})
        if "error" in parsed or (result.returncode not in (0, 1)):
            parsed.setdefault("error", output.strip()[-200:])
        return parsed

    # ------------------------------------------------------------ layers
    def check_binding(self, port: dict[str, Any], nova_host: str) -> None:
        rows = self.central.sb_find("Port_Binding", "logical_port,chassis,up", f'logical_port="{port["id"]}"')
        if not rows:
            self.layer("port_binding", "fail", reason="no southbound Port_Binding")
            add_finding(self.report, "ERROR", "PORT_MISSING_IN_SOUTHBOUND", "The VM port has no southbound Port_Binding (northd/NB sync problem)", resource_type="port", resource_id=port["id"])
            return
        bound = ovn.as_list(rows[0].get("chassis"))
        by_uuid = {c["_uuid"]: c for c in self.chassis}
        host = _short(by_uuid.get(bound[0], {}).get("hostname")) if bound else None
        up = ovn.as_list(rows[0].get("up"))
        if not bound:
            self.layer("port_binding", "fail", reason="not claimed by any chassis")
            add_finding(self.report, "ERROR", "PORT_NOT_CLAIMED", "No chassis has claimed the VM port; check ovn-controller (ovs-ovn pod) on the compute", resource_type="port", resource_id=port["id"], nova_host=nova_host)
        elif host != _short(nova_host):
            self.layer("port_binding", "fail", reason=f"claimed by {host}, Nova host is {nova_host}")
            add_finding(self.report, "ERROR", "PORT_ON_WRONG_CHASSIS", "The VM port is claimed by a different chassis than the server's Nova host", resource_type="port", resource_id=port["id"], chassis_host=host, nova_host=nova_host)
        elif up == [False]:
            self.layer("port_binding", "fail", reason="Port_Binding up=false", chassis_host=host)
            add_finding(self.report, "WARN", "PORT_BINDING_NOT_UP", "Port_Binding is claimed but up=false", resource_type="port", resource_id=port["id"], chassis_host=host)
        else:
            self.layer("port_binding", "pass", chassis_host=host)

    def check_underlay(self, local_node: str, remote_node: str | None) -> None:
        if not remote_node:
            self.layer("underlay", "skipped", reason="no second chassis hosts this network")
            return
        remote = self.chassis_for(remote_node)
        if remote is None:
            self.layer("underlay", "fail", reason=f"no chassis for {remote_node}")
            add_finding(self.report, "ERROR", "NODE_WITHOUT_CHASSIS", "The remote vantage node has no OVN chassis", resource_type="node", resource_id=remote_node)
            return
        encaps = self.central.sb_find("Encap", "chassis_name,ip,type", f'chassis_name="{remote["name"]}"')
        geneve = [e for e in encaps if e.get("type") == "geneve"] or encaps
        if not geneve:
            self.layer("underlay", "fail", reason=f"chassis {remote['name']} has no Encap row")
            add_finding(self.report, "ERROR", "CHASSIS_WITHOUT_ENCAP", "Remote chassis has no tunnel endpoint", resource_type="ovn_chassis", resource_id=remote["name"])
            return
        endpoint = geneve[0]["ip"]
        result = self.ping_from_node(local_node, "", endpoint)
        if result.get("received"):
            self.layer("underlay", "pass", from_node=local_node, to_node=remote_node, tunnel_ip=endpoint, avg_rtt_ms=result.get("avg_rtt_ms"))
        else:
            self.layer("underlay", "fail", from_node=local_node, to_node=remote_node, tunnel_ip=endpoint, error=result.get("error"))
            add_finding(self.report, "ERROR", "TUNNEL_ENDPOINT_UNREACHABLE", "The VM's compute cannot reach the other chassis's Geneve endpoint over the underlay", resource_type="node", resource_id=local_node, remote_node=remote_node, tunnel_ip=endpoint, error=result.get("error"))

    def check_traces(self, port: dict[str, Any], vm_ip: str, metadata_port: dict[str, Any] | None, router_port: dict[str, Any] | None, router: dict[str, Any] | None) -> None:
        datapath = f"neutron-{port['network_id']}"
        if metadata_port:
            md_ip, _ = _pick_ip(metadata_port.get("fixed_ips") or [])
            text = self.central.trace(datapath, _microflow(metadata_port["id"], metadata_port["mac_address"], port["mac_address"], md_ip, vm_ip))
            outputs = ovn.trace_outputs(text)
            if any(name == port["id"] for name, _ in outputs):
                self.layer("trace_east_west", "pass", source=md_ip)
            else:
                self.layer("trace_east_west", "fail", source=md_ip, outputs=outputs)
                add_finding(self.report, "ERROR", "TRACE_EAST_WEST_DROPPED", "ovn-trace: ICMP from the metadata port to the VM is not delivered (usually a security group without ICMP ingress)", resource_type="port", resource_id=port["id"], source_ip=md_ip, trace=ovn.trace_excerpt(text))
        else:
            self.layer("trace_east_west", "skipped", reason="network has no metadata (network:distributed) port")
        if not router_port:
            self.layer("trace_north_south", "skipped", reason="the VM's subnet is not attached to a router")
            add_finding(self.report, "INFO", "SUBNET_NOT_ROUTED", "The VM's subnet has no router interface; north-south traffic is not possible", resource_type="port", resource_id=port["id"])
            return
        if not (router or {}).get("external_gateway_info"):
            self.layer("trace_north_south", "fail", reason="router has no external gateway")
            add_finding(self.report, "WARN", "ROUTER_WITHOUT_GATEWAY", "The VM's router has no external gateway", resource_type="router", resource_id=router_port.get("device_id"))
            return
        external = self.args.external_ip
        if ipaddress.ip_address(external).version != ipaddress.ip_address(vm_ip).version:
            self.layer("trace_north_south", "skipped", reason="--external-ip family differs from the VM address")
            return
        text = self.central.trace(datapath, _microflow(port["id"], port["mac_address"], router_port["mac_address"], vm_ip, external))
        outputs = ovn.trace_outputs(text)
        snat = "ct_snat(" in text or "ct_snat_in_czone(" in text
        out_external = [name for name, kind in outputs if kind == "localnet" or name.startswith("provnet-")]
        via_gateway = [name for name, kind in outputs if kind == "chassisredirect"]
        if out_external or via_gateway:
            self.layer("trace_north_south", "pass", egress_port=(out_external or via_gateway)[0], snat_applied=snat)
            if not snat and not out_external:
                add_finding(self.report, "INFO", "TRACE_STOPPED_AT_GATEWAY", "ovn-trace reached the gateway chassis-redirect port; SNAT runs on the gateway chassis", resource_type="port", resource_id=port["id"])
        else:
            self.layer("trace_north_south", "fail", outputs=outputs)
            add_finding(self.report, "ERROR", "TRACE_NORTH_SOUTH_DROPPED", f"ovn-trace: VM -> {external} does not leave through the external network", resource_type="port", resource_id=port["id"], trace=ovn.trace_excerpt(text))

    def check_pings(self, port: dict[str, Any], vm_ip: str, vm_node: str, remote_node: str | None, router_ip: str | None) -> None:
        namespace = f"ovnmeta-{port['network_id']}"
        local = self.ping_from_node(vm_node, namespace, vm_ip)
        if local.get("missing_namespace"):
            self.layer("ping_local", "skipped", reason=local["error"])
            add_finding(self.report, "WARN", "METADATA_NAMESPACE_MISSING", f"{namespace} is missing on the VM's compute; the OVN metadata agent may be down there, so the VM also has no metadata service", resource_type="node", resource_id=vm_node)
        elif local.get("received"):
            self.layer("ping_local", "pass", node=vm_node, avg_rtt_ms=local.get("avg_rtt_ms"))
        else:
            self.layer("ping_local", "fail", node=vm_node, error=local.get("error"))
            add_finding(self.report, "ERROR", "VM_UNREACHABLE_LOCAL", "No echo reply from the VM inside its own network on its own compute", resource_type="port", resource_id=port["id"], node=vm_node, error=local.get("error"))
        if router_ip and not local.get("missing_namespace"):
            gateway = self.ping_from_node(vm_node, namespace, router_ip)
            if gateway.get("received"):
                self.layer("ping_gateway", "pass", router_ip=router_ip)
            else:
                self.layer("ping_gateway", "fail", router_ip=router_ip, error=gateway.get("error"))
                add_finding(self.report, "ERROR", "ROUTER_INTERFACE_UNREACHABLE", "The router's interface on the VM's subnet does not answer from inside the network", resource_type="port", resource_id=port["id"], router_ip=router_ip)
        if not remote_node:
            self.layer("ping_remote", "skipped", reason="no other compute has a VM on this network (no ovnmeta namespace to ping from)")
            return
        remote = self.ping_from_node(remote_node, namespace, vm_ip)
        if remote.get("missing_namespace"):
            self.layer("ping_remote", "skipped", reason=remote["error"])
        elif remote.get("received"):
            self.layer("ping_remote", "pass", node=remote_node, avg_rtt_ms=remote.get("avg_rtt_ms"))
        else:
            self.layer("ping_remote", "fail", node=remote_node, error=remote.get("error"))
            add_finding(self.report, "ERROR", "VM_UNREACHABLE_ACROSS_TUNNEL", "No echo reply from the VM when pinging from another compute through the Geneve tunnel", resource_type="port", resource_id=port["id"], from_node=remote_node, vm_node=vm_node, error=remote.get("error"))

    def check_fip(self, conn: Any, port: dict[str, Any]) -> None:
        fips = osclient.collect(self.report, "floating IPs", lambda: conn.network.ips(port_id=port["id"])) or []
        if not fips:
            self.layer("ping_floating_ip", "skipped", reason="no floating IP")
            return
        address = fips[0].get("floating_ip_address")
        result = icmp.ping(address, self.args.count, self.args.ping_timeout)
        if result.get("received"):
            self.layer("ping_floating_ip", "pass", address=address, avg_rtt_ms=result.get("avg_rtt_ms"))
        elif result.get("error"):
            self.layer("ping_floating_ip", "skipped", address=address, reason=f"cannot send ICMP from this host: {result['error']}")
        else:
            self.layer("ping_floating_ip", "fail", address=address)
            add_finding(self.report, "ERROR", "FLOATING_IP_UNREACHABLE", "No echo reply on the floating IP from this host", resource_type="floating_ip", resource_id=fips[0].get("id"), address=address)

    # ------------------------------------------------------------ driver
    def diagnose(self) -> list[str]:
        status = {name: layer["status"] for name, layer in self.layers.items()}
        notes = []
        if status.get("port_binding") == "fail":
            notes.append("OVN has not bound the VM port to its compute: check the ovs-ovn (ovn-controller) pod on that node before anything else.")
        if status.get("trace_east_west") == "fail" and status.get("ping_local") != "pass":
            notes.append("ovn-trace drops ICMP to the VM: the security groups do not allow ICMP from the metadata port IP. Pings cannot succeed until they do.")
        elif status.get("trace_east_west") == "fail" and status.get("ping_local") == "pass":
            notes.append("ovn-trace reports a drop but the real ping got replies; the simulated packet did not match the real one (conntrack state or an address set change). Trust the ping and re-check the trace excerpt.")
        elif status.get("trace_east_west") == "pass" and status.get("ping_local") == "fail":
            notes.append("Logical flows allow the ping but the VM does not answer on its own compute: the guest is down or firewalls ICMP, or the OVS flows on that node are stale (ovs-ovn pod).")
        if status.get("underlay") == "fail":
            notes.append("The VM's compute cannot reach the other compute's Geneve endpoint: check the tunnel network, routes, and firewalls. Cross-node traffic for every network depends on this.")
        elif status.get("ping_local") == "pass" and status.get("ping_remote") == "fail":
            notes.append("Local delivery works and the underlay answers, but traffic through the tunnel fails: check MTU, UDP 6081 between nodes, and the geneve interfaces in ovs-ovn.")
        if status.get("trace_north_south") == "fail":
            notes.append("The logical path to the external network is broken (router gateway, SNAT, or routes).")
        elif status.get("trace_north_south") == "pass" and status.get("ping_floating_ip") == "fail":
            notes.append("The logical path out is fine, but the floating IP does not answer from here: check the security group for ICMP from this host, the gateway chassis, and the physical upstream of the external network.")
        if status.get("trace_north_south") == "pass" and status.get("ping_floating_ip") != "pass":
            notes.append("VM egress is allowed by OVN; to prove the VM can really reach the outside, run active-tests/probe_vm_egress.py on this network.")
        if not notes and all(s in {"pass", "skipped"} for s in status.values()):
            notes.append("Every layer that could be tested passed.")
        return notes

    def run(self) -> dict[str, Any]:
        conn = osclient.connect(self.args.os_cloud, compute_api_version="2.53")
        try:
            server = conn.compute.find_server(self.args.server, ignore_missing=False, all_projects=True)
            server = conn.compute.get_server(server.id)
        except Exception as error:
            raise AuditError(f"server {self.args.server}: {common.sanitize_error(error)}") from error
        nova_host = server.compute_host
        self.report["scope"].update({"server_id": server.id, "server_name": server.name, "nova_host": nova_host, "status": server.status})
        if str(server.status).upper() != "ACTIVE":
            add_finding(self.report, "WARN", "SERVER_NOT_ACTIVE", f"Server status is {server.status}; results may not be meaningful", resource_type="server", resource_id=server.id)
        ports = osclient.collect(None, "server ports", lambda: conn.network.ports(device_id=server.id), required=True) or []
        if self.args.port:
            ports = [p for p in ports if p["id"] == self.args.port]
        if not ports:
            raise AuditError("the server has no Neutron ports")

        for port in ports:
            vm_ip, subnet_id = _pick_ip(port.get("fixed_ips") or [])
            if not vm_ip:
                add_finding(self.report, "WARN", "PORT_WITHOUT_IP", "Port has no fixed IP; skipped", resource_type="port", resource_id=port["id"])
                continue
            self.layers = {}
            self.log.info(f"port {port['id']} ({vm_ip}) on network {port['network_id']}")
            network_ports = osclient.collect(self.report, "network ports", lambda: conn.network.ports(network_id=port["network_id"])) or []
            metadata_port = next((p for p in network_ports if p.get("device_owner") == "network:distributed"), None)
            router_port = next(
                (p for p in network_ports if p.get("device_owner") in ROUTER_INTERFACE_OWNERS and any(f.get("subnet_id") == subnet_id for f in p.get("fixed_ips") or [])),
                None,
            )
            router = None
            router_ip = None
            if router_port:
                router_ip, _ = _pick_ip(router_port.get("fixed_ips") or [], subnet_id)
                try:
                    router = common.resource_dict(conn.network.get_router(router_port["device_id"]))
                except Exception as error:
                    common.add_error(self.report, "router", error)
            remote_node = self.args.remote_node
            if not remote_node:
                candidates = sorted(
                    {p.get("binding_host_id") for p in network_ports if (p.get("device_owner") or "").startswith("compute:") and p.get("binding_host_id") and _short(p.get("binding_host_id")) != _short(nova_host)}
                )
                remote_node = next((c for c in candidates if _short(c) in self.libvirt_pods), None)

            steps = (
                ("binding", lambda: self.check_binding(port, nova_host)),
                ("underlay", lambda: self.check_underlay(nova_host, remote_node)),
                ("trace", lambda: self.check_traces(port, vm_ip, metadata_port, router_port, router)),
                ("ping", lambda: self.check_pings(port, vm_ip, nova_host, remote_node, router_ip)),
                ("fip", lambda: self.check_fip(conn, port)),
            )
            for name, step in steps:
                if name in self.args.skip:
                    continue
                try:
                    step()
                except AuditError as error:
                    common.add_error(self.report, f"{name} ({port['id']})", error)
            self.report.setdefault("ports", {})[port["id"]] = {
                "ip": vm_ip,
                "network_id": port["network_id"],
                "vm_node": nova_host,
                "remote_vantage_node": remote_node,
                "layers": self.layers,
                "diagnosis": self.diagnose(),
            }
        layers = [layer["status"] for item in self.report.get("ports", {}).values() for layer in item["layers"].values()]
        return common.finalize(
            self.report,
            ports_checked=len(self.report.get("ports", {})),
            layers_passed=layers.count("pass"),
            layers_failed=layers.count("fail"),
            layers_skipped=layers.count("skipped"),
        )


def print_layers(report: dict[str, Any], args: argparse.Namespace) -> None:
    width = common.terminal_width(args.width)
    for port_id, item in report.get("ports", {}).items():
        print(f"Port {port_id}  ip={item['ip']}  network={item['network_id']}  vm_node={item['vm_node']}  remote_vantage={item['remote_vantage_node'] or '-'}")
        rows = [
            (name, layer["status"].upper(), ", ".join(f"{k}={common.display_cell(v)}" for k, v in layer.items() if k != "status"))
            for name, layer in item["layers"].items()
        ]
        print(common.render_table(("Layer", "Result", "Details"), rows, {"Layer": 20, "Result": 8, "Details": 110}, width))
        print("Diagnosis:")
        for note in item["diagnosis"]:
            print(f"  - {note}")
        print()


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    report = Checker(args, log).run()
    if args.format != "json":
        print_layers(report, args)
    return report


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
