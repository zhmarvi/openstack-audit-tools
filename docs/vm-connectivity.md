# VM connectivity on Genestack (Kube-OVN + ML2/OVN)

Two tools answer "can this VM be reached inside its network, and can it get
out?":

| Tool | Changes anything? | What it proves |
| --- | --- | --- |
| `genestack/vm_connectivity_check.py` | No. It runs `ovn-trace` and sends pings. | Port binding, the Geneve underlay, the logical path in both directions, real reachability inside the network (on the VM's compute and across the tunnel), and the floating IP. |
| `active-tests/probe_vm_egress.py` | Yes. It boots and deletes a probe VM. | That a VM on the network really reaches the gateway, metadata, external IPs, DNS, and HTTP. |

Both run from the Genestack controller with an admin `clouds.yaml` and
kubectl access.

## vm_connectivity_check.py

```bash
python3 genestack/vm_connectivity_check.py <server-id-or-name>
python3 genestack/vm_connectivity_check.py <server> --external-ip 1.1.1.1 --remote-node compute-07
python3 genestack/vm_connectivity_check.py <server> --format json > conn.json
```

It checks each of the server's ports, layer by layer:

| Layer | How | Failure means |
| --- | --- | --- |
| `port_binding` | Southbound `Port_Binding` for the VM port, compared with the Nova host | ovn-controller on the compute has not claimed the port: check the `ovs-ovn` pod on that node. |
| `underlay` | Ping from the VM's compute (host network, inside the libvirt pod) to the Geneve `Encap` IP of a second compute | The tunnel network between computes is broken, which affects every network. |
| `trace_east_west` | `ovn-trace` of ICMP from the network's metadata port to the VM | A security group drops ICMP from that address; the trace excerpt names the ACL stage. |
| `trace_north_south` | `ovn-trace` of ICMP from the VM to `--external-ip` through the router and SNAT | The router, gateway, SNAT, or route to the external network is missing. |
| `ping_local` | Real ping from `ovnmeta-<network>` on the VM's compute | The VM does not answer even locally: the guest is down or firewalls ICMP, or the flows on that node are stale. |
| `ping_gateway` | Real ping from the same namespace to the router's interface IP | The first L3 hop is broken. |
| `ping_remote` | Real ping from `ovnmeta-<network>` on another compute that has a VM on the network | Traffic across the Geneve tunnel fails: check MTU, UDP 6081, and the tunnel interfaces. |
| `ping_floating_ip` | Ping of the floating IP from the controller | North-south inbound is broken, or a security group blocks ICMP from the controller. |

After the layer table, a **Diagnosis** section explains how the results fit
together. For example, a trace that passes with a ping that fails points at
the guest or stale flows, not at security groups.

How it reaches the nodes without SSH:

* **OVN databases:** `kubectl exec` into the Ready `ovn-central` pod
  (labelled `ovn-sb-leader=true`, in `kube-system`), the same way the
  `kubectl ko` plugin does.
* **Network namespaces:** `kubectl exec` into the node's libvirt pod. It runs
  as root and mounts the host's `/run` (with propagation), so it can see the
  `ovnmeta-*` namespaces that the Neutron OVN metadata agent creates. The
  metadata agent pod itself runs as uid 42424 and cannot enter namespaces.
* **Pings:** the libvirt image has no `ping` binary. The tool sends ICMP
  with a small Python pinger (`openstack_audit/icmp.py`) run by the image's
  Python 3.

Limits:

* `ovnmeta-<network>` exists only on computes that host a VM on that
  network, and only when OVN metadata is enabled. `ping_remote` is skipped
  when the VM is the only one on its network. Use `--remote-node` to pick a
  specific compute.
* Pings need the VM's security groups to allow ICMP from the metadata port
  IP (east-west) and from the controller (floating IP). The trace layers tell
  a missing rule apart from a datapath fault.
* The VM's own outbound traffic cannot be observed without guest access.
  `trace_north_south` shows whether OVN allows it; the probe proves it.

## probe_vm_egress.py (active test)

```bash
# Dry run: validates the inputs and prints the plan
python3 active-tests/probe_vm_egress.py --network <net> --image cirros --flavor m1.tiny

# Run it: boots osaudit-probe-<id>, reads results from the console, deletes it
python3 active-tests/probe_vm_egress.py --network <net> --image cirros --flavor m1.tiny \
  --target 8.8.8.8 --dns-name opendev.org --http-url https://opendev.org \
  --execute --yes-im-really-sure

# Pin to one compute (admin), or create the probe in a tenant's project
#   --compute-host compute-07     --project-id <project>

# Remove leftovers (dry run first)
python3 active-tests/probe_vm_egress.py --cleanup-stale
python3 active-tests/probe_vm_egress.py --cleanup-stale --execute --yes-im-really-sure
```

The probe's user-data script tests the default gateway, the metadata service,
ping to each `--target`, DNS for each `--dns-name`, and HTTP for each
`--http-url`. It writes `OSAUDIT check=... result=ok|fail` lines to the
serial console, and the tool reads them back with the console-log API. No
floating IP, keypair, or SSH is needed.

The guardrails follow the same standard as [remediation.md](remediation.md):

* nothing runs without `--execute --yes-im-really-sure`;
* one probe per run;
* the probe is tagged with metadata `osaudit=probe`, `created_by`, and
  `expires_at`;
* the probe is always deleted and the deletion is verified (`--keep`
  overrides this);
* inputs are validated before they reach the user-data;
* every step is written to `remediation-backups/probe_vm_egress.jsonl`.

If deletion fails, the tool exits 3; clean up with `--cleanup-stale`.

Image requirements: anything that runs a `#!/bin/sh` user-data script and has
`ip`, `ping`, `nslookup`, and `curl` or `wget`. CirrOS 0.6 and the standard
Ubuntu cloud images work. The probe uses the project's `default` security
group unless `--security-group` is given; it needs egress allowed, which
the default group does.
