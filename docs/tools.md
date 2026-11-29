# Tool usage

All tools accept `--format table|text|json`, `--quiet`, `--include-info`,
and `--exit-zero`, and use the exit codes in the README. Run `--help` on any
tool for its full set of options.

`OS_CLOUD` (or `--os-cloud`) selects an admin entry in `clouds.yaml`:

* **OSA**: on the deploy host, `/root/.config/openstack/clouds.yaml`. The
  utility host creates it; copy it to the deploy host if it is missing.
* **Genestack**: on the controller, `/root/.config/openstack/clouds.yaml`,
  cloud `default`.

## Service and resource health (API only, both deployments)

```bash
python3 scripts/service_health_audit.py                      # services, agents, ghost computes
python3 scripts/service_health_audit.py --check-endpoints --interface internal
python3 scripts/stuck_resources_audit.py                     # BUILD/ERROR/task_state > 1h, volumes, snapshots, backups
python3 scripts/stuck_resources_audit.py --min-age-hours 4 --skip backups
python3 scripts/deleted_project_leftovers_audit.py --format json > leftovers.json
python3 scripts/neutron_port_audit.py --include-info         # INFO = unassociated floating IPs, unused ports
```

## Networking

openstack-ansible with ML2/OVS or Linux bridge:

```bash
python3 scripts/network_agent_audit.py --dhcp-agents-per-network 2
```

Genestack (Kube-OVN + ML2/OVN), from the controller (needs `kubectl ko`):

```bash
python3 genestack/ovn_chassis_audit.py --os-cloud default
```

To check why one VM is or is not reachable, and to prove real egress with a
probe VM, see [vm-connectivity.md](vm-connectivity.md):

```bash
python3 genestack/vm_connectivity_check.py <server>
python3 active-tests/probe_vm_egress.py --network <net> --image cirros --flavor m1.tiny   # dry run
```

`ovn_chassis_audit.py` looks at the OVN southbound DB, chassis, gateways, and
raft. It does not repeat Genestack's `ops-tools/ovn` checks (Neutron vs
northbound ports, routers, NAT, ACLs, and Kube-OVN IP CRDs); run those
separately.

## Placement

```bash
python3 scripts/placement_allocation_audit.py            # allocations vs Nova hypervisors
python3 scripts/placement_capacity_audit.py --expected-ratio VCPU=4.0 --expected-ratio MEMORY_MB=1.0
```

`placement_allocation_audit.py` maps hypervisors to Placement compute
providers. It reports servers allocated to the wrong or to multiple
compute-provider trees, and live servers missing their expected allocation.
Consumers absent from Nova are reported as orphan candidates. Migration
consumers can be legitimate, so confirm with `nova-manage placement audit`
before cleaning up. In `--project-id` mode, orphan candidates are suppressed
because Placement allocations carry no project ID. Defaults: compute
microversion 2.53 and placement 1.28, both available on Zed and later.

## Nova/Cinder attachment IDs

```bash
python3 scripts/cinder_nova_attachment_audit.py \
  --nova-api-db-url-file ~/.os-audit/nova_api.url \
  --cinder-db-url-file ~/.os-audit/cinder.url
# Genestack from the controller: add --cell-db-host-override <mariadb ClusterIP>
```

This compares Nova `block_device_mapping.attachment_id` and Cinder
`volume_attachment.id` for every attached volume, across every cell
discovered from `nova_api` (including cell0). It checks instance and volume
UUIDs on both sides, `bdm_uuid` and `attachment_id` from compute microversion
2.89+, soft-deleted and duplicate rows, and database-only records.

* Servers that are migrating, resizing, rebuilding, or attaching/detaching
  are reported as WARN with `SERVER_IN_TRANSITIONAL_STATE`, because those
  operations hold extra attachments while they run.
* Only servers with active volume BDM rows are queried through the Compute
  API. Use `--full-api-scan` to query every server.
* `--project-id` limits the audit to one project. `OS_PROJECT_ID` is
  deliberately ignored.

## Glance images

```bash
python3 scripts/glance_image_audit.py                              # missing + unused
python3 scripts/glance_image_audit.py --check zombie --store file --file-path /var/lib/glance/images
python3 scripts/glance_image_audit.py --check zombie --store rbd --rbd-pool images --rbd-id glance
python3 scripts/glance_image_audit.py --check zombie --store rbd --rbd-pool images \
  --rbd-command "kubectl -n rook-ceph exec deploy/rook-ceph-tools -- rbd"           # Genestack + Rook
python3 scripts/glance_image_audit.py --check zombie --store swift --swift-cloud glance-store
```

To restore missing images, see [remediation.md](remediation.md).

## Instance directories

See [nova_instance_audit.md](nova_instance_audit.md).

## iSCSI and multipath

```bash
# openstack-ansible
ansible-playbook -i /opt/openstack-ansible/inventory/dynamic_inventory.py playbooks/collect_iscsi.yml
# Genestack
python3 genestack/collect_iscsi.py

python3 scripts/iscsi_session_audit.py --collection-dir audit-data/iscsi --os-cloud default
```

With `--os-cloud`, sessions whose target IQN names a Cinder volume
(`...:volume-<uuid>`, the LVM/LIO convention) are checked against the
volumes attached on that compute. The tool never logs out sessions.

## Version drift

```bash
# openstack-ansible (all physical hosts)
ansible-playbook -i /opt/openstack-ansible/inventory/dynamic_inventory.py playbooks/version_report.yml
# Genestack
python3 genestack/collect_versions.py --exec-versions

python3 scripts/version_drift_report.py --collection-dir audit-data/versions --show-hosts
```

## Databases and RabbitMQ

```bash
python3 scripts/db_soft_delete_report.py --nova-api-db-url-file ~/.os-audit/nova_api.url \
  --db-url-file ~/.os-audit/cinder.url --db-url-file ~/.os-audit/glance.url
python3 scripts/mariadb_health_audit.py --db-url-file ~/.os-audit/mariadb-nodes.url --expected-nodes 3
python3 scripts/rabbitmq_audit.py --url http://<host>:15672 --password-file ~/.os-audit/rabbitmq.pw
```

For credentials, see [database-access.md](database-access.md) and
[rabbitmq-access.md](rabbitmq-access.md).

## Kubernetes (Genestack)

```bash
python3 genestack/k8s_health_audit.py                         # includes `helm list` and chart-version drift
python3 genestack/k8s_health_audit.py --check-namespace openstack --restart-threshold 5
```

## Pre-deploy

```bash
python3 pre-deploy/egress_check.py --profile osa --proxy http://10.0.0.1:3128
python3 pre-deploy/egress_check.py --profile genestack
python3 pre-deploy/egress_check.py --urls-file site-mirrors.txt --replace     # only your own list
```
