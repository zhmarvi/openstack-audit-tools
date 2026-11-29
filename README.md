# openstack-audit-tools

Admin tools for finding discrepancies in OpenStack clouds that the upstream
`nova-manage`/`cinder-manage` checks miss, plus a small set of remediation
tools with guardrails.

Supported deployments:

| Deployment | Releases | Where to run |
| --- | --- | --- |
| openstack-ansible (OSA), services on bare metal | Zed (2022.2) and later | the deploy host |
| Genestack (Kube-OVN, openstack-helm) | 2024.1 (Caracal) to 2026.1 (Gazpacho) | the Genestack controller (kubectl access), or as CronJobs |

The tools need Python 3.8+ and admin credentials for the cloud (`clouds.yaml`).

## Layout

| Path | Contents |
| --- | --- |
| `scripts/` | Read-only audits. They work on both deployments (OpenStack APIs, databases, RabbitMQ) or analyze collected JSON. |
| `playbooks/` | Read-only Ansible collectors for OSA hosts. They write JSON to `audit-data/`. |
| `genestack/` | Read-only Genestack tools that use `kubectl` (no SSH), including collectors that write the same JSON as the playbooks. |
| `pre-deploy/` | Checks to run before a deployment or upgrade. |
| `remediation/` | Tools that change things. Dry run by default, with guardrails. See [docs/remediation.md](docs/remediation.md). |
| `active-tests/` | Tests that create short-lived resources (probe VMs) and always clean up. Same guardrails as remediation. |
| `deploy/genestack/` | Container image and suspended CronJobs for the read-only audits. See [docs/genestack-cronjobs.md](docs/genestack-cronjobs.md). |
| `openstack_audit/` | Shared library (output, exit codes, DB, kubectl). |
| `docs/` | Usage and access guides. |

## Tools

| Tool | What it finds | OSA | Genestack |
| --- | --- | --- | --- |
| `scripts/service_health_audit.py` | Down/disabled/forced-down services, ghost compute services, dead agents, unreachable endpoints | yes | yes |
| `scripts/stuck_resources_audit.py` | Servers in BUILD/ERROR/task_state over 1h, stuck or inconsistent volumes, snapshots, and backups | yes | yes |
| `scripts/deleted_project_leftovers_audit.py` | Resources owned by deleted (or disabled) projects | yes | yes |
| `scripts/neutron_port_audit.py` | Ports of deleted servers, binding failures and host mismatches, duplicate IPs, dangling floating IPs | yes | yes |
| `scripts/network_agent_audit.py` | ML2/OVS and Linux bridge: L2 agent coverage, DHCP and L3/HA router scheduling | yes | n/a (OVN) |
| `genestack/ovn_chassis_audit.py` | OVN southbound: stale/duplicate chassis, gateway redundancy, VM port chassis vs Nova host, raft health | OSA+OVN* | yes |
| `scripts/placement_allocation_audit.py` | Placement allocations vs Nova hypervisors, orphan consumers | yes | yes |
| `scripts/placement_capacity_audit.py` | Over-capacity providers, allocation-ratio drift, no reserved memory, stale providers | yes | yes |
| `scripts/cinder_nova_attachment_audit.py` | Nova BDM vs Cinder attachment ID mismatches (every cell) | yes | yes |
| `scripts/glance_image_audit.py` | Instances with missing images, unused images, orphaned image data in stores | yes | yes |
| `scripts/nova_instance_audit.py` | Stale, orphaned, and duplicate `/var/lib/nova/instances` directories | `playbooks/audit_instances.yml` | `genestack/collect_instances.py` |
| `scripts/iscsi_session_audit.py` | Failed/stale iSCSI sessions, failed multipath paths, sessions for unattached volumes | `playbooks/collect_iscsi.yml` | `genestack/collect_iscsi.py` |
| `scripts/version_drift_report.py` | Kernel, package, venv, and image version drift per host role | `playbooks/version_report.yml` | `genestack/collect_versions.py` |
| `scripts/db_soft_delete_report.py` | Soft-deleted row build-up and unpurged shadow tables | yes | yes |
| `scripts/mariadb_health_audit.py` | Galera/replication health, connection use, long queries/transactions, schema issues | yes | yes |
| `scripts/rabbitmq_audit.py` | Partitions, alarms, resource use, queue backlogs, queues without consumers, quorum health | yes | yes |
| `genestack/vm_connectivity_check.py` | Why one VM is or is not reachable: port binding, Geneve underlay, ovn-trace, pings from inside its network, floating IP | n/a | yes |
| `active-tests/probe_vm_egress.py` | Boots a probe VM to prove real egress (gateway, metadata, ping, DNS, HTTP), then deletes it | yes | yes |
| `genestack/k8s_health_audit.py` | Node, pod, workload, job, PVC, operator CR, and Helm release health | n/a | yes |
| `pre-deploy/egress_check.py` | Unreachable package, image, chart, and source URLs (with or without a proxy) | yes | yes |
| `remediation/fix_backing_image.py` | Restores a deleted Glance image from an instance's backing file | yes (ssh) | yes (kubectl) |

\* Needs `kubectl ko`; on OSA with OVN use `ovn-sbctl` directly via `--ko-command`.

Usage examples for each tool, on both deployments, are in [docs/tools.md](docs/tools.md).
VM connectivity testing is described in [docs/vm-connectivity.md](docs/vm-connectivity.md).

## Quick start

```bash
git clone <this repo> && cd openstack-audit-tools
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export OS_CLOUD=default          # admin cloud entry in clouds.yaml

python3 scripts/service_health_audit.py
python3 scripts/stuck_resources_audit.py --min-age-hours 1
python3 scripts/deleted_project_leftovers_audit.py --format json > leftovers.json
```

Database-backed tools read connection URLs from files rather than the
command line. To build those files on OSA and Genestack, and to create a
read-only database account, see
[docs/database-access.md](docs/database-access.md).

## Conventions

Every tool follows the same conventions:

* `--format table|text|json`. JSON goes to stdout and progress messages go to
  stderr. `--quiet` hides progress, and `--include-info` shows INFO findings
  in table/text output.
* Findings have a severity (`ERROR`, `WARN`, `INFO`), a stable `code`, a
  resource, and details. JSON reports carry `schema_version`.
* The exit codes match Genestack ops-tools:

  | Code | Meaning |
  | --- | --- |
  | 0 | no actionable findings |
  | 1 | the tool could not complete; the result is incomplete |
  | 2 | findings (WARN/ERROR); for remediation, a dry run found work |
  | 3 | remediation with `--execute` had at least one failure |

  `--exit-zero` turns 2 into 0 for wrappers that only care about errors.
* Audits never change anything. Database sessions are set read-only on
  connect, so the database rejects writes even if the account could write.
