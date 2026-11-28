# Nova instance directory audit

This is a report-only audit of `/var/lib/nova/instances` across a compute
fleet. It runs in three steps:

1. Collect directory, mount, and libvirt evidence from every compute:
   * openstack-ansible: `playbooks/audit_instances.yml`, run over SSH with
     `nova-compute` and libvirt on the host;
   * Genestack: `genestack/collect_instances.py`, which uses `kubectl exec`
     into each libvirt pod and needs no SSH.
   Both write one JSON file per compute to `audit-data/instances/`, in the
   same schema.
2. Export active and deleted server records with the OpenStack client.
3. Correlate both with `scripts/nova_instance_audit.py`.

The audit never deletes, renames, or changes a directory.

## 1. Collect

openstack-ansible, from the repository root on the deploy host:

```bash
ansible-playbook -i /opt/openstack-ansible/inventory/dynamic_inventory.py \
  playbooks/audit_instances.yml
# Optional overrides:
#   -e nova_compute_group=nova_compute -e instances_path=/var/lib/nova/instances
#   -e collect_directory_sizes=true    (runs du; slow on large local disks)
#   -e virsh_command="virsh -c qemu:///system"
```

Genestack, from the controller:

```bash
python3 genestack/collect_instances.py                    # every node with a libvirt pod
python3 genestack/collect_instances.py --node compute-01 --collect-directory-sizes
```

If a compute's libvirt query fails, the collection records it and the
analyzer classifies that compute's directories as `INCOMPLETE_LIBVIRT_DATA`;
none of them is called stale. Collections made before this fix reported
`libvirt_rc=0` even when `virsh` failed. The analyzer also reads the in-band
`VIRSH_RC` line, so those older files are handled correctly too.

## 2. Export Nova state

Use an admin credential so host attributes and all projects are visible:

```bash
openstack server list --all-projects --long --limit -1 -f json > control-servers.json
openstack server list --all-projects --deleted --long --limit -1 -f json > control-deleted-servers.json
```

Genestack runs Nova's archive CronJob, and OSA sites often run
`archive_deleted_rows` too. Archived servers no longer appear in the
`--deleted` listing, so their directories are classified as having no Nova
record.

## 3. Analyze

```bash
python3 scripts/nova_instance_audit.py \
  --compute-dir audit-data/instances \
  --servers control-servers.json \
  --deleted control-deleted-servers.json \
  --findings-only --format table

python3 scripts/nova_instance_audit.py --compute-dir audit-data/instances \
  --servers control-servers.json --deleted control-deleted-servers.json \
  --min-age-days 14 --format csv > instance-directory-audit.csv
```

Exit status: 0 no findings, 1 error or incomplete collection (see the
warnings), 2 findings.

## Classifications

| Classification | Meaning |
| --- | --- |
| `LIVE_OR_STOPPED` | Nova's host matches a libvirt domain on this compute. |
| `EXPECTED_RESIZE` | A `_resize` directory exists while Nova reports a resize, migration, or verify state. |
| `STALE_ORPHAN_CANDIDATE` | No Nova record and no libvirt domain, and older than `--min-age-days`. |
| `STALE_DELETED_INSTANCE_CANDIDATE` | The Nova record is deleted, there is no libvirt domain, and it is old enough. |
| `STALE_DELETE_CANDIDATE` | An old `_del` directory with no libvirt domain and no deletion in progress. |
| `DUPLICATE_NONOWNER_CANDIDATE` | The same UUID is on local storage on several computes, and another compute holds the only active libvirt/Nova-host match. |
| `INCOMPLETE_LIBVIRT_DATA` | The libvirt collection failed, so no stale decision is safe. |
| `REVIEW_*`, `RECENT_*` | Needs a human look; see the `reasons` column. |

The default age threshold is seven days. It is a safety filter, not proof
that a directory is stale. Before removing a candidate, verify that the path
is not shared, no process has it open, no libvirt XML references it, and no
migration, evacuation, resize, rebuild, or deletion is still running.
