# Running the audits as Genestack CronJobs

`deploy/genestack/` runs the read-only audits on a schedule inside the
cluster, following the Genestack ops-tools conventions:

* every CronJob is created with `suspend: true`;
* `concurrencyPolicy: Forbid`, 7 successful and 7 failed Jobs kept, and
  `ttlSecondsAfterFinished` of one week;
* JSON output goes to the Job log, and exit code 2 (findings) is turned into
  success so the Job completes and its log is kept for review. Exit code 1
  (the audit could not run) still fails the Job.

Containers run as non-root with a read-only root filesystem and all
capabilities dropped. The ServiceAccount has read-only cluster access, used
only by `k8s-health`, and no access to Secrets.

| CronJob | Tool | Schedule | Needs |
| --- | --- | --- | --- |
| `openstack-audit-service-health` | service_health_audit | hourly | clouds |
| `openstack-audit-stuck-resources` | stuck_resources_audit (1h threshold) | hourly | clouds |
| `openstack-audit-mariadb-health` | mariadb_health_audit | hourly | db URLs |
| `openstack-audit-rabbitmq` | rabbitmq_audit | hourly | `rabbitmq-default-user` |
| `openstack-audit-k8s-health` | k8s_health_audit (Helm checks off) | hourly | RBAC |
| `openstack-audit-neutron-ports` | neutron_port_audit | every 6h | clouds |
| `openstack-audit-placement-allocations` | placement_allocation_audit | every 6h | clouds |
| `openstack-audit-placement-capacity` | placement_capacity_audit | every 6h | clouds |
| `openstack-audit-deleted-project-leftovers` | deleted_project_leftovers_audit | daily | clouds |
| `openstack-audit-cinder-nova-attachments` | cinder_nova_attachment_audit | daily | clouds, db URLs |
| `openstack-audit-db-soft-delete` | db_soft_delete_report | weekly | db URLs |

Collectors that use `kubectl exec` (instance directories, iSCSI) are not
scheduled. They need `pods/exec`, which is a much broader permission. Run
them from the controller.

## 1. Build and push the image

From the repository root:

```bash
podman build -f deploy/genestack/Containerfile -t registry.example.com/openstack-audit-tools:2026.1 .
podman push registry.example.com/openstack-audit-tools:2026.1
```

Set `newName`/`newTag` in `deploy/genestack/kustomization.yaml` to match.

## 2. Create the secrets

OpenStack credentials. Genestack's admin `clouds.yaml` uses the cloud name
`default`:

```bash
kubectl -n openstack create secret generic openstack-audit-clouds \
  --from-file=clouds.yaml=/root/.config/openstack/clouds.yaml
```

Database URLs, built as in [database-access.md](database-access.md). Inside
the cluster, use the service name instead of the ClusterIP:
`mariadb-cluster-primary.openstack.svc.cluster.local`. In that case
`--cell-db-host-override` is not needed.

```bash
kubectl -n openstack create secret generic openstack-audit-db-urls \
  --from-file=nova_api.url=$HOME/.os-audit/nova_api.url \
  --from-file=cinder.url=$HOME/.os-audit/cinder.url \
  --from-file=glance.url=$HOME/.os-audit/glance.url \
  --from-file=mariadb-nodes.url=$HOME/.os-audit/mariadb-nodes.url
```

The RabbitMQ CronJob reads the existing `rabbitmq-default-user` secret.

## 3. Apply, then enable one CronJob at a time

```bash
kubectl apply -k deploy/genestack
kubectl -n openstack create job --from=cronjob/openstack-audit-service-health audit-test-1
kubectl -n openstack logs -f job/audit-test-1
kubectl -n openstack patch cronjob openstack-audit-service-health --type merge -p '{"spec":{"suspend":false}}'
```

## 4. Review results

```bash
kubectl -n openstack get jobs -l app.kubernetes.io/name=openstack-audit-tools
kubectl -n openstack logs job/<job-name> | jq '.summary, (.findings[] | select(.severity != "INFO"))'
```

## Open points to confirm on the first run

* The `rabbitmq` service name and port: `kubectl -n openstack get svc rabbitmq`.
* Whether the cluster's network policies allow the audit pods to reach
  MariaDB, RabbitMQ, and the OpenStack internal endpoints.
* That the `default` cloud in `clouds.yaml` uses endpoints reachable from
  pods (`interface: internal`).
