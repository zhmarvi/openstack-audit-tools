# RabbitMQ access for rabbitmq_audit.py

`rabbitmq_audit.py` uses the RabbitMQ management HTTP API. It reads the
password from `--password-file` or the `RABBITMQ_PASSWORD` environment
variable, never from the command line.

## Recommended: a monitoring user

The `monitoring` tag gives read access to nodes, connections, and channels.
Queues are visible only in vhosts the user can access. Granting vhost access
with empty permission patterns allows listing without any right to
configure, write, or read messages:

```bash
rabbitmqctl add_user os_audit '<generated password>'
rabbitmqctl set_user_tags os_audit monitoring
for vhost in $(rabbitmqctl list_vhosts --quiet --no-table-headers); do
  rabbitmqctl set_permissions -p "$vhost" os_audit '^$' '^$' '^$'
done
```

Run this on one cluster node. On Genestack, run it inside a RabbitMQ pod:
`kubectl -n openstack exec rabbitmq-server-0 -- rabbitmqctl ...`.

## openstack-ansible

Run the audit against one RabbitMQ host. OSA enables TLS on the management
listener by default (`rabbitmq_management_ssl: true`, port 15671). Pass the
OSA root CA from `/etc/openstack_deploy/pki/roots/`:

```bash
umask 077; printf '%s' '<password>' > ~/.os-audit/rabbitmq.pw
python3 scripts/rabbitmq_audit.py --url https://172.29.236.101:15671 \
  --user os_audit --password-file ~/.os-audit/rabbitmq.pw \
  --ca-file /etc/openstack_deploy/pki/roots/<root>/certs/<root>.crt \
  --expected-nodes 3
```

## Genestack

The cluster is the `rabbitmq` RabbitmqCluster in the `openstack` namespace.
The management API is on the `rabbitmq` service, port 15672. The operator's
admin user is in the `rabbitmq-default-user` secret; the CronJob uses that
secret.

```bash
RIP=$(kubectl -n openstack get svc rabbitmq -o jsonpath='{.spec.clusterIP}')
export RABBITMQ_USER=$(kubectl -n openstack get secret rabbitmq-default-user -o jsonpath='{.data.username}' | base64 -d)
export RABBITMQ_PASSWORD=$(kubectl -n openstack get secret rabbitmq-default-user -o jsonpath='{.data.password}' | base64 -d)
python3 scripts/rabbitmq_audit.py --url "http://${RIP}:15672" --expected-nodes 3
```
