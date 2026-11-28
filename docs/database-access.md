# Database access

These tools read OpenStack databases:

* `cinder_nova_attachment_audit.py`
* `db_soft_delete_report.py`
* `mariadb_health_audit.py`
* `remediation/fix_backing_image.py`, which also writes

Each tool takes SQLAlchemy URLs such as
`mysql+pymysql://user:password@host:3306/nova?charset=utf8`.

## How the tools take URLs

The tools accept URLs from these sources, in order of preference:

1. **`--<name>-db-url-file PATH`**: a file with one URL per line (`#`
   comments allowed). The URL does not end up in shell history or the
   process list. The tools warn if the file is readable by group or other.
2. **An environment variable** (`NOVA_API_DB_URL`, `NOVA_DB_URL`,
   `CINDER_DB_URL`, `GLANCE_DB_URL`).
3. **`--<name>-db-url URL`**: works, but any local user can read it from the
   process list, so the tools print a warning.

Passwords are never printed; error messages redact them.

`--nova-api-db-url-file` points at the `nova_api` database. The tools read
`cell_mappings` from it to find every cell database, including `cell0`. If
the hosts stored there cannot be resolved from where you run the tool, add
`--cell-db-host-override HOST[:PORT]`.

## Safest option: a dedicated read-only account

Using the service accounts (`nova`, `cinder`, ...) works, because sessions are
forced read-only. A separate account that only has `SELECT` is safer, though.
It cannot write even if a bug or a typo slips through, its password can be
rotated without touching the services, and it shows up clearly in the
processlist and audit logs.

```sql
-- Restrict the host part to the deploy host / controller / pod CIDR.
CREATE USER 'os_audit'@'172.29.236.%' IDENTIFIED BY '<generated password>';
GRANT SELECT ON `nova`.*       TO 'os_audit'@'172.29.236.%';
GRANT SELECT ON `nova_api`.*   TO 'os_audit'@'172.29.236.%';
GRANT SELECT ON `nova_cell0`.* TO 'os_audit'@'172.29.236.%';
GRANT SELECT ON `cinder`.*     TO 'os_audit'@'172.29.236.%';
GRANT SELECT ON `glance`.*     TO 'os_audit'@'172.29.236.%';
-- mariadb_health_audit.py: processlist/InnoDB transactions and replica status
GRANT PROCESS ON *.* TO 'os_audit'@'172.29.236.%';
GRANT SLAVE MONITOR ON *.* TO 'os_audit'@'172.29.236.%';   -- MariaDB 10.5+
-- GRANT REPLICATION CLIENT ON *.* TO ...;                  -- MariaDB < 10.5 / MySQL
```

Galera replicates `CREATE USER` and `GRANT` to every node. On Genestack you can
manage the account declaratively instead, with the mariadb-operator `User` and
`Grant` resources (`k8s.mariadb.com/v1alpha1`) and a password Secret.

Note: `cell_mappings` stores the Nova service account's URL. Cell discovery
gives you the `nova` credentials, not `os_audit`. To use `os_audit` for the
cells too, pass each cell with `--nova-db-url-file` instead of discovering
them.

## openstack-ansible (deploy host)

The deploy host can reach Galera through the internal VIP (`galera_address`
defaults to `internal_lb_vip_address`). The service passwords are in
`/etc/openstack_deploy/user_secrets.yml`:

| Database | User | Secret key |
| --- | --- | --- |
| `nova` (cell1), `nova_cell0` | `nova` | `nova_container_mysql_password` |
| `nova_api` | `nova_api` | `nova_api_container_mysql_password` |
| `cinder` | `cinder` | `cinder_container_mysql_password` |
| `glance` | `glance` | `glance_container_mysql_password` |

If `user_secrets.yml` is encrypted with ansible-vault, read it with
`ansible-vault view` instead of `cat`. Build the files without echoing
passwords:

```bash
umask 077; mkdir -p ~/.os-audit
VIP=$(awk '/internal_lb_vip_address:/ {print $2}' /etc/openstack_deploy/openstack_user_config.yml)
secret() { awk -v k="$1:" '$1 == k {print $2}' /etc/openstack_deploy/user_secrets.yml; }
# URL-encode the password in case it contains @ : / etc.
enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

echo "mysql+pymysql://nova_api:$(enc "$(secret nova_api_container_mysql_password)")@${VIP}:3306/nova_api?charset=utf8" > ~/.os-audit/nova_api.url
echo "mysql+pymysql://cinder:$(enc "$(secret cinder_container_mysql_password)")@${VIP}:3306/cinder?charset=utf8"       > ~/.os-audit/cinder.url
echo "mysql+pymysql://glance:$(enc "$(secret glance_container_mysql_password)")@${VIP}:3306/glance?charset=utf8"       > ~/.os-audit/glance.url
```

`mariadb_health_audit.py` needs one URL per Galera node, which means the
infra hosts' management addresses, not the VIP. Use an account with
`PROCESS`, for example `os_audit` above, or `root` from `galera_root_password`
for a one-off check.

If Galera requires TLS (`galera_use_ssl`), append
`&ssl_ca=/path/to/ca.pem` to each URL.

## Genestack (controller)

MariaDB runs in the `openstack` namespace (mariadb-operator). The service
is `mariadb-cluster-primary`; its ClusterIP is reachable from the
controller. The passwords are Kubernetes Secrets:

| Database | User | Secret (key) |
| --- | --- | --- |
| `nova`, `nova_api`, `nova_cell0` | `nova` | `nova-db-password` (`password`) |
| `cinder` | `cinder` | `cinder-db-password` (`password`) |
| `glance` | `glance` | `glance-db-password` (`password`) |
| all (admin) | `root` | `mariadb` (`root-password`) |

```bash
umask 077; mkdir -p ~/.os-audit
DBIP=$(kubectl -n openstack get svc mariadb-cluster-primary -o jsonpath='{.spec.clusterIP}')
pw() { kubectl -n openstack get secret "$1" -o jsonpath="{.data.${2:-password}}" | base64 -d; }
enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

echo "mysql+pymysql://nova:$(enc "$(pw nova-db-password)")@${DBIP}:3306/nova_api?charset=utf8" > ~/.os-audit/nova_api.url
echo "mysql+pymysql://cinder:$(enc "$(pw cinder-db-password)")@${DBIP}:3306/cinder?charset=utf8" > ~/.os-audit/cinder.url

# Cells stored in nova_api point at mariadb-cluster-primary, which only
# resolves inside the cluster:
python3 scripts/cinder_nova_attachment_audit.py \
  --nova-api-db-url-file ~/.os-audit/nova_api.url \
  --cell-db-host-override "$DBIP" \
  --cinder-db-url-file ~/.os-audit/cinder.url
```

For `mariadb_health_audit.py`, write one URL per pod IP
(`kubectl -n openstack get pods -l app.kubernetes.io/name=mariadb -o wide`).

### Vaulted secrets

When secrets are managed by Vault through the vault-secrets-operator, the
operator still syncs them into Kubernetes Secrets, so the commands above work
unchanged. If a secret exists only in Vault, read it with
`vault kv get -field=password <path>` in place of `pw`. The URL file stays the
only place the password lands.

Remove the URL files when you are done, or keep them in a directory that
only your user can read. `*.url` is in `.gitignore` so they are never
committed by accident.
