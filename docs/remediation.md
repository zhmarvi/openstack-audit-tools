# Remediation tools

`remediation/` holds the tools that **change** a cloud. Everything else in the
repository is read-only. Remediation tools are not shipped in the CronJob
image and must be run by hand.

## Guardrail standard

Every remediation tool in this directory must do the following:

1. **Dry run by default.** Without `--execute` the tool runs every check it
   would run for real, reports what it would change, and changes nothing.
   A dry run that finds work exits 2.
2. **Ask for confirmation twice.** `--execute` is refused unless
   `--yes-im-really-sure` is also given.
3. **Limit blast radius.** A `--max-*` limit (default 1) caps how many
   objects one run may change. Raise it deliberately.
4. **Allow one run at a time.** A lock file prevents concurrent runs.
5. **Back up before changing.** It writes the exact rows/objects it will
   modify to a backup directory (mode 0600) before the first change.
6. **Keep an audit log.** It appends every step (start, backup, change,
   rollback, result) to a JSON-lines log with timestamps and the invoking
   user.
7. **Verify, then roll back on failure.** It checks the result after the
   change, and if anything fails it automatically undoes what it can and
   prints manual steps for what it cannot.
8. **Use the same exit codes.** 0 done or nothing to do, 1 error before any
   change, 2 dry run found work, 3 `--execute` and at least one item failed.

Find candidates with the matching read-only audit first, review them, then
run the remediation on one item before doing more.

## fix_backing_image.py

This tool restores a deleted Glance image from a running instance's backing
file, under the original image UUID. Instances whose image was deleted
cannot be rebuilt or evacuated, and some resize/migrate paths fail. Ported
from ops-scripts `fix-backing-image.py` (script-updates branch).

What it changes:

* the Glance database: it renames the deleted image's rows in `images`,
  `image_properties`, `image_locations`, `image_members`, and `image_tags` to a
  tombstone ID so the UUID is free;
* Glance: it creates an image with the original UUID and uploads the backing
  file.

Back up the Glance database first.

Workflow:

```bash
# 1. Find instances with missing images (read-only)
python3 scripts/glance_image_audit.py --check missing --format json > missing.json

# 2. Dry run for one instance
python3 remediation/fix_backing_image.py <instance-uuid> \
  --glance-db-url-file ~/.os-audit/glance-rw.url \
  --transport ssh            # openstack-ansible: SSH to the Nova host
#  --transport kubectl       # Genestack: kubectl exec in the node's libvirt pod

# 3. Execute for that one instance
python3 remediation/fix_backing_image.py <instance-uuid> \
  --glance-db-url-file ~/.os-audit/glance-rw.url --transport kubectl \
  --execute --yes-im-really-sure
```

Differences from the original script:

* It defaults to `--visibility private`; the original default was `public`.
  Set the visibility the image had before.
* It reads the database URL from a file or `GLANCE_DB_URL`, not from
  `~/.my.cnf`. The account needs write access to the `glance` database; see
  [database-access.md](database-access.md) (the `glance` service account).
* `--transport kubectl` reads the disk and streams the backing file through
  the libvirt pod, so Genestack needs no SSH keys.
* It adds `--max-instances`, the lock file, the JSON-lines audit log
  (`remediation-backups/fix_backing_image.jsonl` by default), and the
  confirmation flag.

The tool refuses when the backing file name does not match
`sha1(image_id)` (unless `--force`), when the backing file has its own
backing file, when the format is not raw or qcow2, or when the image is not
marked deleted in the database.
