#!/usr/bin/env python3
"""Read-only report of soft-deleted row build-up in OpenStack databases.

Nova, Cinder, Glance, and Heat mark rows deleted instead of removing them.
Without regular archiving/purging, those rows slow queries and inflate
backups.  For every table with a ``deleted`` column this reports the total
rows, soft-deleted rows, and the oldest ``deleted_at``; it also reports
Nova shadow_* tables (rows already archived but not purged).

Nothing is changed.  Each finding names the supported cleanup command, for
example ``nova-manage db archive_deleted_rows`` / ``nova-manage db purge``.
Genestack already runs a Nova archive CronJob; findings there usually mean
the job is failing or its retention is long.

Database URLs: --db-url-file (repeatable; one URL per line) and/or
--nova-api-db-url-file to discover every Nova cell.  See
docs/database-access.md.  MySQL/MariaDB only.
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, db  # noqa: E402
from openstack_audit.common import AuditError, add_finding, age_hours  # noqa: E402

TOOL = "db_soft_delete_report"
CLEANUP_HINTS = {
    "nova": "nova-manage db archive_deleted_rows --all-cells --until-complete --before <date>; then nova-manage db purge --all-cells --before <date>",
    "cinder": "cinder-manage db purge <age_in_days>",
    "glance": "glance-manage db purge --age_in_days <days> (and purge_images_table)",
    "heat": "heat-manage purge_deleted -g days <days>",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    db.add_db_args(parser, "nova-api", "nova_api (discovers every cell)")
    parser.add_argument("--cell-db-host-override", metavar="HOST[:PORT]", help="replace the host in discovered cell URLs")
    parser.add_argument("--db-url-file", action="append", default=[], metavar="PATH", help="file with one database URL per line (repeatable)")
    parser.add_argument("--db-url", action="append", default=[], metavar="URL", help="database URL (visible in the process list)")
    parser.add_argument("--min-rows", type=int, default=10000, help="soft-deleted rows per table that trigger a WARN (default: 10000)")
    parser.add_argument("--max-age-days", type=float, default=90.0, help="oldest soft-deleted row age that triggers a WARN (default: 90)")
    parser.add_argument("--statement-timeout", type=int, default=300, help="per-query timeout in seconds (default: 300)")
    common.add_output_args(parser)
    return parser


def _service_for(database: str | None) -> str | None:
    name = (database or "").lower()
    for service in CLEANUP_HINTS:
        if name.startswith(service):
            return service
    return None


def _scan(report: dict[str, Any], label: str, url: str, args: argparse.Namespace, log: common.Log) -> None:
    database = db.url_database(url)
    service = _service_for(database)
    engine = db.readonly_engine(url, args.statement_timeout)
    try:
        columns = db.query(
            engine,
            "SELECT TABLE_NAME AS t, COLUMN_NAME AS c FROM information_schema.COLUMNS "
            "WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_NAME IN ('deleted', 'deleted_at')",
        )
        tables: dict[str, set[str]] = {}
        for row in columns:
            tables.setdefault(row["t"], set()).add(row["c"])
        shadow = db.query(
            engine,
            "SELECT TABLE_NAME AS t, TABLE_ROWS AS n FROM information_schema.TABLES "
            "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE 'shadow\\_%'",
        )
        total_soft = 0
        for table, cols in sorted(tables.items()):
            if "deleted" not in cols or table.startswith("shadow_"):
                continue
            oldest = "MIN(CASE WHEN deleted <> 0 THEN deleted_at END)" if "deleted_at" in cols else "NULL"
            log.info(f"{label}: counting {table}")
            try:
                row = db.query(engine, f"SELECT COUNT(*) AS total, COALESCE(SUM(deleted <> 0), 0) AS soft, {oldest} AS oldest FROM `{table}`")[0]
            except AuditError as error:
                common.add_error(report, f"{label}.{table}", error)
                continue
            soft = int(row["soft"] or 0)
            total_soft += soft
            age = age_hours(row["oldest"])
            age_days = round(age / 24, 1) if age is not None else None
            details = {"database": database, "table": table, "rows": int(row["total"] or 0), "soft_deleted": soft, "oldest_deleted_days": age_days, "cleanup": CLEANUP_HINTS.get(service or "")}
            if soft >= args.min_rows:
                add_finding(report, "WARN", "SOFT_DELETED_ROWS_HIGH", f"{soft} soft-deleted rows in {table}", resource_type="table", resource_id=f"{label}.{table}", **details)
            elif age_days is not None and age_days >= args.max_age_days:
                add_finding(report, "WARN", "SOFT_DELETED_ROWS_OLD", f"Soft-deleted rows in {table} are {age_days} days old", resource_type="table", resource_id=f"{label}.{table}", **details)
            elif soft:
                add_finding(report, "INFO", "SOFT_DELETED_ROWS", f"{soft} soft-deleted rows in {table}", resource_type="table", resource_id=f"{label}.{table}", **details)
        shadow_rows = 0
        for row in shadow:
            count = int(row["n"] or 0)
            shadow_rows += count
            if count >= args.min_rows:
                add_finding(report, "WARN", "SHADOW_TABLE_ROWS_HIGH", f"About {count} archived rows in {row['t']} (estimate); run nova-manage db purge", resource_type="table", resource_id=f"{label}.{row['t']}", database=database)
        report["summary"][f"{label}_soft_deleted_rows"] = total_soft
        if shadow:
            report["summary"][f"{label}_shadow_rows_estimate"] = shadow_rows
    finally:
        engine.dispose()


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    targets: list[tuple[str, str]] = []
    for api_url in db.resolve_urls(args.nova_api_db_url, args.nova_api_db_url_file, None, log):
        targets.extend(db.discover_cells(api_url, args.cell_db_host_override, log))
    for url in db.resolve_urls(args.db_url, args.db_url_file, None, log):
        targets.append((db.url_database(url) or "db", url))
    if not targets:
        raise AuditError("no databases given; use --db-url-file and/or --nova-api-db-url-file")
    report = common.new_report(TOOL, scope={"databases": [label for label, _ in targets], "min_rows": args.min_rows, "max_age_days": args.max_age_days})
    for label, url in targets:
        try:
            _scan(report, label, url, args, log)
        except AuditError as error:
            common.add_error(report, label, error)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
