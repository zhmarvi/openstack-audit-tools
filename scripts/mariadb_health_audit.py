#!/usr/bin/env python3
"""Read-only MariaDB health checks for OpenStack control planes.

Pass one URL per database node (--db-url-file, one URL per line) so every
node is checked; through a load balancer you only see one node.

Galera (openstack-ansible; Genestack "galera" overlay):
  cluster status Primary, local state Synced, wsrep_ready/connected, cluster
  size against --expected-nodes, the same cluster state UUID and conf_id on
  every node, flow control pause, and receive queue.
Replication (Genestack default "replication" MariaDB CR):
  IO/SQL threads running, last errors, replica lag (--max-replica-lag), and
  read_only on replicas.
All nodes:
  connection usage against max_connections, long-running queries
  (--long-query-seconds), long-open InnoDB transactions
  (--long-trx-seconds), tables without a primary key and non-InnoDB tables
  in OpenStack schemas (Galera only replicates InnoDB tables with a primary
  key well), recent restarts, and the largest tables.

Grants needed for full results: PROCESS, plus REPLICATION CLIENT (MySQL,
MariaDB <10.5) or SLAVE MONITOR / REPLICA MONITOR (MariaDB 10.5+).
See docs/database-access.md.  Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, db  # noqa: E402
from openstack_audit.common import AuditError, add_finding  # noqa: E402

TOOL = "mariadb_health_audit"
SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
IDLE_COMMANDS = ("Sleep", "Daemon", "Binlog Dump", "Binlog Dump GTID", "Slave_IO", "Slave_SQL", "Slave_worker", "Killed")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db-url-file", action="append", default=[], metavar="PATH", help="file with one URL per database node (repeatable)")
    parser.add_argument("--db-url", action="append", default=[], metavar="URL", help="database node URL (visible in the process list)")
    parser.add_argument("--expected-nodes", type=int, help="expected Galera cluster size / replication member count")
    parser.add_argument("--connection-warn-percent", type=float, default=80.0)
    parser.add_argument("--long-query-seconds", type=int, default=60)
    parser.add_argument("--long-trx-seconds", type=int, default=300)
    parser.add_argument("--max-replica-lag", type=int, default=60, help="replica lag in seconds that triggers an ERROR (default: 60)")
    parser.add_argument("--top-tables", type=int, default=10, help="largest tables to list in the summary (default: 10)")
    common.add_output_args(parser)
    return parser


def _kv(rows: list[dict[str, Any]]) -> dict[str, str]:
    result = {}
    for row in rows:
        values = list(row.values())
        if len(values) >= 2:
            result[str(values[0]).lower()] = str(values[1])
    return result


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _check_node(report: dict[str, Any], label: str, engine: Any, args: argparse.Namespace) -> dict[str, str]:
    status = _kv(db.query(engine, "SHOW GLOBAL STATUS"))
    variables = _kv(db.query(engine, "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('max_connections','wsrep_on','read_only','version','wsrep_cluster_name','hostname')"))
    node = {"label": label, "version": variables.get("version"), "hostname": variables.get("hostname")}

    uptime = _num(status.get("uptime"))
    if uptime and uptime < 3600:
        add_finding(report, "INFO", "RECENT_RESTART", "Server restarted within the last hour", resource_type="db_node", resource_id=label, uptime_seconds=int(uptime))

    max_connections = _num(variables.get("max_connections"), 0)
    connected = _num(status.get("threads_connected"))
    max_used = _num(status.get("max_used_connections"))
    if max_connections:
        percent = connected / max_connections * 100
        if percent >= args.connection_warn_percent:
            add_finding(report, "WARN", "CONNECTIONS_HIGH", f"{percent:.0f}% of max_connections in use", resource_type="db_node", resource_id=label, threads_connected=int(connected), max_connections=int(max_connections))
        if max_used >= max_connections:
            add_finding(report, "WARN", "MAX_CONNECTIONS_REACHED", "max_used_connections has reached max_connections since the last restart", resource_type="db_node", resource_id=label, max_used_connections=int(max_used), max_connections=int(max_connections))

    galera = variables.get("wsrep_on", "OFF").upper() == "ON"
    node["mode"] = "galera" if galera else "standalone"
    if galera:
        node.update({key: status.get(key, "") for key in ("wsrep_cluster_state_uuid", "wsrep_cluster_conf_id", "wsrep_cluster_size")})
        checks = [
            ("wsrep_cluster_status", "Primary", "ERROR", "GALERA_NOT_PRIMARY", "Node is not part of the Primary component"),
            ("wsrep_ready", "ON", "ERROR", "GALERA_NOT_READY", "wsrep_ready is not ON; the node refuses queries"),
            ("wsrep_connected", "ON", "ERROR", "GALERA_NOT_CONNECTED", "wsrep_connected is not ON"),
        ]
        for key, expected, severity, code, message in checks:
            if status.get(key, "").lower() != expected.lower():
                add_finding(report, severity, code, message, resource_type="db_node", resource_id=label, **{key: status.get(key)})
        state = status.get("wsrep_local_state_comment", "")
        if state.lower() != "synced":
            severity = "WARN" if state.lower() in {"donor/desynced", "joined"} else "ERROR"
            add_finding(report, severity, "GALERA_NOT_SYNCED", f"Local state is '{state}'", resource_type="db_node", resource_id=label)
        size = int(_num(status.get("wsrep_cluster_size")))
        if args.expected_nodes and size < args.expected_nodes:
            add_finding(report, "ERROR", "GALERA_CLUSTER_UNDERSIZED", f"Cluster size {size} is below the expected {args.expected_nodes}", resource_type="db_node", resource_id=label)
        paused = _num(status.get("wsrep_flow_control_paused"))
        if paused > 0.1:
            add_finding(report, "WARN", "GALERA_FLOW_CONTROL", f"Replication was paused by flow control {paused:.0%} of the time since the last FLUSH STATUS", resource_type="db_node", resource_id=label)
        recv_queue = _num(status.get("wsrep_local_recv_queue_avg"))
        if recv_queue > 1.0:
            add_finding(report, "WARN", "GALERA_RECV_QUEUE", f"Average receive queue is {recv_queue:.2f}; this node applies write-sets slowly", resource_type="db_node", resource_id=label)
    else:
        try:
            replicas = db.query(engine, "SHOW ALL SLAVES STATUS")
        except AuditError:
            try:
                replicas = db.query(engine, "SHOW SLAVE STATUS")
            except AuditError as error:
                replicas = []
                common.add_error(report, f"{label} replica status", f"{error} (grant REPLICATION CLIENT or SLAVE MONITOR)")
        if replicas:
            node["mode"] = "replica"
            for replica in replicas:
                lower = {str(k).lower(): v for k, v in replica.items()}
                channel = lower.get("connection_name") or lower.get("channel_name") or "default"
                rid = f"{label}:{channel}"
                for key in ("slave_io_running", "slave_sql_running"):
                    if str(lower.get(key, "")).lower() != "yes":
                        add_finding(report, "ERROR", "REPLICA_THREAD_STOPPED", f"{key} is {lower.get(key)}", resource_type="db_replica", resource_id=rid, last_io_error=lower.get("last_io_error") or None, last_sql_error=lower.get("last_sql_error") or None)
                lag = lower.get("seconds_behind_master")
                if lag is not None and _num(lag) > args.max_replica_lag:
                    add_finding(report, "ERROR", "REPLICA_LAG", f"Replica is {lag}s behind", resource_type="db_replica", resource_id=rid)
            if variables.get("read_only", "").upper() != "ON":
                add_finding(report, "WARN", "REPLICA_NOT_READ_ONLY", "Replica has read_only=OFF; a client writing here would diverge", resource_type="db_node", resource_id=label)
        else:
            node["mode"] = "primary_or_standalone"

    try:
        long_queries = db.query(
            engine,
            "SELECT ID AS id, USER AS user, DB AS db, COMMAND AS command, TIME AS seconds, LEFT(INFO, 200) AS info "
            "FROM information_schema.PROCESSLIST WHERE TIME >= :limit AND COMMAND NOT IN :idle AND USER <> 'system user'".replace(":idle", "(" + ",".join(f"'{c}'" for c in IDLE_COMMANDS) + ")"),
            {"limit": args.long_query_seconds},
        )
        for query_row in long_queries:
            if query_row.get("user") == "event_scheduler":
                continue
            add_finding(report, "WARN", "LONG_RUNNING_QUERY", f"Query running for {query_row['seconds']}s", resource_type="db_node", resource_id=label, **{k: query_row[k] for k in ("id", "user", "db", "command", "info")})
        long_trx = db.query(
            engine,
            "SELECT trx_id, trx_mysql_thread_id AS thread_id, trx_state, TIMESTAMPDIFF(SECOND, trx_started, NOW()) AS seconds, trx_rows_locked "
            "FROM information_schema.INNODB_TRX WHERE trx_started < NOW() - INTERVAL :limit SECOND",
            {"limit": args.long_trx_seconds},
        )
        for trx in long_trx:
            add_finding(report, "WARN", "LONG_OPEN_TRANSACTION", f"InnoDB transaction open for {trx['seconds']}s", resource_type="db_node", resource_id=label, **trx)
    except AuditError as error:
        common.add_error(report, f"{label} processlist", f"{error} (grant PROCESS)")
    return node


def _schema_checks(report: dict[str, Any], label: str, engine: Any, args: argparse.Namespace) -> None:
    excluded = ",".join(f"'{name}'" for name in SYSTEM_SCHEMAS)
    no_pk = db.query(
        engine,
        "SELECT t.TABLE_SCHEMA AS s, t.TABLE_NAME AS t FROM information_schema.TABLES t "
        "LEFT JOIN information_schema.TABLE_CONSTRAINTS c ON c.TABLE_SCHEMA = t.TABLE_SCHEMA "
        "AND c.TABLE_NAME = t.TABLE_NAME AND c.CONSTRAINT_TYPE = 'PRIMARY KEY' "
        f"WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({excluded}) AND c.CONSTRAINT_NAME IS NULL",
    )
    for row in no_pk:
        add_finding(report, "WARN", "TABLE_WITHOUT_PRIMARY_KEY", "Table has no primary key (slow replication; Galera may fail)", resource_type="table", resource_id=f"{row['s']}.{row['t']}")
    non_innodb = db.query(
        engine,
        "SELECT TABLE_SCHEMA AS s, TABLE_NAME AS t, ENGINE AS e FROM information_schema.TABLES "
        f"WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ({excluded}) AND ENGINE <> 'InnoDB'",
    )
    for row in non_innodb:
        add_finding(report, "WARN", "NON_INNODB_TABLE", f"Table uses {row['e']}; Galera replicates only InnoDB", resource_type="table", resource_id=f"{row['s']}.{row['t']}")
    largest = db.query(
        engine,
        "SELECT CONCAT(TABLE_SCHEMA, '.', TABLE_NAME) AS name, ROUND((DATA_LENGTH + INDEX_LENGTH) / 1048576) AS mb, TABLE_ROWS AS rows_estimate "
        f"FROM information_schema.TABLES WHERE TABLE_SCHEMA NOT IN ({excluded}) ORDER BY DATA_LENGTH + INDEX_LENGTH DESC LIMIT {int(args.top_tables)}",
    )
    report["summary"]["largest_tables_mb"] = {row["name"]: int(row["mb"] or 0) for row in largest}


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    urls = db.resolve_urls(args.db_url, args.db_url_file, None, log)
    if not urls:
        raise AuditError("no database URLs; use --db-url-file")
    report = common.new_report(TOOL, scope={"nodes": [db.redact_url(url) for url in urls], "expected_nodes": args.expected_nodes})
    nodes: list[dict[str, str]] = []
    for index, url in enumerate(urls):
        engine = db.readonly_engine(url, 60)
        label = db.redact_url(url).split("@")[-1].split("/")[0] or f"node-{index + 1}"
        log.info(f"checking {label}")
        try:
            nodes.append(_check_node(report, label, engine, args))
            if index == 0:
                _schema_checks(report, label, engine, args)
        except AuditError as error:
            common.add_error(report, label, error)
        finally:
            engine.dispose()

    galera_nodes = [node for node in nodes if node.get("mode") == "galera"]
    if len(galera_nodes) > 1:
        for key, code in (("wsrep_cluster_state_uuid", "GALERA_STATE_UUID_DIFFERS"), ("wsrep_cluster_conf_id", "GALERA_CONF_ID_DIFFERS")):
            values = {node.get(key) for node in galera_nodes}
            if len(values) > 1:
                add_finding(report, "ERROR", code, f"Nodes report different {key}; the cluster may be split", resource_type="db_cluster", resource_id="galera", values={node["label"]: node.get(key) for node in galera_nodes})
    if args.expected_nodes and len(nodes) < args.expected_nodes:
        add_finding(report, "WARN", "FEWER_NODES_CHECKED", f"Only {len(nodes)} of {args.expected_nodes} expected nodes were checked", resource_type="db_cluster", resource_id="cluster")
    report["summary"]["nodes"] = [{k: v for k, v in node.items() if not k.startswith("wsrep_cluster_state")} for node in nodes]
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
