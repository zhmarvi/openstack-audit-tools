#!/usr/bin/env python3
"""Read-only RabbitMQ health and queue audit through the management API.

Nodes:   not running, network partitions, memory/disk alarms, and file
         descriptor, socket, Erlang process, and memory use above
         --usage-warn-percent; node count against --expected-nodes.
Queues:  backlog of ready messages (--ready-threshold), unacknowledged
         messages (--unacked-threshold), messages with no consumer, queues
         not in state running, quorum queues with offline members or no
         leader.  Empty queues without consumers (common after services
         restart: old fanout/reply queues) are counted per vhost as INFO.

openstack-ansible: management API on each RabbitMQ host, port 15672.
Genestack: service ``rabbitmq`` in the ``openstack`` namespace, port 15672;
credentials in the ``rabbitmq-default-user`` secret.  See
docs/rabbitmq-access.md.  Use a user with the ``monitoring`` tag.

The password is read from --password-file or the RABBITMQ_PASSWORD
environment variable, never from the command line.
Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common  # noqa: E402
from openstack_audit.common import AuditError, add_finding  # noqa: E402

TOOL = "rabbitmq_audit"
QUEUE_COLUMNS = "name,vhost,type,state,node,messages,messages_ready,messages_unacknowledged,consumers,members,online,leader,policy"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True, help="management API base URL, e.g. http://10.0.0.10:15672")
    parser.add_argument("--user", default=os.environ.get("RABBITMQ_USER", "monitoring"), help="management user (default: RABBITMQ_USER or monitoring)")
    parser.add_argument("--password-file", help="file containing the password (default: RABBITMQ_PASSWORD env)")
    parser.add_argument("--ca-file", help="CA bundle for HTTPS")
    parser.add_argument("--insecure", action="store_true", help="do not verify the HTTPS certificate")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--vhost", action="append", default=[], help="only audit these vhosts (repeatable)")
    parser.add_argument("--expected-nodes", type=int)
    parser.add_argument("--ready-threshold", type=int, default=1000)
    parser.add_argument("--unacked-threshold", type=int, default=1000)
    parser.add_argument("--usage-warn-percent", type=float, default=80.0)
    common.add_output_args(parser)
    return parser


class Management:
    def __init__(self, args: argparse.Namespace, password: str) -> None:
        self.base = args.url.rstrip("/")
        token = base64.b64encode(f"{args.user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
        self.timeout = args.timeout
        self.context = None
        if self.base.startswith("https"):
            self.context = ssl.create_default_context(cafile=args.ca_file)
            if args.insecure:
                self.context.check_hostname = False
                self.context.verify_mode = ssl.CERT_NONE

    def get(self, path: str) -> Any:
        request = urllib.request.Request(self.base + path, headers=self.headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=self.context) as response:
                return json.loads(response.read().decode())
        except urllib.error.HTTPError as error:
            raise AuditError(f"GET {path}: HTTP {error.code} {error.reason}") from error
        except (urllib.error.URLError, OSError, ValueError) as error:
            raise AuditError(f"GET {path}: {common.sanitize_error(error)}") from error


def _password(args: argparse.Namespace) -> str:
    if args.password_file:
        try:
            return Path(args.password_file).read_text(encoding="utf-8").strip()
        except OSError as error:
            raise AuditError(f"cannot read {args.password_file}: {error.__class__.__name__}") from error
    password = os.environ.get("RABBITMQ_PASSWORD")
    if not password:
        raise AuditError("set RABBITMQ_PASSWORD or use --password-file")
    return password


def _percent(used: Any, total: Any) -> float | None:
    try:
        return float(used) / float(total) * 100 if total else None
    except (TypeError, ValueError):
        return None


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    api = Management(args, _password(args))
    report = common.new_report(TOOL, scope={"url": args.url, "vhosts": args.vhost or "all"})
    overview = api.get("/api/overview")
    report["summary"].update(
        {
            "cluster_name": overview.get("cluster_name"),
            "rabbitmq_version": overview.get("rabbitmq_version"),
            "erlang_version": overview.get("erlang_version"),
            "connections": (overview.get("object_totals") or {}).get("connections"),
            "channels": (overview.get("object_totals") or {}).get("channels"),
            "queues": (overview.get("object_totals") or {}).get("queues"),
            "messages_ready": (overview.get("queue_totals") or {}).get("messages_ready"),
        }
    )

    nodes = api.get("/api/nodes")
    report["summary"]["nodes"] = len(nodes)
    if args.expected_nodes and len(nodes) < args.expected_nodes:
        add_finding(report, "ERROR", "CLUSTER_UNDERSIZED", f"{len(nodes)} nodes registered, expected {args.expected_nodes}", resource_type="rabbitmq_cluster", resource_id=overview.get("cluster_name"))
    for node in nodes:
        name = node.get("name")
        if not node.get("running"):
            add_finding(report, "ERROR", "NODE_NOT_RUNNING", "Cluster member is not running", resource_type="rabbitmq_node", resource_id=name)
            continue
        if node.get("partitions"):
            add_finding(report, "ERROR", "NETWORK_PARTITION", "Node reports a network partition", resource_type="rabbitmq_node", resource_id=name, partitions=node.get("partitions"))
        for alarm in ("mem_alarm", "disk_free_alarm"):
            if node.get(alarm):
                add_finding(report, "ERROR", alarm.upper(), f"{alarm} is active; publishers are blocked", resource_type="rabbitmq_node", resource_id=name)
        for used, total, label in (("fd_used", "fd_total", "file descriptors"), ("sockets_used", "sockets_total", "sockets"), ("proc_used", "proc_total", "Erlang processes"), ("mem_used", "mem_limit", "memory (of the high watermark)")):
            percent = _percent(node.get(used), node.get(total))
            if percent is not None and percent >= args.usage_warn_percent:
                add_finding(report, "WARN", "NODE_RESOURCE_HIGH", f"{percent:.0f}% of {label} in use", resource_type="rabbitmq_node", resource_id=name, used=node.get(used), limit=node.get(total))

    log.info("listing queues")
    queues = api.get(f"/api/queues?columns={QUEUE_COLUMNS}")
    idle_without_consumers: Counter[str] = Counter()
    audited = 0
    for queue in queues:
        vhost = queue.get("vhost")
        if args.vhost and vhost not in args.vhost:
            continue
        audited += 1
        rid = f"{vhost}:{queue.get('name')}"
        messages = int(queue.get("messages") or 0)
        ready = int(queue.get("messages_ready") or 0)
        unacked = int(queue.get("messages_unacknowledged") or 0)
        consumers = int(queue.get("consumers") or 0)
        details = {"type": queue.get("type"), "node": queue.get("node"), "messages": messages, "ready": ready, "unacked": unacked, "consumers": consumers}
        state = queue.get("state")
        if state and state != "running":
            add_finding(report, "ERROR", "QUEUE_NOT_RUNNING", f"Queue state is '{state}'", resource_type="queue", resource_id=rid, **details)
        if queue.get("type") == "quorum":
            members = queue.get("members") or []
            online = queue.get("online") or []
            if not queue.get("leader"):
                add_finding(report, "ERROR", "QUORUM_QUEUE_NO_LEADER", "Quorum queue has no leader", resource_type="queue", resource_id=rid, members=members)
            elif members and len(online) < len(members):
                add_finding(report, "WARN", "QUORUM_QUEUE_MEMBER_OFFLINE", f"{len(members) - len(online)} of {len(members)} quorum members offline", resource_type="queue", resource_id=rid, members=members, online=online)
        if consumers == 0 and messages:
            add_finding(report, "WARN", "QUEUE_MESSAGES_NO_CONSUMER", "Queue holds messages but has no consumer", resource_type="queue", resource_id=rid, **details)
        elif ready >= args.ready_threshold:
            add_finding(report, "WARN", "QUEUE_BACKLOG", f"{ready} ready messages", resource_type="queue", resource_id=rid, **details)
        if unacked >= args.unacked_threshold:
            add_finding(report, "WARN", "QUEUE_UNACKED_HIGH", f"{unacked} unacknowledged messages", resource_type="queue", resource_id=rid, **details)
        if consumers == 0 and not messages:
            idle_without_consumers[vhost] += 1
    for vhost, count in sorted(idle_without_consumers.items()):
        add_finding(report, "INFO", "EMPTY_QUEUES_WITHOUT_CONSUMERS", f"{count} empty queues have no consumer (often left by restarted services)", resource_type="vhost", resource_id=vhost)
    report["summary"]["queues_audited"] = audited
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
