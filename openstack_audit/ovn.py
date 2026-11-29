"""OVN helpers for Kube-OVN based Genestack clusters.

Kube-OVN runs the OVN databases in ``ovn-central`` pods (namespace
``kube-system``, container ``ovn-central``) and labels the raft leaders
``ovn-nb-leader=true`` / ``ovn-sb-leader=true``.  Commands run in the leader
pod against its local socket, the same way the ``kubectl ko`` plugin does.
"""

from __future__ import annotations

import json
import re
from typing import Any

from openstack_audit.common import AuditError, sanitize_error
from openstack_audit.k8s import Kubectl


def decode(value: Any) -> Any:
    """Decode OVSDB JSON values (uuid/set/map) into Python values."""

    if isinstance(value, list) and len(value) == 2 and value[0] in {"uuid", "named-uuid"}:
        return value[1]
    if isinstance(value, list) and len(value) == 2 and value[0] == "set":
        return [decode(item) for item in value[1]]
    if isinstance(value, list) and len(value) == 2 and value[0] == "map":
        return {str(k): decode(v) for k, v in value[1]}
    return value


def as_list(value: Any) -> list[Any]:
    if value in (None, "", []):
        return []
    return value if isinstance(value, list) else [value]


def parse_ovsdb_json(output: str, what: str) -> list[dict[str, Any]]:
    try:
        data = json.loads(output)
    except ValueError as error:
        raise AuditError(f"{what} returned invalid JSON") from error
    headings = data.get("headings", [])
    return [{heading: decode(cell) for heading, cell in zip(headings, row)} for row in data.get("data", [])]


class OvnCentral:
    def __init__(self, kubectl: Kubectl, namespace: str = "kube-system", container: str = "ovn-central") -> None:
        self.kubectl = kubectl
        self.namespace = namespace
        self.container = container
        self._sb_pod: str | None = None

    def _ready_pod(self, selector: str) -> str | None:
        pods = self.kubectl.get_json("pods", selector=selector, namespace=self.namespace).get("items", [])
        for pod in pods:
            statuses = pod.get("status", {}).get("containerStatuses", [])
            if pod.get("status", {}).get("phase") == "Running" and statuses and all(s.get("ready") for s in statuses):
                return pod["metadata"]["name"]
        return None

    @property
    def sb_pod(self) -> str:
        if self._sb_pod is None:
            self._sb_pod = self._ready_pod("ovn-sb-leader=true") or self._ready_pod("app=ovn-central")
            if not self._sb_pod:
                raise AuditError(f"no Ready ovn-central pod in {self.namespace}")
        return self._sb_pod

    def _exec(self, argv: list[str], timeout: int | None = None) -> str:
        result = self.kubectl.exec(self.sb_pod, self.container, argv, namespace=self.namespace, timeout=timeout)
        if result.returncode != 0:
            raise AuditError(f"{argv[0]} failed in {self.sb_pod}: {sanitize_error(result.stderr.strip()[:300])}")
        return result.stdout

    def sb_find(self, table: str, columns: str, *conditions: str) -> list[dict[str, Any]]:
        verb = ["find", table, *conditions] if conditions else ["list", table]
        output = self._exec(["ovn-sbctl", "--format=json", f"--columns={columns}", *verb])
        return parse_ovsdb_json(output, f"ovn-sbctl {table}")

    def trace(self, datapath: str, microflow: str) -> str:
        # One --ct=new per ct_next so stateful ACLs are evaluated as a new connection.
        return self._exec(["ovn-trace", "--ct=new", "--ct=new", "--ct=new", "--ct=new", datapath, microflow], timeout=60)


OUTPUT_RE = re.compile(r'output to "([^"]+)", type "([^"]*)"')


def trace_outputs(text: str) -> list[tuple[str, str]]:
    """Return (logical port, port type) for every ``output to`` in a trace."""

    return OUTPUT_RE.findall(text)


def trace_excerpt(text: str, lines: int = 25) -> str:
    """Last lines of a trace plus any ACL/drop lines, for failure details."""

    all_lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    interesting = [line.strip() for line in all_lines if re.search(r"\bdrop\b|acl|reject", line, re.IGNORECASE)]
    return "\n".join(interesting[-10:] + ["..."] + all_lines[-lines:])
