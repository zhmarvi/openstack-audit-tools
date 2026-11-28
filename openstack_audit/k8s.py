"""kubectl wrapper used by the Genestack collectors and health checks.

Everything runs through ``kubectl`` from a host that can reach the
Kubernetes API (for example the Genestack controller/bastion).  No SSH
access to the nodes is needed.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from openstack_audit.common import AuditError, sanitize_error


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str


def add_kubectl_args(parser: argparse.ArgumentParser, default_namespace: str = "openstack") -> None:
    parser.add_argument("--kubectl-command", default="kubectl", help="kubectl command (default: kubectl)")
    parser.add_argument("--kube-context", help="kubeconfig context to use")
    parser.add_argument(
        "--namespace",
        default=default_namespace,
        help=f"namespace of the OpenStack pods (default: {default_namespace})",
    )
    parser.add_argument(
        "--command-timeout",
        type=int,
        default=120,
        help="timeout in seconds per kubectl call (default: 120)",
    )


class Kubectl:
    def __init__(
        self,
        command: str = "kubectl",
        namespace: str = "openstack",
        context: str | None = None,
        timeout: int = 120,
    ) -> None:
        self.command = shlex.split(command)
        self.namespace = namespace
        self.context = context
        self.timeout = timeout

    @classmethod
    def from_args(cls, args: argparse.Namespace) -> "Kubectl":
        return cls(args.kubectl_command, args.namespace, args.kube_context, args.command_timeout)

    def _base(self) -> list[str]:
        base = list(self.command)
        if self.context:
            base += ["--context", self.context]
        return base

    def run(self, argv: Sequence[str], *, timeout: int | None = None, input_text: str | None = None) -> CommandResult:
        full = self._base() + list(argv)
        try:
            process = subprocess.run(
                full,
                input=input_text,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
            )
        except FileNotFoundError as error:
            raise AuditError(f"{self.command[0]} not found") from error
        except subprocess.TimeoutExpired as error:
            raise AuditError(f"kubectl timed out: {' '.join(argv[:4])}") from error
        return CommandResult(full, process.returncode, process.stdout, process.stderr)

    def get_json(
        self,
        resource: str,
        *,
        selector: str | None = None,
        namespace: str | None = None,
        all_namespaces: bool = False,
        field_selector: str | None = None,
    ) -> dict[str, Any]:
        argv = ["get", resource, "-o", "json", f"--request-timeout={self.timeout}s"]
        if all_namespaces:
            argv.append("--all-namespaces")
        else:
            argv += ["-n", namespace or self.namespace]
        if selector:
            argv += ["-l", selector]
        if field_selector:
            argv += ["--field-selector", field_selector]
        result = self.run(argv)
        if result.returncode != 0:
            raise AuditError(f"kubectl get {resource} failed: {sanitize_error(result.stderr.strip())}")
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as error:
            raise AuditError(f"kubectl get {resource} returned invalid JSON") from error

    def get_cluster_json(self, resource: str, selector: str | None = None) -> dict[str, Any]:
        argv = ["get", resource, "-o", "json", f"--request-timeout={self.timeout}s"]
        if selector:
            argv += ["-l", selector]
        result = self.run(argv)
        if result.returncode != 0:
            raise AuditError(f"kubectl get {resource} failed: {sanitize_error(result.stderr.strip())}")
        return json.loads(result.stdout)

    def exec(
        self,
        pod: str,
        container: str | None,
        argv: Sequence[str],
        *,
        namespace: str | None = None,
        timeout: int | None = None,
        input_text: str | None = None,
    ) -> CommandResult:
        command = ["exec"]
        if input_text is not None:
            command.append("-i")
        command += ["-n", namespace or self.namespace, pod]
        if container:
            command += ["-c", container]
        command += ["--", *argv]
        return self.run(command, timeout=timeout, input_text=input_text)

    def running_pods_by_node(self, selector: str, namespace: str | None = None) -> dict[str, str]:
        """Map node name to one Running pod name for a DaemonSet selector."""

        pods = self.get_json("pods", selector=selector, namespace=namespace)
        result: dict[str, str] = {}
        for pod in pods.get("items", []):
            node = pod.get("spec", {}).get("nodeName")
            phase = pod.get("status", {}).get("phase")
            if node and phase == "Running" and not pod.get("metadata", {}).get("deletionTimestamp"):
                result.setdefault(node, pod["metadata"]["name"])
        return result
