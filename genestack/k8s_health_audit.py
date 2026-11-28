#!/usr/bin/env python3
"""Read-only Kubernetes health report for a Genestack control plane.

Run from the Genestack controller (any host with kubectl access).

Nodes        NotReady, memory/disk/PID pressure, cordoned.
Pods         CrashLoopBackOff / image pull / config errors, Running but not
             Ready, Pending too long, restart count at or above
             --restart-threshold, last termination OOMKilled.
Workloads    DaemonSets, Deployments, and StatefulSets with fewer ready
             replicas than desired, or a rollout that has not finished.
Jobs         Jobs that failed within --job-hours (archive, db-sync,
             ks-user, CronJob runs, ...).
Storage      PVCs that are not Bound.
Compute      nodes labelled openstack-compute-node=enabled without a Ready
             nova-compute and libvirt pod.
Operators    MariaDB (mariadb-operator) and RabbitmqCluster custom
             resources that do not report Ready.
Helm         releases not in ``deployed`` state, and (with
             --chart-versions-file) chart versions that differ from
             helm-chart-versions.yaml.

Complements Genestack's rogue_pod_scanner and secret checks; it does not
inspect CRI sandboxes or secrets.  Exit status: 0 clean, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common  # noqa: E402
from openstack_audit.common import AuditError, add_finding, age_hours  # noqa: E402
from openstack_audit.k8s import Kubectl, add_kubectl_args  # noqa: E402

TOOL = "k8s_health_audit"
DEFAULT_NAMESPACES = ("openstack", "kube-system", "rabbitmq-system", "mariadb-system", "rook-ceph", "envoy-gateway-system", "cert-manager", "metallb-system", "longhorn-system")
BAD_WAITING = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "InvalidImageName", "RunContainerError"}
DEFAULT_CHART_FILE = "/etc/genestack/helm-chart-versions.yaml"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_kubectl_args(parser)
    parser.add_argument("--check-namespace", action="append", default=[], help=f"namespace to check (repeatable; default: {', '.join(DEFAULT_NAMESPACES)} where present)")
    parser.add_argument("--restart-threshold", type=int, default=10)
    parser.add_argument("--pending-minutes", type=float, default=10.0)
    parser.add_argument("--job-hours", type=float, default=24.0)
    parser.add_argument("--compute-label", default="openstack-compute-node=enabled")
    parser.add_argument("--helm-command", default="helm", help='helm command; use "" to skip Helm checks')
    parser.add_argument("--chart-versions-file", default=None, help=f"Genestack helm-chart-versions.yaml (default: {DEFAULT_CHART_FILE} if present)")
    common.add_output_args(parser)
    return parser


def _cond(obj: dict[str, Any], kind: str) -> dict[str, Any] | None:
    for condition in obj.get("status", {}).get("conditions", []) or []:
        if condition.get("type") == kind:
            return condition
    return None


def _owner_kind(pod: dict[str, Any]) -> str | None:
    owners = pod.get("metadata", {}).get("ownerReferences") or []
    return owners[0].get("kind") if owners else None


def _nodes(report: dict[str, Any], kubectl: Kubectl, args: argparse.Namespace) -> set[str]:
    nodes = kubectl.get_cluster_json("nodes").get("items", [])
    report["summary"]["nodes"] = len(nodes)
    for node in nodes:
        name = node["metadata"]["name"]
        ready = _cond(node, "Ready")
        if not ready or ready.get("status") != "True":
            add_finding(report, "ERROR", "NODE_NOT_READY", "Node is not Ready", resource_type="node", resource_id=name, reason=(ready or {}).get("reason"), message=(ready or {}).get("message"))
        for pressure in ("MemoryPressure", "DiskPressure", "PIDPressure"):
            condition = _cond(node, pressure)
            if condition and condition.get("status") == "True":
                add_finding(report, "ERROR", f"NODE_{pressure.upper()}", f"Node reports {pressure}", resource_type="node", resource_id=name)
        if node.get("spec", {}).get("unschedulable"):
            add_finding(report, "WARN", "NODE_CORDONED", "Node is cordoned (unschedulable)", resource_type="node", resource_id=name)
    return {n["metadata"]["name"] for n in nodes}


def _pods(report: dict[str, Any], kubectl: Kubectl, namespace: str, args: argparse.Namespace) -> list[dict[str, Any]]:
    pods = kubectl.get_json("pods", namespace=namespace).get("items", [])
    for pod in pods:
        meta = pod["metadata"]
        rid = f"{namespace}/{meta['name']}"
        status = pod.get("status", {})
        phase = status.get("phase")
        if meta.get("deletionTimestamp"):
            continue
        is_job = _owner_kind(pod) == "Job"
        age_min = (age_hours(meta.get("creationTimestamp")) or 0) * 60
        for container in (status.get("containerStatuses") or []) + (status.get("initContainerStatuses") or []):
            waiting = (container.get("state") or {}).get("waiting") or {}
            if waiting.get("reason") in BAD_WAITING:
                add_finding(report, "ERROR", "POD_CONTAINER_FAILING", f"Container {container['name']} is {waiting['reason']}", resource_type="pod", resource_id=rid, node=pod["spec"].get("nodeName"), message=(waiting.get("message") or "")[:200] or None)
            restarts = int(container.get("restartCount") or 0)
            last = ((container.get("lastState") or {}).get("terminated") or {})
            if restarts >= args.restart_threshold:
                add_finding(report, "WARN", "POD_RESTARTS_HIGH", f"Container {container['name']} restarted {restarts} times", resource_type="pod", resource_id=rid, last_reason=last.get("reason"), last_finished=last.get("finishedAt"))
            if last.get("reason") == "OOMKilled" and (age_hours(last.get("finishedAt")) or 999) < 24:
                add_finding(report, "WARN", "POD_OOMKILLED", f"Container {container['name']} was OOMKilled in the last 24h", resource_type="pod", resource_id=rid, finished=last.get("finishedAt"))
        if is_job:
            continue
        if phase == "Pending" and age_min >= args.pending_minutes:
            add_finding(report, "ERROR", "POD_PENDING", f"Pod has been Pending for {age_min:.0f} minutes", resource_type="pod", resource_id=rid, reason=(_cond(pod, "PodScheduled") or {}).get("message"))
        elif phase == "Running" and age_min >= 5:
            ready = _cond(pod, "Ready")
            if ready and ready.get("status") != "True":
                add_finding(report, "ERROR", "POD_NOT_READY", "Pod is Running but not Ready", resource_type="pod", resource_id=rid, node=pod["spec"].get("nodeName"))
        elif phase in {"Failed", "Unknown"}:
            add_finding(report, "WARN", f"POD_{phase.upper()}", f"Pod phase is {phase}", resource_type="pod", resource_id=rid, reason=status.get("reason"))
    return pods


def _workloads(report: dict[str, Any], kubectl: Kubectl, namespace: str, args: argparse.Namespace) -> None:
    for item in kubectl.get_json("daemonsets", namespace=namespace).get("items", []):
        s = item.get("status", {})
        rid = f"{namespace}/{item['metadata']['name']}"
        desired = s.get("desiredNumberScheduled", 0)
        if s.get("numberReady", 0) < desired:
            add_finding(report, "ERROR", "DAEMONSET_NOT_READY", f"{s.get('numberReady', 0)}/{desired} pods ready", resource_type="daemonset", resource_id=rid)
        if s.get("updatedNumberScheduled", desired) < desired:
            add_finding(report, "WARN", "DAEMONSET_ROLLOUT_INCOMPLETE", f"{s.get('updatedNumberScheduled', 0)}/{desired} pods updated", resource_type="daemonset", resource_id=rid)
        if s.get("numberMisscheduled"):
            add_finding(report, "WARN", "DAEMONSET_MISSCHEDULED", f"{s['numberMisscheduled']} pods on nodes that should not run them", resource_type="daemonset", resource_id=rid)
    for kind in ("deployments", "statefulsets"):
        for item in kubectl.get_json(kind, namespace=namespace).get("items", []):
            want = item.get("spec", {}).get("replicas", 1) or 0
            ready = item.get("status", {}).get("readyReplicas", 0) or 0
            if ready < want:
                add_finding(report, "ERROR", f"{kind[:-1].upper()}_NOT_READY", f"{ready}/{want} replicas ready", resource_type=kind[:-1], resource_id=f"{namespace}/{item['metadata']['name']}")
    for job in kubectl.get_json("jobs", namespace=namespace).get("items", []):
        failed = _cond(job, "Failed")
        if failed and failed.get("status") == "True" and (age_hours(failed.get("lastTransitionTime")) or 999) <= args.job_hours:
            add_finding(report, "WARN", "JOB_FAILED", f"Job failed: {failed.get('reason')}", resource_type="job", resource_id=f"{namespace}/{job['metadata']['name']}", message=(failed.get("message") or "")[:200] or None)
    for pvc in kubectl.get_json("persistentvolumeclaims", namespace=namespace).get("items", []):
        if pvc.get("status", {}).get("phase") != "Bound":
            add_finding(report, "ERROR", "PVC_NOT_BOUND", f"PVC phase is {pvc.get('status', {}).get('phase')}", resource_type="pvc", resource_id=f"{namespace}/{pvc['metadata']['name']}")


def _compute_nodes(report: dict[str, Any], kubectl: Kubectl, args: argparse.Namespace, pods: list[dict[str, Any]]) -> None:
    computes = [n["metadata"]["name"] for n in kubectl.get_cluster_json("nodes", selector=args.compute_label).get("items", [])]
    report["summary"]["compute_nodes"] = len(computes)
    ready_by_node: dict[str, set[str]] = {}
    for pod in pods:
        labels = pod["metadata"].get("labels", {})
        app = labels.get("application")
        component = labels.get("component")
        ready = _cond(pod, "Ready")
        if ready and ready.get("status") == "True":
            key = "nova-compute" if (app, component) == ("nova", "compute") else "libvirt" if app == "libvirt" else None
            if key:
                ready_by_node.setdefault(pod["spec"].get("nodeName"), set()).add(key)
    for node in computes:
        missing = {"nova-compute", "libvirt"} - ready_by_node.get(node, set())
        if missing:
            add_finding(report, "ERROR", "COMPUTE_NODE_MISSING_READY_POD", f"Compute node has no Ready {', '.join(sorted(missing))} pod", resource_type="node", resource_id=node)


def _custom_resources(report: dict[str, Any], kubectl: Kubectl) -> None:
    for resource, ready_types in (("mariadbs.k8s.mariadb.com", ("Ready",)), ("rabbitmqclusters.rabbitmq.com", ("AllReplicasReady", "ClusterAvailable"))):
        try:
            items = kubectl.get_json(resource, all_namespaces=True).get("items", [])
        except AuditError:
            continue  # CRD not installed
        for item in items:
            rid = f"{item['metadata'].get('namespace')}/{item['metadata']['name']}"
            for kind in ready_types:
                condition = _cond(item, kind)
                if condition is None or condition.get("status") != "True":
                    add_finding(report, "ERROR", f"{resource.split('.')[0].upper()}_NOT_READY", f"{kind} is not True", resource_type=resource.split(".")[0], resource_id=rid, reason=(condition or {}).get("reason"), message=((condition or {}).get("message") or "")[:200] or None)


def _helm(report: dict[str, Any], args: argparse.Namespace) -> None:
    if not args.helm_command:
        return
    command = shlex.split(args.helm_command) + ["list", "--all-namespaces", "--all", "-o", "json"]
    if args.kube_context:
        command += ["--kube-context", args.kube_context]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=args.command_timeout)
    except FileNotFoundError:
        common.add_error(report, "helm", f"{command[0]} not found; use --helm-command '' to skip")
        return
    except subprocess.TimeoutExpired:
        common.add_error(report, "helm", "helm list timed out")
        return
    if result.returncode != 0:
        common.add_error(report, "helm", result.stderr.strip()[:300])
        return
    releases = json.loads(result.stdout or "[]")
    report["summary"]["helm_releases"] = len(releases)
    expected: dict[str, str] = {}
    chart_file = args.chart_versions_file or (DEFAULT_CHART_FILE if Path(DEFAULT_CHART_FILE).is_file() else None)
    if chart_file:
        try:
            import yaml

            data = yaml.safe_load(Path(chart_file).read_text(encoding="utf-8")) or {}
            expected = {str(k): str(v) for k, v in (data.get("charts") or {}).items()}
        except Exception as error:
            common.add_error(report, "chart versions file", f"{chart_file}: {common.sanitize_error(error)}")
    for release in releases:
        rid = f"{release.get('namespace')}/{release.get('name')}"
        if release.get("status") != "deployed":
            add_finding(report, "ERROR", "HELM_RELEASE_NOT_DEPLOYED", f"Helm release status is {release.get('status')}", resource_type="helm_release", resource_id=rid, chart=release.get("chart"), updated=release.get("updated"))
        match = re.match(r"^(.*)-(v?\d[\w.+-]*)$", release.get("chart") or "")
        if expected and match:
            chart, version = match.group(1), match.group(2)
            want = expected.get(chart)
            if want and want.lstrip("v") != version.lstrip("v"):
                add_finding(report, "WARN", "HELM_CHART_VERSION_DRIFT", "Deployed chart version differs from helm-chart-versions.yaml", resource_type="helm_release", resource_id=rid, deployed=version, expected=want)


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    kubectl = Kubectl.from_args(args)
    report = common.new_report(TOOL, scope={"context": args.kube_context})
    log.info("checking nodes")
    _nodes(report, kubectl, args)
    existing = {item["metadata"]["name"] for item in kubectl.get_cluster_json("namespaces").get("items", [])}
    namespaces = args.check_namespace or [ns for ns in DEFAULT_NAMESPACES if ns in existing]
    report["scope"]["namespaces"] = namespaces
    openstack_pods: list[dict[str, Any]] = []
    for namespace in namespaces:
        if namespace not in existing:
            common.add_error(report, namespace, "namespace does not exist")
            continue
        log.info(f"checking namespace {namespace}")
        try:
            pods = _pods(report, kubectl, namespace, args)
            if namespace == args.namespace:
                openstack_pods = pods
            _workloads(report, kubectl, namespace, args)
        except AuditError as error:
            common.add_error(report, namespace, error)
    if openstack_pods:
        _compute_nodes(report, kubectl, args, openstack_pods)
    _custom_resources(report, kubectl)
    log.info("checking Helm releases")
    _helm(report, args)
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
