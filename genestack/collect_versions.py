#!/usr/bin/env python3
"""Collect per-node versions on Genestack for scripts/version_drift_report.py.

From the Kubernetes API (read-only): kernel, OS image, kubelet, and
container runtime per node, plus the image of every container running on
the node in the checked namespaces.  With --exec-versions it also runs
``libvirtd --version`` and ``qemu-system-x86_64 --version`` through a
read-only ``kubectl exec`` in each libvirt pod.

Each node's role is the first matching Genestack label:
openstack-compute-node, openstack-network-node, openstack-storage-node,
openstack-control-plane.  Exit status: 0 collected, 1 error.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import collect  # noqa: E402
from openstack_audit.common import EXIT_ERROR, EXIT_OK, AuditError, Log  # noqa: E402
from openstack_audit.k8s import Kubectl, add_kubectl_args  # noqa: E402

ROLE_LABELS = ("openstack-compute-node", "openstack-network-node", "openstack-storage-node", "openstack-control-plane")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_kubectl_args(parser)
    parser.add_argument("--image-namespace", action="append", default=[], help="namespaces whose pod images are recorded (default: openstack, kube-system)")
    parser.add_argument("--exec-versions", action="store_true", help="also read libvirt/qemu versions from libvirt pods")
    parser.add_argument("--output-dir", type=Path, default=Path("audit-data/versions"))
    parser.add_argument("--quiet", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    log = Log(args.quiet)
    kubectl = Kubectl.from_args(args)
    try:
        nodes = kubectl.get_cluster_json("nodes").get("items", [])
        images: dict[str, dict[str, str]] = defaultdict(dict)
        for namespace in args.image_namespace or ["openstack", "kube-system"]:
            for pod in kubectl.get_json("pods", namespace=namespace).get("items", []):
                node = pod.get("spec", {}).get("nodeName")
                if not node or pod.get("status", {}).get("phase") != "Running":
                    continue
                owner_ref = (pod["metadata"].get("ownerReferences") or [{}])[0]
                # Only DaemonSet pods run on every node of a role, so only
                # their images are comparable between nodes.
                if owner_ref.get("kind") != "DaemonSet":
                    continue
                owner = owner_ref.get("name")
                # Tags such as 2026.1-latest float; the image digest shows
                # whether nodes really run the same build.
                digests = {c.get("name"): (c.get("imageID") or "").rsplit("@", 1)[-1] for c in pod.get("status", {}).get("containerStatuses", [])}
                for container in pod["spec"].get("containers", []):
                    image = container.get("image", "").rsplit("/", 1)[-1]
                    digest = digests.get(container["name"], "")
                    images[node][f"{namespace}/{owner}/{container['name']}"] = f"{image}@{digest[:19]}" if digest.startswith("sha256:") else image
        libvirt_pods = kubectl.running_pods_by_node("application=libvirt,component=libvirt") if args.exec_versions else {}
    except AuditError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return EXIT_ERROR

    failures = 0
    for node in nodes:
        name = node["metadata"]["name"]
        labels = node["metadata"].get("labels", {})
        info = node.get("status", {}).get("nodeInfo", {})
        packages = {"kubelet": info.get("kubeletVersion", ""), "container-runtime": info.get("containerRuntimeVersion", "")}
        if name in libvirt_pods:
            result = kubectl.exec(libvirt_pods[name], "libvirt", ["sh", "-c", "libvirtd --version 2>/dev/null | head -n1; qemu-system-x86_64 --version 2>/dev/null | head -n1"])
            lines = result.stdout.splitlines()
            if result.returncode == 0 and lines:
                packages["libvirt"] = lines[0].split()[-1] if lines else ""
                if len(lines) > 1:
                    packages["qemu"] = lines[1].split("version", 1)[-1].strip().split()[0]
            else:
                failures += 1
                log.warn(f"{name}: version exec failed: {result.stderr.strip()[:200]}")
        payload = {
            "collector": "genestack-kubectl",
            "inventory_hostname": name,
            "role": next((label for label in ROLE_LABELS if labels.get(label) == "enabled"), "other"),
            "kernel": info.get("kernelVersion"),
            "os": info.get("osImage"),
            "packages": packages,
            "images": images.get(name, {}),
        }
        path = collect.write_collection(args.output_dir, name, payload)
        log.info(f"{name}: wrote {path}")
    return EXIT_ERROR if failures else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
