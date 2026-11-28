#!/usr/bin/env python3
"""Collect iSCSI session and multipath evidence on Genestack computes.

Runs ``iscsiadm -m session -P 3`` and ``multipath -ll`` through a read-only
``kubectl exec`` in each nova-compute pod (openstack-helm mounts wrappers
for both when iSCSI is enabled).  Writes one JSON file per node for
scripts/iscsi_session_audit.py.  Nodes where the tools are not available
are recorded as such (iSCSI disabled, e.g. Ceph-only clouds).

RBAC needed: get/list pods and create pods/exec in the openstack namespace.
Exit status: 0 all nodes collected, 1 any node failed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import collect  # noqa: E402
from openstack_audit.common import EXIT_ERROR, EXIT_OK, AuditError, Log  # noqa: E402
from openstack_audit.k8s import Kubectl, add_kubectl_args  # noqa: E402

SCRIPT = collect.SECTION_FUNCTIONS + r'''
begin host_names; printf 'SHORT\t'; hostname -s 2>/dev/null || true; printf 'FQDN\t'; hostname -f 2>/dev/null || true; end host_names 0
begin iscsi; iscsiadm -m session -P 3 2>&1; end iscsi $?
begin multipath; multipath -ll 2>&1; end multipath $?
'''


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_kubectl_args(parser)
    parser.add_argument("--selector", default="application=nova,component=compute", help="nova-compute pod selector")
    parser.add_argument("--container", default="nova-compute")
    parser.add_argument("--node", action="append", default=[])
    parser.add_argument("--output-dir", type=Path, default=Path("audit-data/iscsi"))
    parser.add_argument("--quiet", action="store_true")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    log = Log(args.quiet)
    kubectl = Kubectl.from_args(args)
    try:
        pods = kubectl.running_pods_by_node(args.selector)
    except AuditError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return EXIT_ERROR
    if args.node:
        pods = {node: pod for node, pod in pods.items() if node in args.node}
    if not pods:
        print("ERROR: no Running nova-compute pods found", file=sys.stderr)
        return EXIT_ERROR
    failures = 0
    for node, pod in sorted(pods.items()):
        marker = collect.new_marker()
        try:
            result = kubectl.exec(pod, args.container, ["sh", "-c", f'MARK="{marker}"\n' + SCRIPT])
        except AuditError as error:
            failures += 1
            log.warn(f"{node}: {error}")
            continue
        sections = collect.parse_sections(result.stdout, marker)
        if "multipath" not in sections:
            failures += 1
            log.warn(f"{node}: exec in {pod} failed: {result.stderr.strip()[:300]}")
            continue
        iscsi = sections.get("iscsi", {})
        payload = {
            "collector": "genestack-kubectl",
            "inventory_hostname": node,
            "pod": pod,
            "host_names": sections.get("host_names", {}).get("stdout", "").splitlines(),
            "iscsi_sessions": iscsi.get("stdout", "") if iscsi.get("rc") == 0 else "",
            "iscsi_rc": iscsi.get("rc", 127),
            "iscsi_stderr": iscsi.get("stdout", "") if iscsi.get("rc") != 0 else "",
            "multipath": sections["multipath"]["stdout"] if sections["multipath"]["rc"] == 0 else "",
            "multipath_rc": sections["multipath"]["rc"],
        }
        path = collect.write_collection(args.output_dir, node, payload)
        log.info(f"{node}: wrote {path}")
    return EXIT_ERROR if failures else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
