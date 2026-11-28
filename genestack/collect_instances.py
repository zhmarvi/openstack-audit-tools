#!/usr/bin/env python3
"""Collect Nova instance-directory and libvirt evidence on Genestack.

Runs from a host with kubectl access (for example the Genestack controller).
No SSH access to the computes is needed: for every compute node it runs one
read-only ``kubectl exec`` in the libvirt DaemonSet pod, which mounts the
host's /var/lib/nova and the libvirt socket.  It writes one JSON file per
node in the same schema as playbooks/audit_instances.yml, so the output is
analyzed with scripts/nova_instance_audit.py.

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
P="$1"; SIZES="$2"; V="$3"
begin host_names; printf 'SHORT\t'; hostname -s 2>/dev/null || true; printf 'FQDN\t'; hostname -f 2>/dev/null || true; end host_names 0
begin path_exists; if [ -d "$P" ]; then echo yes; else echo no; fi; end path_exists 0
begin mount; findmnt -T "$P" -no SOURCE,FSTYPE,OPTIONS 2>/dev/null; end mount $?
begin directories; find -P "$P" -mindepth 1 -maxdepth 1 -type d -printf '%f\t%T@\t%u\t%g\t%M\n' 2>/dev/null; end directories $?
begin entries; find -P "$P" -mindepth 2 -maxdepth 2 -type f -printf '%P\t%s\t%T@\n' 2>/dev/null; end entries $?
begin libvirt
names=$($V list --all --name 2>/dev/null); rc=$?
printf 'VIRSH_RC\t%s\n' "$rc"
if [ "$rc" -eq 0 ]; then
  printf '%s\n' "$names" | while IFS= read -r n; do
    [ -n "$n" ] || continue
    u=$($V domuuid "$n" 2>/dev/null | tr -d '\r' | head -n 1)
    s=$($V domstate "$n" 2>/dev/null | tr '\n' ' ' | sed 's/[[:space:]]*$//')
    printf 'DOMAIN\t%s\t%s\t%s\n' "$n" "$u" "$s"
  done
fi
end libvirt $rc
if [ "$SIZES" = 1 ]; then
  begin sizes
  for d in "$P"/*; do
    [ -d "$d" ] || continue
    b=$(du -sx -B1 "$d" 2>/dev/null | awk 'NR == 1 {print $1}')
    [ -n "$b" ] && printf 'SIZE\t%s\t%s\n' "${d##*/}" "$b"
  done
  end sizes 0
fi
'''


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add_kubectl_args(parser)
    parser.add_argument("--selector", default="application=libvirt,component=libvirt", help="libvirt pod label selector")
    parser.add_argument("--container", default="libvirt", help="container name in the libvirt pod")
    parser.add_argument("--node", action="append", default=[], help="only collect from these nodes (repeatable)")
    parser.add_argument("--instances-path", default="/var/lib/nova/instances")
    parser.add_argument("--virsh-command", default="virsh", help="virsh command inside the pod (default: virsh)")
    parser.add_argument("--collect-directory-sizes", action="store_true", help="run du per instance directory (slow on large disks)")
    parser.add_argument("--output-dir", type=Path, default=Path("audit-data/instances"))
    parser.add_argument("--quiet", action="store_true")
    return parser


def collect_node(kubectl: Kubectl, args: argparse.Namespace, node: str, pod: str) -> Path:
    marker = collect.new_marker()
    script = f'MARK="{marker}"\n' + SCRIPT
    result = kubectl.exec(
        pod,
        args.container,
        ["sh", "-c", script, "sh", args.instances_path, "1" if args.collect_directory_sizes else "0", args.virsh_command],
    )
    sections = collect.parse_sections(result.stdout, marker)
    if "libvirt" not in sections:
        raise AuditError(f"exec in {pod} failed (rc={result.returncode}): {result.stderr.strip()[:300]}")

    def text(name: str) -> str:
        return sections.get(name, {}).get("stdout", "")

    def rc(name: str, default: int = -1) -> int:
        return sections.get(name, {}).get("rc", default)

    payload = {
        "collector": "genestack-kubectl",
        "inventory_hostname": node,
        "ansible_host": node,
        "pod": pod,
        "instances_path": args.instances_path,
        "path_exists": text("path_exists").strip() == "yes",
        "host_names": text("host_names").splitlines(),
        "mount": text("mount"),
        "directories": text("directories"),
        "entries": text("entries"),
        "libvirt": text("libvirt"),
        "sizes": text("sizes"),
        "commands": {
            "mount_rc": rc("mount"),
            "directories_rc": rc("directories"),
            "entries_rc": rc("entries"),
            "libvirt_rc": rc("libvirt"),
            "sizes_rc": rc("sizes", 0),
        },
    }
    return collect.write_collection(args.output_dir, node, payload)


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
        missing = sorted(set(args.node) - set(pods))
        for node in missing:
            log.warn(f"no Running libvirt pod on node {node}")
        pods = {node: pod for node, pod in pods.items() if node in args.node}
    if not pods:
        print("ERROR: no Running libvirt pods found", file=sys.stderr)
        return EXIT_ERROR
    failures = 0
    for node, pod in sorted(pods.items()):
        try:
            path = collect_node(kubectl, args, node, pod)
            log.info(f"{node}: wrote {path}")
        except AuditError as error:
            failures += 1
            log.warn(f"{node}: {error}")
    return EXIT_ERROR if failures or (args.node and set(args.node) - set(pods)) else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
