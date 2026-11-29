#!/usr/bin/env python3
"""ACTIVE TEST: boot a short-lived probe VM to prove real egress from a network.

This CREATES a server (and deletes it again).  It is the only way to see
whether a VM on a network can really reach the outside, since the read-only
genestack/vm_connectivity_check.py can only trace the logical path.

The probe boots with a user-data script (works on CirrOS and on cloud-init
images) that checks, from inside the guest:
  * the default gateway answers ping;
  * the metadata service answers (169.254.169.254);
  * each --target answers ping (default 8.8.8.8);
  * each --dns-name resolves (default opendev.org);
  * each --http-url answers (default https://opendev.org).
Results are written to the serial console and read back with the console
log API, so no floating IP, keypair, or SSH is needed.

Guardrails:
  * Dry run by default: prints the plan and validates the inputs.
  * --execute also requires --yes-im-really-sure.
  * One probe per run, named osaudit-probe-<random>, tagged with server
    metadata osaudit=probe, created_by, and expires_at.
  * The probe is always deleted (unless --keep), and the deletion is
    verified, even on errors or Ctrl-C.
  * --cleanup-stale deletes leftover probes (metadata osaudit=probe) older
    than --stale-minutes; it follows the same dry-run/confirm rules.
  * Every action is written to a JSON-lines audit log.

Works on openstack-ansible (Zed and later) and Genestack (2024.1-2026.1).
Exit status: 0 all checks passed, 1 error, 2 a check failed (or a dry run
that would create a probe), 3 the probe could not be deleted.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import re
import secrets
import shlex
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common, osclient  # noqa: E402
from openstack_audit.common import (  # noqa: E402
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_REMEDIATION_FAILED,
    AuditError,
    Log,
    add_finding,
)

TOOL = "probe_vm_egress"
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-:\[\]]+(/[A-Za-z0-9._~/\-]*)?$")
RESULT_RE = re.compile(r"OSAUDIT check=(\S+) target=(\S+) result=(\S+)")

USER_DATA = r'''#!/bin/sh
out() {{ echo "OSAUDIT $*"; echo "OSAUDIT $*" > /dev/console 2>/dev/null; echo "OSAUDIT $*" > /dev/ttyS0 2>/dev/null; }}
check() {{ name="$1"; target="$2"; shift 2; if "$@" >/dev/null 2>&1; then out "check=$name target=$target result=ok"; else out "check=$name target=$target result=fail"; fi; }}
sleep 5
out "BEGIN run={run_id}"
gw=$(ip route 2>/dev/null | awk '/^default/ {{print $3; exit}}')
if [ -n "$gw" ]; then check gateway "$gw" ping -c 3 -W 2 "$gw"; else out "check=gateway target=none result=fail"; fi
if command -v curl >/dev/null 2>&1; then GET="curl -fsS -m 10 -o /dev/null"; else GET="wget -q -T 10 -O /dev/null"; fi
check metadata 169.254.169.254 $GET http://169.254.169.254/latest/meta-data/instance-id
for t in {targets}; do check ping "$t" ping -c 3 -W 2 "$t"; done
for n in {names}; do check dns "$n" nslookup "$n"; done
for u in {urls}; do check http "$u" $GET "$u"; done
out "DONE run={run_id}"
'''


def _target(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if HOSTNAME_RE.match(value):
            return value
    raise argparse.ArgumentTypeError(f"not an IP address or hostname: {value!r}")


def _hostname(value: str) -> str:
    if HOSTNAME_RE.match(value):
        return value
    raise argparse.ArgumentTypeError(f"not a hostname: {value!r}")


def _url(value: str) -> str:
    if URL_RE.match(value):
        return value
    raise argparse.ArgumentTypeError(f"unsupported URL (http/https, simple path only): {value!r}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    common.add_cloud_args(parser)
    parser.add_argument("--network", help="network name or ID to test (required unless --cleanup-stale)")
    parser.add_argument("--image", help="small image with ping/nslookup, e.g. CirrOS (required unless --cleanup-stale)")
    parser.add_argument("--flavor", help="flavor name or ID (required unless --cleanup-stale)")
    parser.add_argument("--project-id", help="create the probe in this project (admin); default: the credential's project")
    parser.add_argument("--security-group", action="append", default=[], help="security group(s) for the probe (default: the project's default group)")
    parser.add_argument("--compute-host", help="pin the probe to this compute (admin; uses availability_zone <az>:<host>)")
    parser.add_argument("--availability-zone", default="nova")
    parser.add_argument("--target", type=_target, action="append", default=[], help="IP/host to ping from the probe (default: 8.8.8.8)")
    parser.add_argument("--dns-name", type=_hostname, action="append", default=[], help="name to resolve (default: opendev.org)")
    parser.add_argument("--http-url", type=_url, action="append", default=[], help="URL to fetch (default: https://opendev.org)")
    parser.add_argument("--boot-timeout", type=int, default=300, help="seconds to wait for ACTIVE (default: 300)")
    parser.add_argument("--result-timeout", type=int, default=300, help="seconds to wait for results on the console (default: 300)")
    parser.add_argument("--keep", action="store_true", help="do not delete the probe (for debugging; delete it yourself)")
    parser.add_argument("--cleanup-stale", action="store_true", help="delete leftover probes instead of running a test")
    parser.add_argument("--stale-minutes", type=int, default=60)
    parser.add_argument("--execute", action="store_true", help="create (or, with --cleanup-stale, delete) servers")
    parser.add_argument("--yes-im-really-sure", action="store_true", help="confirm --execute")
    parser.add_argument("--audit-log", default="remediation-backups/probe_vm_egress.jsonl")
    common.add_output_args(parser)
    return parser


class AuditLog:
    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)

    def write(self, **event: Any) -> None:
        event["at"] = common.utcnow().isoformat(timespec="seconds")
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(common.json_safe(event), sort_keys=True) + "\n")
        os.chmod(self.path, 0o600)


def _delete_and_verify(conn: Any, server_id: str, log: Log, timeout: int = 180) -> bool:
    try:
        conn.compute.delete_server(server_id, ignore_missing=True, force=False)
    except Exception as error:
        log.warn(f"delete of {server_id} failed: {common.sanitize_error(error)}")
        return False
    deadline = time.time() + timeout
    while time.time() < deadline:
        if conn.compute.find_server(server_id, ignore_missing=True, all_projects=True) is None:
            return True
        time.sleep(5)
    return False


def _cleanup_stale(conn: Any, args: argparse.Namespace, report: dict[str, Any], audit: AuditLog, log: Log) -> int:
    cutoff = common.utcnow() - dt.timedelta(minutes=args.stale_minutes)
    probes = [
        s for s in conn.compute.servers(details=True, all_projects=True)
        if (s.metadata or {}).get("osaudit") == "probe" and (common.parse_time(s.created_at) or common.utcnow()) < cutoff
    ]
    failed = 0
    for server in probes:
        details = {"name": server.name, "created_at": server.created_at, "created_by": (server.metadata or {}).get("created_by")}
        if not args.execute:
            add_finding(report, "WARN", "WOULD_DELETE_STALE_PROBE", "Dry run: stale probe would be deleted", resource_type="server", resource_id=server.id, **details)
            continue
        audit.write(action="delete_stale", server=server.id, **details)
        if _delete_and_verify(conn, server.id, log):
            add_finding(report, "INFO", "STALE_PROBE_DELETED", "Stale probe deleted", resource_type="server", resource_id=server.id, **details)
        else:
            failed += 1
            add_finding(report, "ERROR", "STALE_PROBE_DELETE_FAILED", "Could not delete the stale probe", resource_type="server", resource_id=server.id, **details)
    common.finalize(report, stale_probes=len(probes))
    if failed:
        return EXIT_REMEDIATION_FAILED
    return EXIT_FINDINGS if probes and not args.execute else EXIT_OK


def _run_probe(conn: Any, args: argparse.Namespace, report: dict[str, Any], audit: AuditLog, log: Log) -> int:
    network = conn.network.find_network(args.network, ignore_missing=False)
    image = conn.image.find_image(args.image, ignore_missing=False)
    flavor = conn.compute.find_flavor(args.flavor, ignore_missing=False)
    targets = args.target or ["8.8.8.8"]
    names = args.dns_name or ["opendev.org"]
    urls = args.http_url or ["https://opendev.org"]
    run_id = secrets.token_hex(4)
    name = f"osaudit-probe-{run_id}"
    user_data = USER_DATA.format(
        run_id=run_id,
        targets=" ".join(shlex.quote(t) for t in targets),
        names=" ".join(shlex.quote(n) for n in names),
        urls=" ".join(shlex.quote(u) for u in urls),
    )
    expires = (common.utcnow() + dt.timedelta(minutes=args.stale_minutes)).isoformat(timespec="seconds")
    metadata = {"osaudit": "probe", "created_by": os.environ.get("USER", "unknown"), "expires_at": expires}
    zone = f"{args.availability_zone}:{args.compute_host}" if args.compute_host else None
    plan = {"name": name, "network": network.id, "image": image.id, "flavor": flavor.id, "zone": zone, "security_groups": args.security_group or ["default"], "targets": targets, "dns": names, "http": urls}
    report["scope"].update(plan)

    if not args.execute:
        add_finding(report, "WARN", "WOULD_CREATE_PROBE", "Dry run: a probe server would be created and deleted", resource_type="network", resource_id=network.id, **plan)
        common.finalize(report)
        return EXIT_FINDINGS

    create: dict[str, Any] = {
        "name": name,
        "image_id": image.id,
        "flavor_id": flavor.id,
        "networks": [{"uuid": network.id}],
        "user_data": base64.b64encode(user_data.encode()).decode(),
        "metadata": metadata,
    }
    if args.security_group:
        create["security_groups"] = [{"name": group} for group in args.security_group]
    if zone:
        create["availability_zone"] = zone
    server_id = None
    exit_status = EXIT_OK
    try:
        audit.write(action="create", **plan)
        server = conn.compute.create_server(**create)
        server_id = server.id
        report["scope"]["probe_id"] = server_id
        log.info(f"created {name} ({server_id}); waiting for ACTIVE")
        server = conn.compute.wait_for_server(server, status="ACTIVE", failures=["ERROR"], interval=5, wait=args.boot_timeout)
        report["scope"]["probe_host"] = server.compute_host
        log.info(f"{name} is ACTIVE on {server.compute_host}; waiting for results on the console")
        results: dict[tuple[str, str], str] = {}
        deadline = time.time() + args.result_timeout
        console = ""
        while time.time() < deadline:
            try:
                console = conn.compute.get_server_console_output(server_id, length=400).get("output", "")
            except Exception:
                console = ""
            for check, target, result in RESULT_RE.findall(console):
                results[(check, target)] = result
            if f"OSAUDIT DONE run={run_id}" in console:
                break
            time.sleep(10)
        else:
            add_finding(report, "ERROR", "PROBE_NO_RESULTS", "The probe did not report results in time (image without a user-data runner, no metadata service, or a slow boot)", resource_type="server", resource_id=server_id, console_tail=console[-800:] or None)
            exit_status = EXIT_FINDINGS
        for (check, target), result in sorted(results.items()):
            if result == "ok":
                add_finding(report, "INFO", f"PROBE_{check.upper()}_OK", f"{check} check passed from inside the VM", resource_type="target", resource_id=target)
            else:
                add_finding(report, "ERROR", f"PROBE_{check.upper()}_FAILED", f"{check} check failed from inside the VM", resource_type="target", resource_id=target)
                exit_status = EXIT_FINDINGS
        audit.write(action="results", server=server_id, results={f"{c}:{t}": r for (c, t), r in results.items()})
    except KeyboardInterrupt:
        common.add_error(report, "probe", "interrupted")
        exit_status = EXIT_ERROR
    except Exception as error:
        common.add_error(report, "probe", error)
        exit_status = EXIT_ERROR
    finally:
        if server_id and not args.keep:
            log.info(f"deleting {name}")
            if _delete_and_verify(conn, server_id, log):
                audit.write(action="deleted", server=server_id)
            else:
                audit.write(action="delete_failed", server=server_id)
                add_finding(report, "ERROR", "PROBE_DELETE_FAILED", "The probe server could not be deleted; remove it manually or run --cleanup-stale", resource_type="server", resource_id=server_id)
                exit_status = EXIT_REMEDIATION_FAILED
        elif server_id:
            add_finding(report, "WARN", "PROBE_KEPT", "--keep was given; delete the probe when done", resource_type="server", resource_id=server_id)
    common.finalize(report)
    return exit_status


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    log = Log(args.quiet)
    if args.execute and not args.yes_im_really_sure:
        parser.error("--execute requires --yes-im-really-sure")
    if not args.cleanup_stale and not (args.network and args.image and args.flavor):
        parser.error("--network, --image, and --flavor are required")
    report = common.new_report(TOOL, read_only=not args.execute, scope={"mode": "EXECUTE" if args.execute else "DRY RUN"})
    audit = AuditLog(args.audit_log)
    try:
        conn = osclient.connect(args.os_cloud, compute_api_version="2.53")
        if args.project_id:
            conn = conn.connect_as_project(args.project_id)
        if args.cleanup_stale:
            status = _cleanup_stale(conn, args, report, audit, log)
        else:
            status = _run_probe(conn, args, report, audit, log)
    except AuditError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as error:
        print(f"ERROR: {common.sanitize_error(error)}", file=sys.stderr)
        return EXIT_ERROR
    args.include_info = True
    common.print_report(report, args)
    if report["operational_errors"] and status == EXIT_OK:
        return EXIT_ERROR
    return status


if __name__ == "__main__":
    raise SystemExit(main())
