#!/usr/bin/env python3
"""Pre-deploy check that a host can reach the URLs a deployment downloads from.

Run it on the deploy host (openstack-ansible) or the Genestack controller,
and on a sample of target hosts, before a deployment or upgrade.  It makes
one HEAD request per URL (GET when HEAD is refused), optionally through a
proxy.  Any HTTP response, including 4xx, counts as reachable: the check is
about connectivity, DNS, proxy rules, and TLS, not content.  Nothing is
changed.

Profiles: osa, genestack, or both (default).  Required URLs that fail are
ERROR, optional ones WARN.  --urls-file adds or replaces entries; each line
is "required URL" or "optional URL" (# comments allowed).

Based on ops-scripts check-proxy-osa.sh.  Exit status: 0 all required URLs
reachable, 1 error, 2 findings.
"""

from __future__ import annotations

import argparse
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from openstack_audit import common  # noqa: E402
from openstack_audit.common import AuditError, add_finding  # noqa: E402

TOOL = "egress_check"

OSA_REQUIRED = [
    "https://opendev.org",
    "https://releases.openstack.org",
    "https://tarballs.opendev.org",
    "https://pypi.org/simple/",
    "https://files.pythonhosted.org",
    "https://galaxy.ansible.com",
    "https://github.com",
    "https://codeload.github.com",
    "https://objects.githubusercontent.com",
    "https://raw.githubusercontent.com",
    "http://archive.ubuntu.com/ubuntu/",
    "http://security.ubuntu.com/ubuntu/",
    "http://ubuntu-cloud.archive.canonical.com/ubuntu/",
    "https://downloads.mariadb.com",
    "https://ppa1.rabbitmq.com",
    "https://ppa2.rabbitmq.com",
    "https://dl.cloudsmith.io/public/rabbitmq/rabbitmq-server/",
]
OSA_OPTIONAL = [
    "https://keyserver.ubuntu.com",
    "https://ppa.launchpadcontent.net",
    "https://download.ceph.com",
    "https://quay.io/v2/",
    "https://images.linuxcontainers.org",
    "https://mirror.rackspace.com",
    "https://dl.rockylinux.org",
    "https://mirror.stream.centos.org",
    "https://cloud-images.ubuntu.com",
    "https://download.cirros-cloud.net",
]
GENESTACK_REQUIRED = [
    "https://github.com",
    "https://codeload.github.com",
    "https://objects.githubusercontent.com",
    "https://raw.githubusercontent.com",
    "https://ghcr.io/v2/",
    "https://pkg-containers.githubusercontent.com",
    "https://quay.io/v2/",
    "https://cdn01.quay.io",
    "https://registry.k8s.io/v2/",
    "https://registry-1.docker.io/v2/",
    "https://auth.docker.io",
    "https://production.cloudflare.docker.com",
    "https://dl.k8s.io",
    "https://get.helm.sh",
    "https://tarballs.opendev.org/openstack/openstack-helm/",
    "https://opendev.org",
    "https://helm.mariadb.com/mariadb-operator",
    "https://rackerlabs.github.io",
    "https://pypi.org/simple/",
    "https://files.pythonhosted.org",
    "http://archive.ubuntu.com/ubuntu/",
    "http://security.ubuntu.com/ubuntu/",
]
GENESTACK_OPTIONAL = [
    "https://gcr.io/v2/",
    "https://us-docker.pkg.dev",
    "https://ot-container-kit.github.io/helm-charts",
    "https://opensource.zalando.com/postgres-operator",
    "https://metallb.github.io/metallb",
    "https://charts.longhorn.io",
    "https://topolvm.github.io/topolvm",
    "https://charts.bitnami.com/bitnami",
    "https://acme-v02.api.letsencrypt.org/directory",
    "https://cloud-images.ubuntu.com",
]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog=TOOL, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", choices=("osa", "genestack", "both"), default="both")
    parser.add_argument("--proxy", default=os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY"), help="proxy URL, e.g. http://10.0.0.1:3128 (default: https_proxy env)")
    parser.add_argument("--no-proxy", action="store_true", help="connect directly even if a proxy is configured")
    parser.add_argument("--urls-file", help='extra URLs, one "required URL" or "optional URL" per line')
    parser.add_argument("--replace", action="store_true", help="use only --urls-file, not the built-in profile")
    parser.add_argument("--ca-file", help="CA bundle (e.g. for a TLS-intercepting proxy)")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--workers", type=int, default=8)
    common.add_output_args(parser)
    return parser


def _targets(args: argparse.Namespace) -> list[tuple[str, bool]]:
    targets: list[tuple[str, bool]] = []
    if not args.replace:
        if args.profile in ("osa", "both"):
            targets += [(url, True) for url in OSA_REQUIRED] + [(url, False) for url in OSA_OPTIONAL]
        if args.profile in ("genestack", "both"):
            targets += [(url, True) for url in GENESTACK_REQUIRED] + [(url, False) for url in GENESTACK_OPTIONAL]
    if args.urls_file:
        try:
            lines = Path(args.urls_file).read_text(encoding="utf-8").splitlines()
        except OSError as error:
            raise AuditError(f"cannot read {args.urls_file}: {error.__class__.__name__}") from error
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            kind, _, url = line.partition(" ")
            if kind not in ("required", "optional") or not url.strip():
                raise AuditError(f"bad line in {args.urls_file}: {line!r}")
            targets.append((url.strip(), kind == "required"))
    seen: dict[str, bool] = {}
    for url, required in targets:
        seen[url] = seen.get(url, False) or required
    return list(seen.items())


def _probe(url: str, opener: urllib.request.OpenerDirector, timeout: float) -> dict[str, Any]:
    start = time.monotonic()
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(url, method=method, headers={"User-Agent": "openstack-audit-tools-egress-check"})
        try:
            with opener.open(request, timeout=timeout) as response:
                return {"ok": True, "status": response.status, "seconds": round(time.monotonic() - start, 2)}
        except urllib.error.HTTPError as error:
            if method == "HEAD" and error.code in (403, 405, 501):
                continue
            return {"ok": True, "status": error.code, "seconds": round(time.monotonic() - start, 2)}
        except urllib.error.URLError as error:
            reason = error.reason
            kind = "tls" if isinstance(reason, ssl.SSLError) else "dns" if isinstance(reason, socket.gaierror) else "connect"
            return {"ok": False, "kind": kind, "error": str(reason)[:200], "seconds": round(time.monotonic() - start, 2)}
        except (TimeoutError, socket.timeout):
            return {"ok": False, "kind": "timeout", "error": f"no answer within {timeout}s", "seconds": round(time.monotonic() - start, 2)}
        except Exception as error:
            return {"ok": False, "kind": "error", "error": common.sanitize_error(error, 200), "seconds": round(time.monotonic() - start, 2)}
    return {"ok": False, "kind": "error", "error": "no usable response"}


def run(args: argparse.Namespace, log: common.Log) -> dict[str, Any]:
    targets = _targets(args)
    if not targets:
        raise AuditError("no URLs to check")
    proxy = None if args.no_proxy else args.proxy
    handlers: list[Any] = [urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=args.ca_file)))
    opener = urllib.request.build_opener(*handlers)
    report = common.new_report(TOOL, scope={"profile": args.profile, "proxy": common.sanitize_error(proxy) if proxy else "direct", "host": socket.gethostname()})
    log.info(f"checking {len(targets)} URLs via {proxy or 'direct connection'}")
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        results = list(pool.map(lambda target: (target, _probe(target[0], opener, args.timeout)), targets))
    reachable = 0
    for (url, required), result in results:
        if result["ok"]:
            reachable += 1
            continue
        hint = {"tls": "TLS failed; a TLS-intercepting proxy needs --ca-file", "dns": "DNS lookup failed", "timeout": "blocked or very slow", "connect": "connection refused or reset"}.get(result["kind"], "")
        add_finding(report, "ERROR" if required else "WARN", f"URL_UNREACHABLE_{result['kind'].upper()}", f"{'Required' if required else 'Optional'} URL is not reachable: {hint}".rstrip(": "), resource_type="url", resource_id=url, error=result.get("error"), seconds=result.get("seconds"))
    report["summary"].update({"urls": len(targets), "reachable": reachable})
    return common.finalize(report)


if __name__ == "__main__":
    raise SystemExit(common.run_tool(build_parser, run))
