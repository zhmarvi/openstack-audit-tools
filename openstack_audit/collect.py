"""Helpers for host collectors (Ansible playbooks and Genestack kubectl
collectors) that write one JSON file per host for an offline analyzer."""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

from openstack_audit import SCHEMA_VERSION
from openstack_audit.common import utcnow


def new_marker() -> str:
    return "@@OSA_AUDIT_" + secrets.token_hex(8)


def parse_sections(output: str, marker: str) -> dict[str, dict[str, Any]]:
    """Parse ``<marker> BEGIN name`` / ``<marker> END name rc`` blocks."""

    sections: dict[str, dict[str, Any]] = {}
    current: str | None = None
    lines: list[str] = []
    begin = re.compile(rf"^{re.escape(marker)} BEGIN (\S+)$")
    end = re.compile(rf"^{re.escape(marker)} END (\S+) (-?\d+)$")
    for line in output.splitlines():
        match = begin.match(line)
        if match:
            current, lines = match.group(1), []
            continue
        match = end.match(line)
        if match and current == match.group(1):
            sections[current] = {"stdout": "\n".join(item for item in lines if item.strip()), "rc": int(match.group(2))}
            current = None
            continue
        if current is not None:
            lines.append(line)
    return sections


SECTION_FUNCTIONS = r'''
begin() { printf '\n%s BEGIN %s\n' "$MARK" "$1"; }
end() { printf '\n%s END %s %s\n' "$MARK" "$1" "$2"; }
'''


def safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value) or "host"


def write_collection(output_dir: Path, host: str, payload: dict[str, Any]) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
    data = {"schema_version": SCHEMA_VERSION, "collected_at": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")}
    data.update(payload)
    path = output_dir / f"{safe_name(host)}.json"
    tmp = path.with_suffix(".json.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
    tmp.replace(path)
    return path
