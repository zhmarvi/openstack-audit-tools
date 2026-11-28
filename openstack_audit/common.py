"""Output, report, exit-code, and value helpers shared by every tool.

Exit codes follow the Genestack ops-tools convention:

    0  no actionable findings (or remediation completed without failures)
    1  the tool could not complete: configuration, API, database, or
       command error; the result is incomplete
    2  the tool completed and found actionable findings (WARN or ERROR)
    3  remediation ran with --execute and at least one action failed
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import shutil
import sys
import textwrap
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Any

from openstack_audit import SCHEMA_VERSION

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2
EXIT_REMEDIATION_FAILED = 3

ACTIONABLE_SEVERITIES = {"ERROR", "WARN"}
SEVERITY_RANK = {"INFO": 0, "WARN": 1, "ERROR": 2}

UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
UUID_RE = re.compile(rf"^{UUID_PATTERN}$", re.IGNORECASE)


class AuditError(RuntimeError):
    """Raised when a tool cannot produce a trustworthy result."""


# --------------------------------------------------------------------------
# Values
# --------------------------------------------------------------------------


def normalize(value: Any) -> str | None:
    """Return a stripped, lower-cased string, or None for blank values."""

    if value is None:
        return None
    text = str(value).strip()
    return text.lower() if text else None


def json_safe(value: Any) -> Any:
    """Convert API/database values into JSON-compatible values."""

    if isinstance(value, (dt.datetime, dt.date, dt.time)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(key): json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [json_safe(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            return json_safe(to_dict())
        except Exception:
            pass
    return str(value)


def resource_dict(resource: Any) -> dict[str, Any]:
    """Return an SDK resource (or mapping) as a plain dict."""

    if isinstance(resource, Mapping):
        return dict(resource)
    to_dict = getattr(resource, "to_dict", None)
    if callable(to_dict):
        try:
            converted = to_dict()
        except Exception:
            converted = None
        if isinstance(converted, Mapping):
            return dict(converted)
    return {}


def resource_value(resource: Any, *names: str) -> Any:
    """Return the first non-None value from a mapping or SDK resource.

    Accepts both SDK attribute names (``compute_host``) and raw API names
    (``OS-EXT-SRV-ATTR:host``) so callers can pass either style.
    """

    data = resource_dict(resource)
    for name in names:
        if name in data and data[name] is not None:
            return data[name]
    if isinstance(resource, Mapping):
        return None
    for name in names:
        try:
            value = getattr(resource, name)
        except (AttributeError, KeyError, TypeError):
            continue
        if value is not None:
            return value
    return None


_URL_PASSWORD_RE = re.compile(r"(://[^:/@\s]+:)[^@/\s]+(@)")
_SECRET_KV_RE = re.compile(
    r"(?i)(x-auth-token|authorization|password|passwd|secret|token)(\s*[:=]\s*)[^,;\s]+"
)


def sanitize_error(error: BaseException | str, limit: int = 500) -> str:
    """Remove credentials that may be embedded in an exception message."""

    message = str(error).strip() if not isinstance(error, BaseException) else (
        str(error).strip() or error.__class__.__name__
    )
    message = _URL_PASSWORD_RE.sub(r"\1***\2", message)
    message = _SECRET_KV_RE.sub(r"\1\2<redacted>", message)
    return message[:limit]


def parse_time(value: Any) -> dt.datetime | None:
    """Parse an API timestamp into an aware UTC datetime."""

    if value is None or value == "":
        return None
    if isinstance(value, dt.datetime):
        parsed = value
    else:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # Some APIs return microseconds with more than six digits.
        text = re.sub(r"(\.\d{6})\d+", r"\1", text)
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def age_hours(value: Any, now: dt.datetime | None = None) -> float | None:
    parsed = parse_time(value)
    if parsed is None:
        return None
    return round(((now or utcnow()) - parsed).total_seconds() / 3600.0, 2)


def is_uuid(value: Any) -> bool:
    return bool(value) and bool(UUID_RE.match(str(value)))


# --------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------


class Log:
    """Progress messages go to stderr so stdout stays machine-readable."""

    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet

    def info(self, message: str) -> None:
        if not self.quiet:
            print(message, file=sys.stderr, flush=True)

    def warn(self, message: str) -> None:
        print(f"WARNING: {message}", file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


def new_report(tool: str, *, read_only: bool = True, scope: Mapping[str, Any] | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": tool,
        "generated_at": utcnow().isoformat(timespec="seconds"),
        "read_only": read_only,
        "scope": dict(scope or {}),
        "summary": {},
        "findings": [],
        "operational_errors": [],
    }


def add_finding(
    report: dict[str, Any],
    severity: str,
    code: str,
    message: str,
    /,
    *,
    resource_type: str | None = None,
    resource_id: Any = None,
    **details: Any,
) -> dict[str, Any]:
    finding: dict[str, Any] = {
        "severity": severity,
        "code": code,
        "message": message,
    }
    if resource_type:
        finding["resource_type"] = resource_type
    if resource_id is not None:
        finding["resource_id"] = str(resource_id)
    clean = {key: value for key, value in details.items() if value is not None}
    if clean:
        finding["details"] = json_safe(clean)
    report["findings"].append(finding)
    return finding


def add_error(report: dict[str, Any], scope: str, message: Any) -> None:
    report["operational_errors"].append(
        {"scope": scope, "message": sanitize_error(message if isinstance(message, BaseException) else str(message))}
    )


def finalize(report: dict[str, Any], **extra_summary: Any) -> dict[str, Any]:
    findings = report["findings"]
    findings.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item.get("severity", "INFO"), 0),
            item.get("code", ""),
            item.get("resource_id", ""),
        )
    )
    severity_counts = Counter(item["severity"] for item in findings)
    summary = dict(report.get("summary") or {})
    summary.update(extra_summary)
    summary.update(
        {
            "findings_error": severity_counts.get("ERROR", 0),
            "findings_warn": severity_counts.get("WARN", 0),
            "findings_info": severity_counts.get("INFO", 0),
            "findings_by_code": dict(sorted(Counter(item["code"] for item in findings).items())),
            "operational_errors": len(report["operational_errors"]),
        }
    )
    report["summary"] = summary
    return report


def exit_code(report: Mapping[str, Any], exit_zero: bool = False) -> int:
    if report.get("operational_errors"):
        return EXIT_ERROR
    if exit_zero:
        return EXIT_OK
    if any(item.get("severity") in ACTIONABLE_SEVERITIES for item in report.get("findings", [])):
        return EXIT_FINDINGS
    return EXIT_OK


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def add_output_args(parser: argparse.ArgumentParser, formats: Sequence[str] = ("table", "text", "json")) -> None:
    parser.add_argument(
        "--format",
        choices=tuple(formats),
        default=formats[0],
        help=f"output format (default: {formats[0]})",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress progress messages on stderr")
    parser.add_argument(
        "--width",
        type=int,
        default=None,
        help="table width in columns (default: detected terminal width)",
    )
    parser.add_argument(
        "--exit-zero",
        action="store_true",
        help="return 0 even when findings exist; operational errors still return 1",
    )
    parser.add_argument(
        "--include-info",
        action="store_true",
        help="show INFO findings in table/text output (JSON always includes them)",
    )


def add_cloud_args(parser: argparse.ArgumentParser) -> None:
    import os

    parser.add_argument(
        "--os-cloud",
        default=os.environ.get("OS_CLOUD"),
        help="cloud name from clouds.yaml (default: OS_CLOUD)",
    )


def terminal_width(requested: int | None) -> int:
    if requested:
        return max(40, requested)
    return max(40, shutil.get_terminal_size(fallback=(160, 24)).columns)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def display_cell(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, (Mapping, list, tuple, set)):
        value = json.dumps(json_safe(value), sort_keys=True, separators=(",", ":"))
    text = str(value).strip()
    return text if text else "-"


def render_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[Any]],
    max_widths: Mapping[str, int] | None = None,
    table_width: int | None = None,
    min_widths: Mapping[str, int] | None = None,
) -> str:
    """Render a dependency-free, wrapping table that fits ``table_width``."""

    header_values = [display_cell(header) for header in headers]
    cell_rows = [[display_cell(value) for value in row] for row in rows]
    widths: list[int] = []
    for index, header in enumerate(header_values):
        natural = max(
            [len(header)]
            + [
                max((len(part) for part in row[index].splitlines()), default=0)
                for row in cell_rows
                if index < len(row)
            ]
        )
        limit = (max_widths or {}).get(header, 40)
        widths.append(max(1, min(natural, limit)))

    if table_width:
        available = max(1, table_width - (3 * len(headers) + 1))
        minimums = [
            max(1, min(widths[index], (min_widths or {}).get(header, 1)))
            for index, header in enumerate(header_values)
        ]
        while sum(widths) > available:
            candidates = [i for i in range(len(widths)) if widths[i] > minimums[i]]
            if not candidates:
                candidates = [i for i, width in enumerate(widths) if width > 1]
            if not candidates:
                break
            index = max(candidates, key=lambda item: widths[item] - minimums[item])
            widths[index] -= 1

    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def line(values: Sequence[str]) -> str:
        return "|" + "|".join(
            f" {(values[i] or '')[: widths[i]].ljust(widths[i])} " for i in range(len(headers))
        ) + "|"

    output = [border, line(header_values), border]
    for row in cell_rows:
        values = list(row) + ["-"] * (len(headers) - len(row))
        wrapped: list[list[str]] = []
        for index in range(len(headers)):
            cell_lines: list[str] = []
            for paragraph in values[index].splitlines() or [""]:
                cell_lines.extend(
                    textwrap.wrap(paragraph, width=widths[index], break_long_words=True, break_on_hyphens=False)
                    or [""]
                )
            wrapped.append(cell_lines or [""])
        for line_index in range(max(len(lines) for lines in wrapped)):
            output.append(line([lines[line_index] if line_index < len(lines) else "" for lines in wrapped]))
        output.append(border)
    return "\n".join(output)


def _finding_text(finding: Mapping[str, Any]) -> str:
    text = str(finding.get("message", ""))
    details = finding.get("details")
    if details:
        text += "\n" + ", ".join(f"{key}={display_cell(value)}" for key, value in details.items())
    return text


def visible_findings(report: Mapping[str, Any], include_info: bool) -> list[Mapping[str, Any]]:
    return [
        item for item in report.get("findings", []) if include_info or item.get("severity") != "INFO"
    ]


def print_report(report: Mapping[str, Any], args: argparse.Namespace) -> None:
    """Print a standard report in the format requested on the command line."""

    fmt = getattr(args, "format", "table")
    include_info = getattr(args, "include_info", False)
    if fmt == "json":
        print(json.dumps(json_safe(report), indent=2, sort_keys=True))
        return

    summary = {
        key: value for key, value in report.get("summary", {}).items() if key != "findings_by_code"
    }
    findings = visible_findings(report, include_info)
    hidden_info = len(report.get("findings", [])) - len(findings)

    if fmt == "text":
        print(
            f"{report.get('tool')}: "
            + " ".join(f"{key}={display_cell(value)}" for key, value in summary.items())
        )
        for item in findings:
            resource = f" {item.get('resource_type', '')}={item.get('resource_id')}" if item.get("resource_id") else ""
            details = item.get("details")
            detail_text = (
                " (" + ", ".join(f"{k}={display_cell(v)}" for k, v in details.items()) + ")" if details else ""
            )
            print(f"{item['severity']} {item['code']}{resource}: {item['message']}{detail_text}")
        for error in report.get("operational_errors", []):
            print(f"OPERATIONAL_ERROR {error['scope']}: {error['message']}")
        if hidden_info:
            print(f"({hidden_info} INFO findings hidden; use --include-info or --format json)")
        return

    width = terminal_width(getattr(args, "width", None))
    print(f"{report.get('tool')} (read_only={'yes' if report.get('read_only') else 'no'})")
    print(
        render_table(
            ("Metric", "Value"),
            [(key, value) for key, value in summary.items()],
            {"Metric": 44, "Value": 80},
            width,
            {"Metric": 20, "Value": 12},
        )
    )
    if findings:
        rows = [
            (
                item.get("severity"),
                item.get("code"),
                f"{item.get('resource_type', '-')}\n{item.get('resource_id', '-')}",
                _finding_text(item),
            )
            for item in findings
        ]
        print("\nFindings")
        print(
            render_table(
                ("Severity", "Code", "Resource", "Details"),
                rows,
                {"Severity": 8, "Code": 40, "Resource": 38, "Details": 100},
                width,
                {"Severity": 5, "Code": 16, "Resource": 14, "Details": 24},
            )
        )
    else:
        print("\nNo findings.")
    if hidden_info:
        print(f"({hidden_info} INFO findings hidden; use --include-info or --format json)")
    errors = report.get("operational_errors", [])
    if errors:
        print("\nOperational errors (the result is incomplete)")
        print(
            render_table(
                ("Scope", "Message"),
                [(item["scope"], item["message"]) for item in errors],
                {"Scope": 36, "Message": 110},
                width,
                {"Scope": 10, "Message": 20},
            )
        )


def run_tool(build_parser, run) -> int:
    """Parse args, run ``run(args, log) -> report``, print, and pick an exit code."""

    parser = build_parser()
    args = parser.parse_args()
    log = Log(getattr(args, "quiet", False))
    tool = parser.prog
    try:
        report = run(args, log)
    except AuditError as error:
        report = new_report(tool)
        add_error(report, "fatal", error)
        finalize(report)
        if getattr(args, "format", "table") == "json":
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(f"ERROR: {sanitize_error(error)}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return EXIT_ERROR
    print_report(report, args)
    return exit_code(report, getattr(args, "exit_zero", False))
