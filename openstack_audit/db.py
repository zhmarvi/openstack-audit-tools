"""Database URL handling and read-only SQLAlchemy engines.

URL sources, in order of preference:

1. ``--<name>-db-url-file PATH``: a file (mode 0600) with one SQLAlchemy URL
   per line.  Nothing appears in shell history or the process list.
2. An environment variable such as ``NOVA_DB_URL``.
3. ``--<name>-db-url URL``: supported, but visible to other local users
   through the process list, so a warning is printed.

Every engine created by :func:`readonly_engine` sets the session to
read-only on connect, so the database rejects writes even when the account
has write privileges.
"""

from __future__ import annotations

import argparse
import os
import stat
from collections.abc import Sequence
from typing import Any

from openstack_audit.common import AuditError, Log, sanitize_error


def add_db_args(parser: argparse.ArgumentParser, name: str, label: str, env_name: str | None = None) -> None:
    env_text = f", or {env_name}" if env_name else ""
    parser.add_argument(
        f"--{name}-db-url-file",
        action="append",
        default=[],
        metavar="PATH",
        help=f"file with one {label} SQLAlchemy URL per line (preferred{env_text})",
    )
    parser.add_argument(
        f"--{name}-db-url",
        action="append",
        default=[],
        metavar="URL",
        help=f"{label} SQLAlchemy URL; visible in the process list, prefer the -file option",
    )


def read_url_file(path: str, log: Log | None = None) -> list[str]:
    try:
        info = os.stat(path)
    except FileNotFoundError as error:
        raise AuditError(f"database URL file not found: {path}") from error
    if info.st_mode & (stat.S_IRWXG | stat.S_IRWXO) and log:
        log.warn(f"{path} is readable by group/other; chmod 600 it")
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as error:
        raise AuditError(f"could not read database URL file {path}: {error.__class__.__name__}") from error
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def resolve_urls(
    cli_urls: Sequence[str] | None,
    url_files: Sequence[str] | None,
    env_name: str | None,
    log: Log | None = None,
) -> list[str]:
    urls: list[str] = []
    for path in url_files or []:
        urls.extend(read_url_file(path, log))
    if not urls and env_name and os.environ.get(env_name):
        urls.extend(value for value in os.environ[env_name].split() if value)
    if cli_urls:
        if log:
            log.warn("database URLs passed on the command line are visible in the process list")
        urls.extend(url for url in cli_urls if url)
    seen: set[str] = set()
    unique = []
    for url in urls:
        if url not in seen:
            seen.add(url)
            unique.append(url)
    return unique


def _sqlalchemy() -> Any:
    try:
        import sqlalchemy
    except ImportError as error:
        raise AuditError("SQLAlchemy is required; install requirements.txt") from error
    return sqlalchemy


def redact_url(url: str) -> str:
    try:
        return _sqlalchemy().engine.make_url(url).render_as_string(hide_password=True)
    except Exception:
        return sanitize_error(url)


def url_database(url: str) -> str | None:
    try:
        return _sqlalchemy().engine.make_url(url).database
    except Exception:
        return None


def readonly_engine(url: str, statement_timeout_seconds: int | None = None) -> Any:
    """Return an engine whose sessions are read-only at the database level."""

    sa = _sqlalchemy()
    try:
        engine = sa.create_engine(url, pool_pre_ping=True, poolclass=sa.pool.NullPool)
    except Exception as error:
        raise AuditError(f"could not create database engine: {sanitize_error(error)}") from error
    dialect = engine.dialect.name

    @sa.event.listens_for(engine, "connect")
    def _set_read_only(dbapi_connection: Any, _record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            if dialect in {"mysql", "mariadb"}:
                cursor.execute("SET SESSION TRANSACTION READ ONLY")
                if statement_timeout_seconds:
                    try:
                        # MariaDB
                        cursor.execute(f"SET SESSION max_statement_time={int(statement_timeout_seconds)}")
                    except Exception:
                        try:
                            # MySQL 5.7+/8.0 (milliseconds, SELECT only)
                            cursor.execute(
                                f"SET SESSION MAX_EXECUTION_TIME={int(statement_timeout_seconds) * 1000}"
                            )
                        except Exception:
                            pass
            elif dialect == "postgresql":
                cursor.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
                if statement_timeout_seconds:
                    cursor.execute(f"SET statement_timeout = {int(statement_timeout_seconds) * 1000}")
        finally:
            cursor.close()

    return engine


def query(engine: Any, sql: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    sa = _sqlalchemy()
    try:
        with engine.connect() as connection:
            result = connection.execute(sa.text(sql), params or {})
            return [dict(row._mapping) for row in result]
    except Exception as error:
        raise AuditError(sanitize_error(error)) from error


def discover_cells(
    api_url: str,
    host_override: str | None = None,
    log: Log | None = None,
) -> list[tuple[str, str]]:
    """Return ``(label, url)`` for every cell in ``nova_api.cell_mappings``.

    ``host_override`` (``HOST`` or ``HOST:PORT``) replaces the host in every
    discovered URL.  Use it when the stored host is not resolvable from where
    the tool runs, for example Genestack's in-cluster
    ``mariadb-cluster-primary`` name seen from a bastion.
    """

    sa = _sqlalchemy()
    engine = readonly_engine(api_url)
    try:
        rows = query(engine, "SELECT uuid, name, database_connection FROM cell_mappings")
    except AuditError as error:
        raise AuditError(f"could not read nova_api.cell_mappings: {error}") from error
    finally:
        engine.dispose()

    override_host = override_port = None
    if host_override:
        override_host, _, port = host_override.partition(":")
        override_port = int(port) if port else None

    cells: list[tuple[str, str]] = []
    for row in rows:
        label = f"cell:{row.get('name') or row.get('uuid')}"
        connection = (row.get("database_connection") or "").strip()
        if not connection:
            if log:
                log.warn(f"{label} has no database_connection; skipped")
            continue
        if "{" in connection:
            raise AuditError(
                f"{label} uses a templated database_connection; pass the cell URLs explicitly"
            )
        if override_host:
            parsed = sa.engine.make_url(connection)
            parsed = parsed.set(host=override_host, port=override_port or parsed.port)
            connection = parsed.render_as_string(hide_password=False)
        cells.append((label, connection))
    return cells
