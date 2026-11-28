"""openstacksdk connection and listing helpers."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from openstack_audit.common import AuditError, add_error, resource_dict, sanitize_error


def connect(cloud: str | None, **api_versions: str | None) -> Any:
    """Open an SDK connection; ``api_versions`` like compute_api_version='2.53'."""

    try:
        import openstack
    except ImportError as error:
        raise AuditError("openstacksdk is required; install requirements.txt") from error
    kwargs = {key: value for key, value in api_versions.items() if value}
    try:
        return openstack.connect(cloud=cloud, **kwargs)
    except Exception as error:
        raise AuditError(f"could not connect to OpenStack: {sanitize_error(error)}") from error


def collect(
    report: dict[str, Any] | None,
    scope: str,
    factory: Callable[[], Iterable[Any]],
    *,
    required: bool = False,
) -> list[dict[str, Any]] | None:
    """Materialize an SDK listing as dicts.

    On failure the error is recorded in ``report`` and None is returned, so
    callers can skip checks that depend on missing data.  With
    ``required=True`` an AuditError is raised instead.
    """

    try:
        return [resource_dict(item) for item in factory()]
    except Exception as error:
        message = f"could not list {scope}: {sanitize_error(error)}"
        if required or report is None:
            raise AuditError(message) from error
        add_error(report, scope, message)
        return None


def has_service(conn: Any, service_type: str) -> bool:
    """Return True when the catalog has an endpoint for ``service_type``."""

    try:
        return bool(conn.endpoint_for(service_type))
    except Exception:
        return False


def has_block_storage(conn: Any) -> bool:
    return any(has_service(conn, kind) for kind in ("block-storage", "volumev3", "volume"))


def raw_get(conn: Any, service_type: str, path: str, microversion_header: str | None = None) -> Mapping[str, Any]:
    """GET a path relative to a catalog endpoint and return its JSON object."""

    endpoint_for = getattr(conn, "endpoint_for", None)
    session = getattr(conn, "session", None)
    if not callable(endpoint_for) or session is None:
        raise AuditError("openstacksdk connection does not expose endpoints/session")
    headers = {"Accept": "application/json"}
    if microversion_header:
        headers["OpenStack-API-Version"] = microversion_header
    try:
        endpoint = endpoint_for(service_type)
        if not endpoint:
            raise AuditError(f"no {service_type} endpoint in the service catalog")
        response = session.get(endpoint.rstrip("/") + "/" + path.lstrip("/"), headers=headers, raise_exc=False)
        if response.status_code >= 400:
            raise AuditError(f"HTTP {response.status_code}: {str(response.text).strip()[:300]}")
        body = response.json()
    except AuditError:
        raise
    except Exception as error:
        raise AuditError(sanitize_error(error)) from error
    if not isinstance(body, Mapping):
        raise AuditError(f"{service_type} returned a non-object JSON response for {path}")
    return body


def placement_get(conn: Any, path: str, api_version: str) -> Mapping[str, Any]:
    return raw_get(conn, "placement", path, f"placement {api_version}")
