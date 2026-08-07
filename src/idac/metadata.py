from __future__ import annotations

from typing import Any

from .version import VERSION

BRIDGE_PLUGIN_NAME = "idac_bridge"
BRIDGE_REGISTRY_PREFIX = "idac-bridge"
BRIDGE_SOCKET_PREFIX = "idac-bridge"
IDALIB_DAEMON_NAME = "idac-idalib"
IDALIB_REGISTRY_PREFIX = "idac-idalib"
IDALIB_SOCKET_PREFIX = "idac-idalib"
BRIDGE_RUNTIME_DIRNAME = "idac"
SKILL_NAME = "idac"
WIRE_PROTOCOL_VERSION = 1
GUI_BACKEND_NAME = "gui"
IDALIB_BACKEND_NAME = "idalib"


def _endpoint_fields(
    *,
    transport: str,
    socket_path: str | None,
    host: str | None,
    port: int | None,
) -> dict[str, Any]:
    if transport == "unix" and socket_path:
        return {"transport": "unix", "socket_path": socket_path}
    if transport == "tcp" and host and port is not None:
        return {"transport": "tcp", "host": host, "port": int(port)}
    raise ValueError(f"incomplete {transport!r} transport endpoint")


def bridge_registry_payload(
    *,
    pid: int,
    socket_path: str | None,
    started_at: str | None,
    transport: str = "unix",
    host: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    return {
        "pid": pid,
        **_endpoint_fields(transport=transport, socket_path=socket_path, host=host, port=port),
        "plugin_name": BRIDGE_PLUGIN_NAME,
        "plugin_version": VERSION,
        "started_at": started_at,
        "backend": GUI_BACKEND_NAME,
    }


def idalib_registry_payload(
    *,
    pid: int,
    socket_path: str | None,
    started_at: str | None,
    database_path: str | None,
    transport: str = "unix",
    host: str | None = None,
    port: int | None = None,
) -> dict[str, Any]:
    return {
        "pid": pid,
        **_endpoint_fields(transport=transport, socket_path=socket_path, host=host, port=port),
        "server_name": IDALIB_DAEMON_NAME,
        "started_at": started_at,
        "database_path": database_path,
        "backend": IDALIB_BACKEND_NAME,
    }
