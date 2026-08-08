from __future__ import annotations

import contextlib
import errno
import json
import os
import socket
import socketserver
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_TIMEOUT_REQUIRED_OPS = frozenset({"search_bytes", "strings"})
_LOCAL_TCP_HOST = "127.0.0.1"
LOCAL_STREAM_USES_UNIX = hasattr(socket, "AF_UNIX")


@dataclass(frozen=True)
class LocalEndpoint:
    transport: str
    socket_path: Path | None = None
    host: str | None = None
    port: int | None = None

    @classmethod
    def unix(cls, socket_path: str | Path) -> LocalEndpoint:
        return cls(transport="unix", socket_path=Path(socket_path))

    @classmethod
    def tcp(cls, host: str, port: int) -> LocalEndpoint:
        normalized_host = str(host).strip()
        normalized_port = int(port)
        if normalized_host != _LOCAL_TCP_HOST or not 1 <= normalized_port <= 65535:
            raise ValueError(f"unsafe local TCP endpoint: {normalized_host}:{normalized_port}")
        return cls(transport="tcp", host=normalized_host, port=normalized_port)

    @classmethod
    def from_registry(cls, payload: dict[str, Any]) -> LocalEndpoint:
        if not isinstance(payload, dict):
            raise ValueError("local endpoint registry payload must be an object")
        transport = str(payload.get("transport") or ("unix" if payload.get("socket_path") else "")).strip()
        if transport == "unix":
            raw_path = str(payload.get("socket_path") or "").strip()
            if not raw_path:
                raise ValueError("Unix endpoint is missing socket_path")
            return cls.unix(raw_path)
        if transport == "tcp":
            return cls.tcp(str(payload.get("host") or ""), int(payload.get("port") or 0))
        raise ValueError(f"unsupported local transport: {transport!r}")

    def registry_fields(self) -> dict[str, Any]:
        if self.transport == "unix" and self.socket_path is not None:
            return {"transport": "unix", "socket_path": str(self.socket_path)}
        if self.transport == "tcp" and self.host is not None and self.port is not None:
            return {"transport": "tcp", "host": self.host, "port": self.port}
        raise ValueError(f"incomplete local endpoint: {self!r}")

    def is_available(self) -> bool:
        return self.socket_path.exists() if self.transport == "unix" and self.socket_path is not None else True

    def display(self) -> str:
        if self.transport == "unix" and self.socket_path is not None:
            return str(self.socket_path)
        if self.transport == "tcp" and self.host is not None and self.port is not None:
            return f"tcp://{self.host}:{self.port}"
        return "<invalid endpoint>"


class LocalStreamServer(socketserver.TCPServer):
    """Unix-domain server where available, loopback TCP server otherwise."""

    address_family = getattr(socket, "AF_UNIX", socket.AF_INET) if LOCAL_STREAM_USES_UNIX else socket.AF_INET


def local_server_address(socket_path: Path) -> Any:
    if LOCAL_STREAM_USES_UNIX:
        return str(socket_path)
    return (_LOCAL_TCP_HOST, 0)


def local_endpoint_for_server(socket_path: Path, server: socketserver.BaseServer) -> LocalEndpoint:
    if LOCAL_STREAM_USES_UNIX:
        return LocalEndpoint.unix(socket_path)
    address = server.server_address
    if not isinstance(address, tuple) or len(address) < 2:
        raise OSError(errno.EINVAL, f"invalid local TCP server address: {address!r}")
    return LocalEndpoint.tcp(str(address[0]), int(str(address[1])))


def connect_local_socket(endpoint: LocalEndpoint, *, timeout: float | None) -> socket.socket:
    """Connect to a Unix-domain or loopback-TCP endpoint."""

    if endpoint.transport == "unix" and endpoint.socket_path is not None:
        if not hasattr(socket, "AF_UNIX"):
            raise OSError(errno.EAFNOSUPPORT, "Unix-domain sockets are unavailable on this platform")
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        address: str | tuple[str, int] = str(endpoint.socket_path)
    elif endpoint.transport == "tcp" and endpoint.host is not None and endpoint.port is not None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        address = (endpoint.host, endpoint.port)
    else:
        raise OSError(errno.EINVAL, f"incomplete local endpoint: {endpoint!r}")

    try:
        if timeout is not None:
            sock.settimeout(timeout)
        sock.connect(address)
    except BaseException:
        sock.close()
        raise
    return sock


def pid_is_live(pid: int) -> bool:
    if os.name == "nt":
        import _winapi

        try:
            handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE, False, int(pid))
        except OSError as exc:
            return exc.winerror == 5  # Access denied still proves that the process exists.
        try:
            return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_TIMEOUT
        finally:
            _winapi.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def pid_command_line(pid: int) -> str | None:
    """Return the process command line for ``pid`` when it can be queried safely."""

    is_windows = os.name == "nt"
    command = (
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
            f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {int(pid)}').CommandLine",
        ]
        if is_windows
        else ["ps", "-o", "args=", "-p", str(pid)]
    )
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8" if is_windows else None,
            errors="replace" if is_windows else None,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        return None
    return lines[0]


def normalize_timeout(raw_timeout: float | None) -> float | None:
    if raw_timeout is None:
        return None
    timeout = float(raw_timeout)
    if timeout <= 0:
        raise ValueError("backend timeout must be greater than 0")
    return timeout


def require_timeout_for_operation(op: str, timeout: float | None) -> None:
    if op in _TIMEOUT_REQUIRED_OPS and timeout is None:
        raise ValueError(f"operation `{op}` requires a request timeout (`--timeout` on the CLI)")


def recv_all(sock) -> list[bytes]:
    chunks: list[bytes] = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            return chunks
        chunks.append(chunk)


def read_request_bytes(connection, *, timeout: float, max_bytes: int) -> bytes:
    connection.settimeout(timeout)
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = connection.recv(65536)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"request body exceeds maximum size of {max_bytes} bytes")
        chunks.append(chunk)


def atomic_write_json(path: Path, payload: Any) -> None:
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f"{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temp_path = Path(handle.name)
            handle.write(json.dumps(payload, indent=2, sort_keys=True))
        assert temp_path is not None
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            with contextlib.suppress(FileNotFoundError):
                temp_path.unlink()
