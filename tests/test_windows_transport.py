from __future__ import annotations

import json
import os
import socket
import socketserver
import subprocess
import threading
from pathlib import Path

import pytest

from idac import paths
from idac.metadata import bridge_registry_payload, idalib_registry_payload
from idac.transport import common, gui, idalib
from idac.transport.common import (
    LOCAL_STREAM_USES_UNIX,
    LocalEndpoint,
    LocalStreamServer,
    connect_local_socket,
    local_endpoint_for_server,
    local_server_address,
    pid_is_live,
)
from idac.transport.idalib import IdaLibInstance
from idac.version import VERSION


class _EchoHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        payload = self.rfile.read()
        self.wfile.write(payload)


def test_local_endpoint_registry_contract() -> None:
    unix = LocalEndpoint.from_registry({"socket_path": "/tmp/idac.sock"})
    tcp = LocalEndpoint.from_registry({"transport": "tcp", "host": "127.0.0.1", "port": 43210})

    assert unix.registry_fields() == {"transport": "unix", "socket_path": str(Path("/tmp/idac.sock"))}
    assert tcp.registry_fields() == {
        "transport": "tcp",
        "host": "127.0.0.1",
        "port": 43210,
    }
    with pytest.raises(ValueError, match="unsafe local TCP endpoint"):
        LocalEndpoint.tcp("0.0.0.0", 43210)


def test_local_stream_round_trip(tmp_path: Path) -> None:
    socket_path = tmp_path / "transport.sock"
    server = LocalStreamServer(local_server_address(socket_path), _EchoHandler)
    endpoint = local_endpoint_for_server(socket_path, server)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with connect_local_socket(endpoint, timeout=2.0) as client:
            client.sendall(b"ping")
            client.shutdown(socket.SHUT_WR)
            assert client.recv(4) == b"ping"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)
        if endpoint.socket_path is not None:
            endpoint.socket_path.unlink(missing_ok=True)

    assert endpoint.transport == ("unix" if LOCAL_STREAM_USES_UNIX else "tcp")
    if endpoint.transport == "tcp":
        assert endpoint.host == "127.0.0.1"
        assert endpoint.port is not None


def test_tcp_registry_payloads_have_no_fake_socket_path() -> None:
    bridge = bridge_registry_payload(
        pid=7,
        socket_path=None,
        started_at="now",
        transport="tcp",
        host="127.0.0.1",
        port=43210,
    )
    worker = idalib_registry_payload(
        pid=8,
        socket_path=None,
        started_at="now",
        database_path="sample.i64",
        transport="tcp",
        host="127.0.0.1",
        port=43211,
    )

    assert bridge["transport"] == "tcp"
    assert bridge["host"] == "127.0.0.1"
    assert bridge["port"] == 43210
    assert "socket_path" not in bridge
    assert worker["transport"] == "tcp"
    assert worker["port"] == 43211
    assert "socket_path" not in worker


def test_gui_loads_tcp_registry(monkeypatch, tmp_path: Path) -> None:
    registry = tmp_path / "idac-bridge-4321.json"
    registry.write_text(
        json.dumps(
            {
                "pid": 4321,
                "transport": "tcp",
                "host": "127.0.0.1",
                "port": 43210,
                "plugin_name": "idac_bridge",
                "plugin_version": VERSION,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(gui, "pid_is_live", lambda pid: pid == 4321)
    monkeypatch.setattr(gui, "_pid_non_gui_bridge_reason", lambda _pid: None)

    instance = gui._load_instance(registry)

    assert instance is not None
    assert instance.transport == "tcp"
    assert instance.socket_path is None
    assert instance.endpoint == LocalEndpoint.tcp("127.0.0.1", 43210)


def test_idalib_loads_tcp_registry(monkeypatch, tmp_path: Path) -> None:
    database = str(tmp_path / "sample.i64")
    registry = tmp_path / "idac-idalib-4321.json"
    registry.write_text(
        json.dumps(
            {
                "pid": 4321,
                "transport": "tcp",
                "host": "127.0.0.1",
                "port": 43210,
                "database_path": database,
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(idalib, "pid_is_live", lambda pid: pid == 4321)

    instance = idalib._instance_from_registry(registry)

    assert instance is not None
    assert instance.transport == "tcp"
    assert instance.socket_path is None
    assert instance.endpoint == LocalEndpoint.tcp("127.0.0.1", 43210)


@pytest.mark.skipif(os.name != "nt", reason="Windows runtime path only")
def test_windows_runtime_defaults_to_local_app_data(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("IDAC_RUNTIME_DIR", raising=False)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    assert paths.runtime_dir() == tmp_path / "idac" / "run"


@pytest.mark.skipif(os.name != "nt", reason="Windows process handles are required")
def test_windows_pid_liveness_does_not_use_os_kill() -> None:
    assert pid_is_live(os.getpid()) is True
    proc = subprocess.Popen([os.environ.get("COMSPEC", "cmd.exe"), "/d", "/c", "exit 0"])
    proc.wait(timeout=10.0)
    assert pid_is_live(proc.pid) is False


def test_windows_pid_command_line_forces_utf8_powershell_output(monkeypatch) -> None:
    seen_commands: list[list[str]] = []
    seen_kwargs: list[dict[str, object]] = []

    def fake_run(command, **kwargs):
        seen_commands.append(command)
        seen_kwargs.append(kwargs)
        return subprocess.CompletedProcess(
            command,
            0,
            stdout='"C:\\Program Files\\IDA 专业版\\ida.exe"\n',
            stderr="",
        )

    monkeypatch.setattr(common.os, "name", "nt")
    monkeypatch.setattr(common.subprocess, "run", fake_run)

    assert common.pid_command_line(3196) == '"C:\\Program Files\\IDA 专业版\\ida.exe"'
    assert "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()" in seen_commands[0][-1]
    assert seen_kwargs[0]["encoding"] == "utf-8"
    assert seen_kwargs[0]["errors"] == "replace"


@pytest.mark.skipif(os.name != "nt", reason="Windows console launcher path only")
def test_windows_worker_uses_venv_python_beside_console_launcher(monkeypatch, tmp_path: Path) -> None:
    launcher = tmp_path / "idac.exe"
    python = tmp_path / "python.exe"
    launcher.touch()
    python.touch()
    monkeypatch.setattr(idalib.sys, "executable", str(launcher))

    assert idalib._worker_python_executable() == str(python)


@pytest.mark.skipif(os.name != "nt", reason="Windows venv launcher path only")
def test_windows_registry_wait_accepts_worker_child_pid(monkeypatch, tmp_path: Path) -> None:
    database = str(tmp_path / "sample.i64")
    registry = tmp_path / "idac-idalib-child.json"
    instance = IdaLibInstance(
        pid=5678,
        socket_path=None,
        registry_path=registry,
        database_path=database,
        started_at=None,
        meta={},
        transport="tcp",
        host="127.0.0.1",
        port=43210,
    )

    class _LauncherProc:
        pid = 1234

        @staticmethod
        def poll():
            return None

    monkeypatch.setattr(idalib, "idalib_registry_paths", lambda: [registry])
    monkeypatch.setattr(idalib, "_instance_from_registry", lambda path: instance if path == registry else None)

    found = idalib._wait_for_registry(_LauncherProc(), database, timeout=1.0)

    assert found is instance
    assert found.pid != _LauncherProc.pid


@pytest.mark.skipif(os.name != "nt", reason="Windows daemon startup path only")
def test_windows_daemon_startup_waits_for_registry(monkeypatch, tmp_path: Path) -> None:
    database = str(tmp_path / "sample.i64")
    instance = IdaLibInstance(
        pid=4321,
        socket_path=None,
        registry_path=tmp_path / "idac-idalib-4321.json",
        database_path=database,
        started_at=None,
        meta={},
        transport="tcp",
        host="127.0.0.1",
        port=43210,
    )
    seen: dict[str, object] = {}

    class _FakeProc:
        pid = 4321

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _FakeProc()

    def fake_wait(proc, database_path, *, timeout):
        seen["proc"] = proc
        seen["database_path"] = database_path
        seen["timeout"] = timeout
        return instance

    monkeypatch.setattr(idalib.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(idalib, "_wait_for_registry", fake_wait)

    started = idalib._start_windows_daemon_for_database(
        database,
        startup_timeout=120.0,
        run_auto_analysis=True,
    )

    assert started is instance
    assert "--ready-fd" not in seen["cmd"]
    kwargs = seen["kwargs"]
    assert "pass_fds" not in kwargs
    assert kwargs["creationflags"] & subprocess.CREATE_NO_WINDOW
    assert seen["database_path"] == database
    assert seen["timeout"] == 120.0
