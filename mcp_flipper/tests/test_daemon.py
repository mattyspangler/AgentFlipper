"""Daemon/proxy lifecycle and shared-task tests."""

import json
import os
import subprocess
import sys
import threading
import time

import daemon_client

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from daemon import DaemonServer, TaskBook  # noqa: E402
import broker  # noqa: E402
from daemon_client import DaemonManager  # noqa: E402


class FakeManager:
    def __init__(self):
        self.connected = True
        self.active = None
        self.calls = []

    def is_connected(self, probe=False):
        return self.connected

    def active_task_id(self):
        return self.active

    def authorize(self, command, allow_transmit=False, confirm=None):
        return {"allowed": True, "tier": "read", "effect": "observe"}

    def execute_commands(self, commands, allow_transmit=False, confirm=None):
        self.calls.append(("commands", list(commands)))
        return [{"command": commands[0], "success": True, "response": "OK"}]

    def start_task(self, command, scan_timeout=None, *, allow_transmit=False,
                   confirm=None, max_duration_s=None):
        self.calls.append(("start", command))
        self.active = "task-1"
        return {"task_id": "task-1", "status": "running", "success": True}

    def task_status(self, task_id):
        return {
            "task_id": task_id,
            "status": "running" if self.active else "complete",
            "success": True,
        }

    def stop_task(self, task_id):
        self.active = None
        return {"task_id": task_id, "status": "cancelled", "success": True}

    def device_info(self, refresh=False):
        return {"firmware_version": "1.3.4"}

    def reconnect(self):
        return {"success": True}

    def reboot(self, mode="normal", allow_transmit=False, confirm=None):
        return {"success": True}

    def power_off(self, allow_transmit=False, confirm=None):
        return {"success": True}

    def storage_write(self, path, content, timeout=10.0):
        return {"success": True, "path": path}

    def invalidate_info_cache(self):
        return None


@pytest.fixture
def daemon(tmp_path):
    manager = FakeManager()
    path = str(tmp_path / "flipperd.sock")
    server = DaemonServer(manager, path)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(50):
        if os.path.exists(path):
            break
        time.sleep(0.01)
    yield server, manager, path, thread
    server.stop()
    thread.join(timeout=2)


def test_socket_is_private(daemon):
    _server, _manager, path, _thread = daemon
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"


def test_socket_is_bound_before_on_listen(tmp_path):
    path = str(tmp_path / "ordered.sock")
    seen = []
    server = DaemonServer(
        FakeManager(),
        path,
        on_listen=lambda: seen.append(os.path.exists(path)),
    )
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(100):
        if seen:
            break
        time.sleep(0.01)
    assert seen == [True]
    server.stop()
    thread.join(timeout=2)


def test_task_history_is_bounded():
    book = TaskBook()
    for index in range(60):
        task_id = f"task-{index}"
        book.start({"task_id": task_id, "status": "running"}, "client", "tool")
        book.update(task_id, {"status": "complete"})
    snapshot = book.snapshot()
    assert snapshot["active"] is None
    assert len(snapshot["history"]) == 10
    assert snapshot["history"][-1]["task_id"] == "task-59"


def test_taskbook_closes_wedged_task():
    book = TaskBook()
    book.start({"task_id": "task-1", "status": "running"}, "client", "tool")
    book.update("task-1", {"status": "device_wedged", "message": "worker died"})
    snapshot = book.snapshot()
    assert snapshot["active"] is None
    assert snapshot["history"][-1]["task_id"] == "task-1"
    assert snapshot["history"][-1]["status"] == "device_wedged"


def client(path):
    manager = DaemonManager(path)
    assert manager.ensure_daemon() is True
    return manager


def test_two_shims_share_one_daemon(daemon):
    server, manager, path, _thread = daemon
    first = client(path)
    second = client(path)
    assert first.is_connected() is True
    assert second.is_connected() is True
    assert first.execute_commands(["led bl 255"])[0]["success"] is True
    assert manager.calls == [("commands", ["led bl 255"])]
    first.shutdown()
    second.shutdown()


def test_shared_active_task_and_history(daemon):
    server, manager, path, _thread = daemon
    first = client(path)
    second = client(path)
    started = first.start_task("subghz sweep")
    assert started["task_id"] == "task-1"
    assert second.task_status("task-1")["status"] == "running"
    status = second.broker_status()
    assert status["active_task"] == "task-1"
    assert status["active_task_record"]["task_id"] == "task-1"
    assert status["quiescent"] is False
    stopped = second.stop_task("task-1")
    assert stopped["status"] == "cancelled"
    after = first.broker_status()
    assert after["quiescent"] is True
    assert after["task_history"][0]["task_id"] == "task-1"
    first.shutdown()
    second.shutdown()


def test_task_owner_disconnect_does_not_stop_task(daemon):
    server, manager, path, _thread = daemon
    first = client(path)
    second = client(path)
    first.start_task("subghz sweep")
    first.shutdown()
    time.sleep(0.1)
    status = second.broker_status()
    assert status["active_task"] == "task-1"
    assert status["active_task_record"]["task_id"] == "task-1"
    assert status["active_task_owner_connected"] is False
    second.shutdown()


def test_spawn_race_produces_one_daemon(tmp_path, monkeypatch):
    path = str(tmp_path / "race.sock")
    fake = FakeManager()
    spawned = []
    lock = threading.Lock()
    servers = []

    def fake_popen(*args, **kwargs):
        with lock:
            spawned.append(1)
            server = DaemonServer(fake, path)
            thread = threading.Thread(target=server.serve, daemon=True)
            thread.start()
            servers.append((server, thread))
        return object()

    monkeypatch.setattr(daemon_client.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        daemon_client.broker, "spawn_lock_path",
        lambda: str(tmp_path / "spawn.lock"),
    )
    managers = [DaemonManager(path), DaemonManager(path)]
    results = []
    threads = [
        threading.Thread(target=lambda m=m: results.append(m.ensure_daemon()))
        for m in managers
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)
    assert results == [True, True]
    assert len(spawned) == 1
    for manager in managers:
        manager.shutdown()
    for server, thread in servers:
        server.stop()
        thread.join(timeout=2)


def test_protocol_mismatch_is_refused(tmp_path):
    import socket as socket_module

    path = str(tmp_path / "bad.sock")
    server = socket_module.socket(socket_module.AF_UNIX, socket_module.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        reader = conn.makefile("rb")
        request = json.loads(reader.readline().decode("utf-8"))
        conn.sendall(json.dumps({
            "id": request["id"],
            "result": {"protocol_version": "999", "client_id": "bad"},
        }).encode("utf-8") + b"\n")
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    manager = DaemonManager(path)
    assert manager._connect() is False
    manager.shutdown()
    server.close()
    thread.join(timeout=2)


def test_ensure_daemon_spawns_one_daemon(tmp_path, monkeypatch):
    path = str(tmp_path / "spawned.sock")
    fake = FakeManager()
    servers = []
    commands = []

    def fake_popen(*args, **kwargs):
        commands.append(args[0])
        server = DaemonServer(fake, path)
        thread = threading.Thread(target=server.serve, daemon=True)
        thread.start()
        servers.append((server, thread))
        return object()

    monkeypatch.setattr(daemon_client.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        daemon_client.broker, "spawn_lock_path",
        lambda: str(tmp_path / "spawn.lock"),
    )
    manager = DaemonManager(path)
    assert manager.ensure_daemon() is True
    assert manager.is_connected() is True
    manager.shutdown()
    assert "mcp_flipper.supervisor" in commands[0]
    for server, thread in servers:
        server.stop()
        thread.join(timeout=2)


def test_server_shim_mode_uses_daemon_proxy(daemon, tmp_path):
    _server, _manager, path, _thread = daemon
    code = (
        "import server; "
        "print(server.manager.is_connected()); "
        "print(server.manager.execute_commands(['led bl 255'])[0]['success'])"
    )
    env = dict(os.environ)
    env["AGENTFLIPPER_MCP_SHIM"] = "1"
    env["AGENTFLIPPER_DAEMON_SOCKET"] = path
    env["PYTHONPATH"] = os.path.join(os.path.dirname(__file__), "..")
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    # The subprocess needs the repo on sys.path for the flat test imports.
    assert proc.returncode == 0, proc.stderr
    assert "True" in proc.stdout


def test_no_daemon_is_reported(tmp_path):
    manager = DaemonManager(str(tmp_path / "missing.sock"))
    assert manager._connect() is False
    assert manager._request("status")["code"] == "daemon_unavailable"
    manager.shutdown()


def test_v1_daemon_main_fails_closed():
    import daemon

    assert daemon.main() == 1
