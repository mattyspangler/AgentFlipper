"""Supervisor-side worker proxy tests."""

import json
import os
import socket
import threading
import time

import pytest

from supervisor import WorkerManager
from worker import WorkerServer


class FakeManager:
    def __init__(self):
        self.connected = True
        self.active = None

    def connect(self):
        return True

    def shutdown(self):
        pass

    def is_connected(self, probe=False):
        return self.connected

    def active_task_id(self):
        return self.active

    def execute_commands(self, commands, allow_transmit=False, confirm=None):
        if getattr(self, "execute_started", None) is not None:
            self.execute_started.set()
            self.execute_release.wait(2)
        return [{"command": commands[0], "success": True, "response": "OK"}]

    def start_task(self, command, scan_timeout=None, *, allow_transmit=False,
                   confirm=None, max_duration_s=None):
        self.active = "task-1"
        return {"task_id": "task-1", "status": "running", "success": True}

    def task_status(self, task_id):
        return {"task_id": task_id, "status": "running" if self.active else "complete"}

    def stop_task(self, task_id):
        self.active = None
        return {"task_id": task_id, "status": "cancelled", "success": True}


class FakeLock:
    def __init__(self):
        self.acquired = False

    def acquire(self):
        self.acquired = True

    def release(self):
        self.acquired = False


@pytest.fixture
def worker(tmp_path):
    path = str(tmp_path / "worker.sock")
    manager = FakeManager()
    server = WorkerServer(manager, path, lock=FakeLock())
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.01)
    yield manager, path, server, thread
    server.stop()
    thread.join(timeout=2)


def test_worker_manager_connects_and_proxies(worker):
    manager, path, _server, _thread = worker
    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    status = proxy.worker_status()
    assert status["worker_state"] == "ready"
    assert status["device_connected"] is True
    assert proxy.execute_commands(["led bl 255"])[0]["success"] is True
    proxy.shutdown()


def test_worker_manager_missing_socket_is_unavailable(tmp_path):
    proxy = WorkerManager(str(tmp_path / "missing.sock"), spawn=False)
    assert proxy.connect() is False
    status = proxy.worker_status()
    assert status["worker_state"] == "unavailable"
    assert status["worker_error"]

def test_worker_manager_stop_task_kills_unresponsive_worker(tmp_path):
    path = str(tmp_path / "stuck.sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def serve():
        conn, _ = server.accept()
        reader = conn.makefile("rb")
        hello = json.loads(reader.readline().decode())
        conn.sendall(json.dumps({
            "id": hello["id"],
            "result": {"protocol_version": "1", "worker_version": "0.1.0"},
        }).encode() + b"\n")
        reader.readline()
        time.sleep(2)
        conn.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    class Proc:
        def __init__(self):
            self.killed = False

        def kill(self):
            self.killed = True

        def wait(self, timeout=None):
            return 0

    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    proc = Proc()
    proxy._proc = proc
    result = proxy.stop_task("task-1")
    assert result["status"] == "device_wedged"
    assert proc.killed is True
    proxy.shutdown()
    server.close()
    thread.join(timeout=2)

def test_worker_manager_status_while_connect_blocks(tmp_path):
    path = str(tmp_path / "blocked.sock")
    manager = FakeManager()
    manager.connect_started = threading.Event()
    manager.connect_release = threading.Event()
    manager.connected = False

    def blocking_connect():
        manager.connect_started.set()
        manager.connect_release.wait(2)
        manager.connected = True
        return True

    manager.connect = blocking_connect
    server = WorkerServer(manager, path, lock=FakeLock())
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.01)

    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    assert manager.connect_started.wait(1)
    status = proxy.worker_status()
    assert status["worker_state"] == "connecting"
    assert status["device_connected"] is False

    manager.connect_release.set()
    for _ in range(100):
        status = proxy.worker_status()
        if status["worker_state"] == "ready":
            break
        time.sleep(0.01)
    assert status["worker_state"] == "ready"
    proxy.shutdown()
    server.stop()
    thread.join(timeout=2)

def test_worker_manager_status_while_command_blocks(worker):
    manager, path, _server, _thread = worker
    manager.execute_started = threading.Event()
    manager.execute_release = threading.Event()
    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    result = []
    thread = threading.Thread(target=lambda: result.append(
        proxy.execute_commands(["led bl 255"])
    ), daemon=True)
    thread.start()
    assert manager.execute_started.wait(1)
    done = threading.Event()
    status = []

    def read_status():
        status.append(proxy.worker_status())
        done.set()

    status_thread = threading.Thread(target=read_status, daemon=True)
    status_thread.start()
    responded = done.wait(0.5)
    manager.execute_release.set()
    thread.join(timeout=2)
    status_thread.join(timeout=2)
    assert responded is True
    assert status[0]["worker_state"] == "ready"
    proxy.shutdown()

def test_worker_manager_control_survives_idle(worker):
    _manager, path, _server, _thread = worker
    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    time.sleep(1.2)
    status = proxy.worker_status()
    assert status["worker_state"] == "ready"
    proxy.shutdown()

def test_worker_manager_allows_long_blocking_command(tmp_path):
    path = str(tmp_path / "slow.sock")

    class SlowManager(FakeManager):
        def execute_commands(self, commands, allow_transmit=False, confirm=None):
            time.sleep(2.2)
            return [{"command": commands[0], "success": True, "response": "OK"}]

    server = WorkerServer(SlowManager(), path, lock=FakeLock())
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.01)
    proxy = WorkerManager(path, spawn=False)
    assert proxy.connect() is True
    result = proxy.execute_commands(["led bl 255"])
    assert result[0]["success"] is True
    proxy.shutdown()
    server.stop()
    thread.join(timeout=2)
