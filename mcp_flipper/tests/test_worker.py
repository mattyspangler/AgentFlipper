"""Worker process control-plane tests."""

import json
import os
import socket
import threading
import time

import pytest

from worker import WorkerServer


class FakeManager:
    def __init__(self):
        self.connected = False
        self.connect_started = threading.Event()
        self.connect_release = threading.Event()
        self.active = None
        self.lock_acquired_at_connect = None
        self.lock = None

    def connect(self):
        self.lock_acquired_at_connect = self.lock.acquired
        self.connect_started.set()
        self.connect_release.wait(2)
        self.connected = True
        return True

    def shutdown(self):
        self.connected = False

    def is_connected(self, probe=False):
        return self.connected

    def active_task_id(self):
        return self.active

    def authorize(self, command, allow_transmit=False, confirm=None):
        return {"allowed": True}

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


class FakeLock:
    def __init__(self):
        self.acquired = False

    def acquire(self):
        self.acquired = True

    def release(self):
        self.acquired = False


class Control:
    def __init__(self, path):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(2)
        self.sock.connect(path)
        self.file = self.sock.makefile("rwb")

    def request(self, method, params=None):
        self.file.write(json.dumps({"id": "test", "method": method, "params": params or {}}).encode() + b"\n")
        self.file.flush()
        return json.loads(self.file.readline().decode())

    def close(self):
        self.file.close()
        self.sock.close()


@pytest.fixture
def worker(tmp_path):
    manager = FakeManager()
    lock = FakeLock()
    manager.lock = lock
    path = str(tmp_path / "worker.sock")
    server = WorkerServer(manager, path, lock=lock)
    thread = threading.Thread(target=server.serve, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.01)
    yield server, manager, path, thread
    server.stop()
    thread.join(timeout=2)


def test_worker_control_responds_while_device_connect_blocks(worker):
    _server, manager, path, _thread = worker
    assert manager.connect_started.wait(1)
    control = Control(path)
    try:
        status = control.request("status")
        assert status["result"]["worker_state"] == "connecting"
        assert status["result"]["device_connected"] is False

        manager.connect_release.set()
        for _ in range(100):
            status = control.request("status")
            if status["result"]["worker_state"] == "ready":
                break
            time.sleep(0.01)
        assert status["result"]["worker_state"] == "ready"
        assert status["result"]["device_connected"] is True
    finally:
        control.close()


def test_worker_acquires_lock_before_connect(worker):
    _server, manager, path, _thread = worker
    assert manager.connect_started.wait(1)
    assert manager.lock_acquired_at_connect is True
    assert manager.lock.acquired is True


def test_worker_rejects_device_calls_until_ready(worker):
    _server, manager, path, _thread = worker
    control = Control(path)
    try:
        result = control.request("device_info")
        assert "error" in result
        assert result["error"]["code"] == "device_starting"
    finally:
        control.close()

def test_worker_control_responds_while_command_blocks(worker):
    _server, manager, path, _thread = worker
    manager.connect_release.set()
    for _ in range(100):
        control = Control(path)
        if control.request("status")["result"]["worker_state"] == "ready":
            break
        control.close()
        time.sleep(0.01)
    manager.execute_started = threading.Event()
    manager.execute_release = threading.Event()
    control.file.write(json.dumps({"id": "blocked", "method": "execute_commands",
                                   "params": {"commands": ["led bl 255"]}}).encode() + b"\n")
    control.file.flush()
    assert manager.execute_started.wait(1)
    status = control.request("status")
    assert status["result"]["worker_state"] == "ready"
    manager.execute_release.set()
    control.close()
