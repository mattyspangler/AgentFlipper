"""Stdio-shim-side client for the local flipperd broker."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

import broker
import flipper_manager


class DaemonManager:
    """Drop-in manager facade that forwards operations to flipperd."""

    def __init__(self, socket_path: Optional[str] = None):
        self._socket_path = (
            socket_path
            or os.environ.get("AGENTFLIPPER_DAEMON_SOCKET")
            or broker.socket_path()
        )
        self._sock: Optional[socket.socket] = None
        self._file = None
        self._lock = threading.RLock()
        self._client_id: Optional[str] = None
        self._connected = False

    @property
    def socket_path(self) -> str:
        return self._socket_path

    def _connect(self) -> bool:
        try:
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            sock.connect(self._socket_path)
            self._sock = sock
            self._file = sock.makefile("rwb")
            request_id = f"hello-{time.monotonic_ns()}"
            self._file.write(
                json.dumps({
                    "id": request_id,
                    "method": "hello",
                    "params": {"protocol_version": broker.PROTOCOL_VERSION, "client_name": "flipper-mcp"},
                }).encode("utf-8") + b"\n"
            )
            self._file.flush()
            line = self._file.readline()
            response = json.loads(line.decode("utf-8")) if line else {}
            if response.get("id") != request_id or "result" not in response:
                self._close_socket()
                return False
            result = response["result"]
            if result.get("protocol_version") != broker.PROTOCOL_VERSION:
                self._close_socket()
                return False
            self._client_id = result.get("client_id")
            self._connected = True
            return True
        except (OSError, ValueError):
            self._close_socket()
            return False

    def _close_socket(self) -> None:
        self._connected = False
        try:
            if self._file is not None:
                self._file.close()
        except OSError:
            pass
        try:
            if self._sock is not None:
                self._sock.close()
        except OSError:
            pass
        self._file = None
        self._sock = None

    def ensure_daemon(self) -> bool:
        with self._lock:
            if self._connect():
                return True
            spawn = flipper_manager.DeviceLock(
                "flipperd-spawn", path=broker.spawn_lock_path()
            )
            try:
                spawn.acquire()
            except flipper_manager.DeviceLockError:
                # Another shim is spawning; wait for its socket.
                for _ in range(60):
                    if self._connect():
                        return True
                    time.sleep(0.1)
                return False
            try:
                if self._connect():
                    return True
                env = dict(os.environ)
                env["AGENTFLIPPER_MCP_SHIM"] = "0"
                env["AGENTFLIPPER_DAEMON_SOCKET"] = self._socket_path
                subprocess.Popen(
                    [sys.executable, "-m", "mcp_flipper.supervisor"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    env=env,
                )
                for _ in range(80):
                    if self._connect():
                        return True
                    time.sleep(0.1)
                return False
            finally:
                spawn.release()

    def _request(self, method: str, params: Optional[dict] = None) -> Dict[str, Any]:
        with self._lock:
            if self._file is None and not self._connect():
                return {
                    "success": False,
                    "status": "daemon_unavailable",
                    "code": "daemon_unavailable",
                    "message": "flipperd is not running.",
                }
            request_id = f"{id(self)}-{time.monotonic_ns()}"
            payload = {"id": request_id, "method": method, "params": params or {}}
            try:
                self._file.write(json.dumps(payload).encode("utf-8") + b"\n")
                self._file.flush()
                line = self._file.readline()
                if not line:
                    raise OSError("daemon closed connection")
                response = json.loads(line.decode("utf-8"))
            except (OSError, ValueError) as exc:
                self._close_socket()
                return {
                    "success": False,
                    "status": "daemon_unavailable",
                    "code": "daemon_unavailable",
                    "message": str(exc),
                }
            if response.get("id") != request_id:
                return {
                    "success": False,
                    "status": "daemon_protocol_mismatch",
                    "code": "daemon_protocol_mismatch",
                    "message": "daemon response ID mismatch",
                }
            if "error" in response:
                error = response["error"]
                return {
                    "success": False,
                    "status": error.get("status", "daemon_error"),
                    "code": error.get("code", "daemon_error"),
                    "message": error.get("message", "daemon error"),
                }
            return response.get("result", {})

    # Manager facade
    def connect(self) -> bool:
        return self.ensure_daemon()

    def disconnect(self) -> None:
        self._close_socket()

    def shutdown(self) -> None:
        self._close_socket()

    def is_connected(self, probe: bool = False) -> bool:
        result = self._request("is_connected", {"probe": probe})
        return bool(result.get("connected"))

    def active_task_id(self) -> Optional[str]:
        result = self._request("active_task_id")
        return result.get("task_id")

    def authorize(self, command: str, allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request(
            "authorize",
            {
                "command": command,
                "allow_transmit": allow_transmit,
                "confirm": confirm,
            },
        )

    def execute_commands(self, commands: List[str], allow_transmit: bool = False, confirm: Optional[str] = None) -> list:
        result = self._request(
            "execute_commands",
            {
                "commands": commands,
                "allow_transmit": allow_transmit,
                "confirm": confirm,
            },
        )
        return result.get("results", [result])

    def start_task(
        self,
        command: str,
        scan_timeout: Optional[float] = None,
        *,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> dict:
        return self._request(
            "start_task",
            {
                "command": command,
                "scan_timeout": scan_timeout,
                "allow_transmit": allow_transmit,
                "confirm": confirm,
                "max_duration_s": max_duration_s,
            },
        )

    def task_status(self, task_id: str) -> dict:
        return self._request("task_status", {"task_id": task_id})

    def stop_task(self, task_id: str) -> dict:
        return self._request("stop_task", {"task_id": task_id})

    def device_info(self, refresh: bool = False) -> dict:
        return self._request("device_info", {"refresh": refresh})

    def reconnect(self) -> dict:
        if self._file is None and not self.ensure_daemon():
            return {
                "success": False,
                "status": "daemon_unavailable",
                "code": "daemon_unavailable",
                "message": "flipperd is not running.",
            }
        return self._request("reconnect")

    def reboot(self, mode: str = "normal", allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request(
            "reboot",
            {"mode": mode, "allow_transmit": allow_transmit, "confirm": confirm},
        )

    def power_off(self, allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request(
            "power_off",
            {"allow_transmit": allow_transmit, "confirm": confirm},
        )

    def storage_write(self, path: str, content: str, timeout: float = 10.0) -> dict:
        return self._request(
            "storage_write",
            {"path": path, "content": content, "timeout": timeout},
        )

    def invalidate_info_cache(self) -> None:
        self._request("invalidate_info_cache")

    def broker_status(self) -> dict:
        return self._request("status")


__all__ = ["DaemonManager"]
