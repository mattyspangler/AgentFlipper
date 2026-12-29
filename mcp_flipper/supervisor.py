"""flipperd supervisor: public socket, worker lifecycle, and device proxy."""

from __future__ import annotations

import json
import os
import queue
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import broker
import daemon
import flipper_manager


class WorkerManager:
    """Manager facade that proxies device calls to flipper-worker."""

    def __init__(self, socket_path: Optional[str] = None, spawn: bool = True):
        self._socket_path = socket_path or broker.worker_socket_path()
        self._spawn = spawn
        self._sock: Optional[socket.socket] = None
        self._file = None
        self._lock = threading.RLock()
        self._started = False
        self._worker_state = "starting"
        self._worker_error: Optional[str] = None
        self._proc: Optional[subprocess.Popen] = None
        self._pending: Dict[str, queue.Queue] = {}
        self._reader_stop = threading.Event()

    @property
    def socket_path(self) -> str:
        return self._socket_path

    def _close(self) -> None:
        self._reader_stop.set()
        pending = list(self._pending.values())
        self._pending.clear()
        for waiter in pending:
            waiter.put({"__closed__": "worker control closed"})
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

    def _read_responses(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                line = self._file.readline()
            except (OSError, ValueError):
                break
            if not line:
                break
            try:
                response = json.loads(line.decode("utf-8"))
            except ValueError:
                continue
            if not isinstance(response, dict):
                continue
            waiter = self._pending.pop(response.get("id"), None)
            if waiter is not None:
                waiter.put(response)
        if not stop.is_set():
            self._worker_state = "unresponsive"
            self._worker_error = "worker closed control channel"
            self._close()

    def connect(self) -> bool:
        with self._lock:
            if self._file is not None:
                return True
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                sock.connect(self._socket_path)
                self._sock = sock
                self._file = sock.makefile("rwb")
                request_id = f"hello-{time.monotonic_ns()}"
                self._file.write(json.dumps({
                    "id": request_id,
                    "method": "hello",
                    "params": {"protocol_version": broker.PROTOCOL_VERSION},
                }).encode("utf-8") + b"\n")
                self._file.flush()
                line = self._file.readline()
                response = json.loads(line.decode("utf-8")) if line else {}
                if not isinstance(response, dict):
                    self._close()
                    return False
                if response.get("id") != request_id or "result" not in response:
                    self._close()
                    return False
                result = response["result"]
                if not isinstance(result, dict):
                    self._close()
                    return False
                if result.get("protocol_version") != broker.PROTOCOL_VERSION:
                    self._close()
                    return False
                self._worker_state = "starting"
                self._worker_error = None
                self._sock.settimeout(None)
                stop = threading.Event()
                self._reader_stop = stop
                threading.Thread(target=self._read_responses, args=(stop,), daemon=True).start()
                return True
            except (OSError, ValueError) as exc:
                self._worker_error = str(exc)
                if not self._spawn:
                    self._worker_state = "unavailable"
                self._close()
                return False

    def _start_background(self) -> None:
        if self.connect():
            return
        if not self._spawn:
            self._worker_state = "unavailable"
            return
        log_path = broker.worker_log_path()
        os.makedirs(os.path.dirname(log_path), mode=0o700, exist_ok=True)
        log = open(log_path, "ab", buffering=0)
        try:
            self._proc = subprocess.Popen(
                [sys.executable, "-m", "mcp_flipper.worker", "--control", self._socket_path],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                start_new_session=True,
            )
        finally:
            log.close()
        for _ in range(50):
            if self.connect():
                return
            time.sleep(0.1)
        self._worker_state = "unavailable"
        self._worker_error = "worker control socket did not appear"

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._started = True
        threading.Thread(target=self._start_background, daemon=True).start()

    def _request(self, method: str, params: Optional[dict] = None,
                 timeout: float = 2.0) -> Dict[str, Any]:
        waiter: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            if self._file is None and not self.connect():
                return {
                    "success": False,
                    "status": self._worker_state,
                    "code": "worker_unavailable",
                    "message": self._worker_error or "worker unavailable",
                }
            request_id = f"{id(self)}-{time.monotonic_ns()}"
            payload = {"id": request_id, "method": method, "params": params or {}}
            self._pending[request_id] = waiter
            try:
                self._file.write(json.dumps(payload).encode("utf-8") + b"\n")
                self._file.flush()
            except (OSError, ValueError) as exc:
                self._pending.pop(request_id, None)
                self._worker_state = "unresponsive"
                self._worker_error = str(exc)
                self._close()
                return {
                    "success": False,
                    "status": "worker_unresponsive",
                    "code": "worker_unresponsive",
                    "message": str(exc),
                }
        try:
            response = waiter.get(timeout=timeout)
        except queue.Empty:
            self._pending.pop(request_id, None)
            self._worker_state = "unresponsive"
            self._worker_error = "worker request timed out"
            self._close()
            return {
                "success": False,
                "status": "worker_unresponsive",
                "code": "worker_unresponsive",
                "message": "worker request timed out",
            }
        if not isinstance(response, dict):
            return {
                "success": False,
                "status": "worker_protocol_mismatch",
                "code": "worker_protocol_mismatch",
                "message": "worker response was not an object",
            }
        if "__closed__" in response:
            return {
                "success": False,
                "status": "worker_unresponsive",
                "code": "worker_unresponsive",
                "message": response["__closed__"],
            }
        if response.get("id") != request_id:
            return {
                "success": False,
                "status": "worker_protocol_mismatch",
                "code": "worker_protocol_mismatch",
                "message": "worker response ID mismatch",
            }
        if "error" in response:
            error = response["error"]
            return {
                "success": False,
                "status": error.get("code", "worker_error"),
                "code": error.get("code", "worker_error"),
                "message": error.get("message", "worker error"),
            }
        result = response.get("result", {})
        return result if isinstance(result, dict) else {"result": result}

    def worker_status(self) -> dict:
        if self._file is None:
            return {
                "worker_state": self._worker_state,
                "device_connected": False,
                "device_state": self._worker_state,
                "active_task": None,
                "worker_error": self._worker_error,
                "worker_pid": self._proc.pid if self._proc is not None else None,
            }
        result = self._request("status")
        if result.get("success") is False:
            return {
                "worker_state": "unresponsive",
                "device_connected": False,
                "device_state": "unresponsive",
                "active_task": None,
                "worker_error": result.get("message"),
                "worker_pid": self._proc.pid if self._proc is not None else None,
            }
        result["worker_pid"] = self._proc.pid if self._proc is not None else None
        return result

    def is_connected(self, probe: bool = False) -> bool:
        result = self._request("is_connected", {"probe": probe})
        return bool(result.get("connected"))

    def active_task_id(self) -> Optional[str]:
        result = self._request("active_task_id")
        return result.get("task_id")

    def authorize(self, command: str, allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request("authorize", {
            "command": command,
            "allow_transmit": allow_transmit,
            "confirm": confirm,
        })

    def execute_commands(self, commands: List[str], allow_transmit: bool = False, confirm: Optional[str] = None) -> list:
        result = self._request("execute_commands", {
            "commands": commands,
            "allow_transmit": allow_transmit,
            "confirm": confirm,
        }, timeout=120.0)
        return result.get("results", [result])

    def start_task(self, command: str, scan_timeout: Optional[float] = None, *,
                   allow_transmit: bool = False, confirm: Optional[str] = None,
                   max_duration_s: Optional[float] = None) -> dict:
        return self._request("start_task", {
            "command": command,
            "scan_timeout": scan_timeout,
            "allow_transmit": allow_transmit,
            "confirm": confirm,
            "max_duration_s": max_duration_s,
        }, timeout=5.0)

    def task_status(self, task_id: str) -> dict:
        return self._request("task_status", {"task_id": task_id})

    def stop_task(self, task_id: str) -> dict:
        result = self._request("stop_task", {"task_id": task_id})
        if result.get("status") in ("worker_unresponsive", "worker_unavailable"):
            self.kill_worker()
            return {
                "success": False,
                "status": "device_wedged",
                "code": "device_wedged",
                "task_id": task_id,
                "message": "worker did not stop; device state unknown",
            }
        return result

    def kill_worker(self) -> None:
        self._close()
        proc = self._proc
        if proc is None:
            self._worker_state = "dead"
            return
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=1)
        except Exception:
            pass
        self._worker_state = "dead"

    def device_info(self, refresh: bool = False) -> dict:
        return self._request("device_info", {"refresh": refresh}, timeout=10.0)

    def reconnect(self) -> dict:
        return self._request("reconnect", timeout=10.0)

    def reboot(self, mode: str = "normal", allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request("reboot", {
            "mode": mode,
            "allow_transmit": allow_transmit,
            "confirm": confirm,
        }, timeout=30.0)

    def power_off(self, allow_transmit: bool = False, confirm: Optional[str] = None) -> dict:
        return self._request("power_off", {
            "allow_transmit": allow_transmit,
            "confirm": confirm,
        }, timeout=10.0)

    def storage_write(self, path: str, content: str, timeout: float = 10.0) -> dict:
        return self._request("storage_write", {
            "path": path,
            "content": content,
            "timeout": timeout,
        }, timeout=30.0)

    def invalidate_info_cache(self) -> None:
        self._request("invalidate_info_cache")

    def shutdown(self) -> None:
        with self._lock:
            if self._file is not None:
                try:
                    self._request("shutdown")
                except Exception:
                    pass
            self._close()
            proc = self._proc
        if proc is not None:
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    proc.kill()


def main() -> int:
    life = flipper_manager.DeviceLock("flipperd-life", path=broker.life_lock_path())
    try:
        life.acquire()
    except flipper_manager.DeviceLockError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    manager = WorkerManager()
    server = daemon.DaemonServer(
        manager,
        broker.socket_path(),
        on_listen=manager.start,
    )

    def _stop(_signum=None, _frame=None):
        server.stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.serve()
    finally:
        try:
            manager.shutdown()
        finally:
            server.stop()
            life.release()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
