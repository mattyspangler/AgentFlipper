"""flipperd: one local owner of the Flipper device and its shared task state."""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import uuid
from collections import deque
from typing import Any, Dict, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import broker


class TaskBook:
    """Shared active task and bounded terminal history, owned by the daemon."""

    HISTORY_LIMIT = 50

    def __init__(self):
        self._lock = threading.Lock()
        self._active: Optional[dict] = None
        self._history = deque(maxlen=self.HISTORY_LIMIT)

    def start(self, result: dict, owner: str, tool: str) -> None:
        task_id = result.get("task_id")
        if not task_id:
            return
        now = time.time()
        with self._lock:
            record = {
                "task_id": task_id,
                "owner_client_id": owner,
                "owner_label": owner,
                "tool": tool,
                "kind": "streaming",
                "status": result.get("status", "running"),
                "created_at": now,
                "started_at": now,
                "ended_at": None,
                "owner_connected": True,
                "stopped_by": None,
                "result": None,
            }
            self._active = record

    def update(self, task_id: str, status: dict, stopped_by: Optional[str] = None) -> None:
        with self._lock:
            record = self._active
            if record is None or record["task_id"] != task_id:
                record = next(
                    (item for item in self._history if item["task_id"] == task_id),
                    None,
                )
            if record is None:
                return
            state = status.get("status")
            if state:
                record["status"] = state
            if stopped_by is not None:
                record["stopped_by"] = stopped_by
            if state in (
                "complete", "error", "cancelled", "refused_input",
                "failed", "device_wedged", "recovery_required",
            ):
                record["ended_at"] = time.time()
                record["result"] = {
                    key: status.get(key)
                    for key in ("ended_by", "code", "message")
                    if status.get(key) is not None
                }
                if self._active is record:
                    self._active = None
                    self._history.append(record)
    def disconnect(self, client_id: str) -> None:
        with self._lock:
            for record in list(self._history) + ([self._active] if self._active else []):
                if record["owner_client_id"] == client_id:
                    record["owner_connected"] = False

    def snapshot(self) -> dict:
        with self._lock:
            active = dict(self._active) if self._active else None
            history = [dict(item) for item in list(self._history)[-10:]]
            return {"active": active, "history": history,
                    "quiescent": active is None}


class DaemonServer:
    def __init__(self, manager, socket_path: str, on_listen=None):
        self.manager = manager
        self.socket_path = socket_path
        self.on_listen = on_listen
        self.task_book = TaskBook()
        self._clients = set()
        self._clients_lock = threading.Lock()
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None

    def _dispatch(self, method: str, params: dict, client_id: str) -> Any:
        if method == "hello":
            return {
                "protocol_version": broker.PROTOCOL_VERSION,
                "daemon_version": broker.DAEMON_VERSION,
                "client_id": client_id,
                "status": self.status(),
            }
        if method == "is_connected":
            return {"connected": self.manager.is_connected(probe=bool(params.get("probe")))}
        if method == "active_task_id":
            return {"task_id": self.manager.active_task_id()}
        if method == "authorize":
            return self.manager.authorize(
                params["command"],
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
            )
        if method == "execute_commands":
            return {"results": self.manager.execute_commands(
                list(params.get("commands") or []),
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
            )}
        if method == "start_task":
            result = self.manager.start_task(
                params["command"],
                scan_timeout=params.get("scan_timeout"),
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
                max_duration_s=params.get("max_duration_s"),
            )
            self.task_book.start(result, client_id, params.get("tool", "start_task"))
            return result
        if method == "task_status":
            result = self.manager.task_status(params["task_id"])
            self.task_book.update(params["task_id"], result)
            return result
        if method == "stop_task":
            result = self.manager.stop_task(params["task_id"])
            self.task_book.update(params["task_id"], result, stopped_by=client_id)
            return result
        if method == "device_info":
            return self.manager.device_info(refresh=bool(params.get("refresh")))
        if method == "reconnect":
            return self.manager.reconnect()
        if method == "reboot":
            return self.manager.reboot(
                mode=params.get("mode", "normal"),
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
            )
        if method == "power_off":
            return self.manager.power_off(
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
            )
        if method == "storage_write":
            return self.manager.storage_write(
                params["path"], params["content"],
                timeout=float(params.get("timeout", 10.0)),
            )
        if method == "invalidate_info_cache":
            invalidate = getattr(self.manager, "invalidate_info_cache", None)
            if callable(invalidate):
                invalidate()
            return {"success": True}
        if method == "status":
            return self.status()
        raise ValueError(f"unknown daemon method: {method}")

    def status(self) -> dict:
        worker_status = getattr(self.manager, "worker_status", None)
        worker = worker_status() if callable(worker_status) else None
        active = self.task_book.snapshot()
        record = active["active"]
        with self._clients_lock:
            clients = len(self._clients)
        if worker is not None:
            device_connected = bool(worker.get("device_connected"))
            active_task = worker.get("active_task") or (record["task_id"] if record else None)
            worker_state = worker.get("worker_state", "unavailable")
            device_state = worker.get("device_state", "unavailable")
            worker_error = worker.get("worker_error")
            worker_pid = worker.get("worker_pid")
        else:
            if record is not None and self.manager.active_task_id() is None:
                result = self.manager.task_status(record["task_id"])
                self.task_book.update(record["task_id"], result)
                active = self.task_book.snapshot()
                record = active["active"]
            device_connected = self.manager.is_connected()
            active_task = record["task_id"] if record else None
            worker_state = "ready" if device_connected else "unavailable"
            device_state = "connected" if device_connected else "unavailable"
            worker_error = None
            worker_pid = None
        return {
            "daemon_connected": True,
            "daemon_pid": os.getpid(),
            "daemon_protocol": broker.PROTOCOL_VERSION,
            "worker_state": worker_state,
            "worker_pid": worker_pid,
            "worker_error": worker_error,
            "device_connected": device_connected,
            "device_state": device_state,
            "active_task": active_task,
            "active_task_record": record,
            "active_task_owner": record.get("owner_client_id") if record else None,
            "active_task_owner_connected": record.get("owner_connected") if record else None,
            "task_history": active["history"],
            "quiescent": active["quiescent"],
            "clients": clients,
            "last_error": worker_error,
        }

    def _handle(self, conn: socket.socket) -> None:
        client_id = uuid.uuid4().hex[:12]
        with self._clients_lock:
            self._clients.add(client_id)
        try:
            reader = conn.makefile("rb")
            writer = conn.makefile("wb")
            while not self._stop.is_set():
                line = reader.readline()
                if not line:
                    break
                request = {}
                try:
                    request = json.loads(line.decode("utf-8"))
                    request_id = request.get("id")
                    method = request.get("method")
                    if not isinstance(method, str):
                        raise ValueError("method must be a string")
                    result = self._dispatch(method, request.get("params") or {}, client_id)
                    response = {"id": request_id, "result": result}
                except Exception as exc:
                    response = {
                        "id": request.get("id") if isinstance(locals().get("request"), dict) else None,
                        "error": {"code": "daemon_error", "message": str(exc)},
                    }
                writer.write(json.dumps(response).encode("utf-8") + b"\n")
                writer.flush()
        except OSError:
            pass
        finally:
            self.task_book.disconnect(client_id)
            with self._clients_lock:
                self._clients.discard(client_id)
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass

    def serve(self) -> None:
        if os.path.exists(self.socket_path):
            try:
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                probe.settimeout(0.2)
                probe.connect(self.socket_path)
                probe.close()
                return
            except OSError:
                os.unlink(self.socket_path)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.socket_path)
        os.chmod(self.socket_path, 0o600)
        self._sock.listen(16)
        self._sock.settimeout(0.5)
        if self.on_listen is not None:
            self.on_listen()
        try:
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stop.is_set():
                        break
                    raise
                threading.Thread(
                    target=self._handle, args=(conn,), daemon=True
                ).start()
        finally:
            self._stop.set()
            try:
                self._sock.close()
            except OSError:
                pass
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass


def main() -> int:
    print(
        "v1 flipperd daemon mode was removed. Run `flipperd` for the supervisor.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
