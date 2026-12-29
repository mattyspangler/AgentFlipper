"""Replaceable device worker controlled by the flipperd supervisor."""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
import threading
from typing import Any, Optional

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import broker
import config
import flipper_manager


class WorkerServer:
    """Own the tty and device lock while serving a private control socket."""

    def __init__(self, manager, socket_path: str, lock=None):
        self.manager = manager
        self.socket_path = socket_path
        self.lock = lock or flipper_manager.DeviceLock.for_port(
            getattr(manager, "port", "auto")
        )
        self._state = "starting"
        self._last_error: Optional[str] = None
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._threads = []
        self._writer_lock = threading.Lock()

    def _device_connect(self) -> None:
        self._state = "connecting"
        try:
            self.lock.acquire()
            ok = self.manager.connect()
            self._state = "ready" if ok else "unavailable"
            if not ok:
                self._last_error = "device unavailable"
        except Exception as exc:
            self._last_error = str(exc)
            self._state = "unavailable"

    def status(self) -> dict:
        connected = self._state == "ready" and self.manager.is_connected()
        active = self.manager.active_task_id() if self._state == "ready" else None
        return {
            "worker_state": self._state,
            "device_connected": connected,
            "device_state": "connected" if connected else self._state,
            "active_task": active,
            "last_error": self._last_error,
        }

    def _dispatch(self, method: str, params: dict) -> Any:
        if method == "hello":
            return {
                "protocol_version": broker.PROTOCOL_VERSION,
                "worker_version": broker.WORKER_VERSION,
                "status": self.status(),
            }
        if method == "ping":
            return {"ok": True, "status": self.status()}
        if method == "status":
            return self.status()
        if method == "shutdown":
            self.stop()
            return {"success": True}
        if self._state != "ready":
            raise RuntimeError("device_starting")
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
            return self.manager.start_task(
                params["command"],
                scan_timeout=params.get("scan_timeout"),
                allow_transmit=bool(params.get("allow_transmit")),
                confirm=params.get("confirm"),
                max_duration_s=params.get("max_duration_s"),
            )
        if method == "task_status":
            return self.manager.task_status(params["task_id"])
        if method == "stop_task":
            return self.manager.stop_task(params["task_id"])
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
        raise ValueError(f"unknown worker method: {method}")

    def _respond(self, writer, request: dict) -> None:
        try:
            result = self._dispatch(
                request.get("method"), request.get("params") or {}
            )
            response = {"id": request.get("id"), "result": result}
        except Exception as exc:
            message = str(exc)
            code = "device_starting" if message == "device_starting" else "worker_error"
            response = {
                "id": request.get("id"),
                "error": {"code": code, "message": message},
            }
        try:
            with self._writer_lock:
                writer.write(json.dumps(response).encode("utf-8") + b"\n")
                writer.flush()
        except OSError:
            pass

    def _handle(self, conn: socket.socket) -> None:
        try:
            reader = conn.makefile("rb")
            writer = conn.makefile("wb")
            while not self._stop.is_set():
                line = reader.readline()
                if not line:
                    break
                try:
                    request = json.loads(line.decode("utf-8"))
                except ValueError:
                    request = {"id": None, "method": None, "params": {}}
                if not isinstance(request, dict):
                    request = {"id": None, "method": None, "params": {}}
                thread = threading.Thread(
                    target=self._respond, args=(writer, request), daemon=True
                )
                thread.start()
                self._threads.append(thread)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            if not self._stop.is_set():
                self.stop()

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        try:
            self.manager.shutdown()
        except Exception:
            pass
        try:
            self.lock.release()
        except Exception:
            pass

    def serve(self) -> None:
        parent = os.path.dirname(self.socket_path)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.exists(self.socket_path):
            try:
                os.unlink(self.socket_path)
            except OSError:
                pass
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.socket_path)
        os.chmod(self.socket_path, 0o600)
        self._sock.listen(1)
        self._sock.settimeout(0.2)
        threading.Thread(target=self._device_connect, daemon=True).start()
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
                thread = threading.Thread(target=self._handle, args=(conn,), daemon=True)
                thread.start()
                self._threads.append(thread)
        finally:
            try:
                self._sock.close()
            except OSError:
                pass
            self.stop()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--control", default=broker.worker_socket_path())
    args = parser.parse_args(argv)
    cfg = config.load_config()
    port = (cfg.get("flipper") or {}).get("port", config.DEFAULT_PORT)
    manager = flipper_manager.FlipperZeroManager(port=port, config=cfg)
    server = WorkerServer(manager, args.control)

    def _stop(_signum=None, _frame=None):
        server.stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    server.serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
