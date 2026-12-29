"""Connection, reader thread, health probe, safety gate, and audit hooks for the
Flipper Zero MCP server (design §15.5, §16.1–§16.3, §14.7).

One background reader thread drains the transport into a `SerialBuffer` so
bytes that arrive between `send_command` calls survive; the old per-call
daemon-thread hack (`_run_bounded`) leaked threads and closed the port on
timeout. The transport itself is a `FlipperDevice` (§16.7), so this module
never touches PyFlipper internals and tests run on `FakeFlipperDevice`.
"""

import datetime
import hashlib
import logging
import math
import os
import stat
import threading
import time
import uuid
from collections import deque
from typing import Any, Dict, List, Optional

import serial.tools.list_ports

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows host
    fcntl = None
try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX host
    msvcrt = None

from audit import AuditLog
from config import DEFAULT_AUDIT_LOG_PATH, load_config
from device import FlipperDevice, PyFlipperDevice
from envelope import CONFIRM_PHRASE, confirm_phrase_ok, refusal
from parsers import (
    firmware_error,
    normalize_device_info,
    parse_device_info,
    parse_power_info,
    parse_rssi_report,
    parse_storage_info,
    parse_storage_stat,
    parse_uptime,
)
from safety import (
    GATED_TIERS,
    _escalation_frequency,
    _find_blocked_band,
    _find_override,
    _range_contains,
    batch_gate,
    check_command,
    classify,
    is_safety_active,
)
from tiers import canonicalize_tokens

try:  # Safety lands the resolver in parallel; keep this module importable alone.
    from safety import resolve_authorization
except ImportError:  # pragma: no cover - exercised until the safety change lands
    resolve_authorization = None

try:
    from safety import standing_authorization
except ImportError:  # pragma: no cover - exercised until the safety change lands
    standing_authorization = None

logger = logging.getLogger(__name__)

PROMPT = b">:"
PORT_READ_TIMEOUT = 0.1
MAX_READ_CHUNK = 4096

# Per-command timeouts keyed by lowercased, whitespace-normalized command
# prefix (§11.2.7). Longest matching prefix wins, so `subghz rx raw` can be
# bounded differently from its `subghz rx` parent. Values are wall-clock
# budgets for the device to echo the `>:` prompt, not legality limits.
CMD_TIMEOUTS = {
    # Trivial state changes: ack arrives in one round-trip.
    "led": 2,
    "vibro": 2,
    "gpio": 2,
    "device_info": 2,
    "ps": 2,
    "info": 2,
    "free": 2,
    "date": 2,
    "uptime": 2,
    "help": 2,
    "power": 2,
    # Filesystem: metadata is quick, payload copy is bounded by SD latency.
    "storage": 10,
    "storage info": 5,
    "storage list": 10,
    "storage tree": 20,
    "storage stat": 5,
    "storage timestamp": 5,
    "storage md5": 30,
    "storage read": 10,
    "storage read chunks": 30,
    "storage write": 10,
    "storage write chunk": 30,
    "storage copy": 30,
    "storage remove": 10,
    "storage rename": 5,
    "storage mkdir": 5,
    "storage extract": 60,
    "storage format": 60,
    "update": 60,
    # RF: a scan legitimately runs for tens of seconds before the prompt
    # returns. Live RX is unbounded, so it belongs in a task (§15.4); the
    # synchronous budgets here simply cover startup and short reads.
    "nfc": 10,
    "nfc detect": 15,
    "rfid": 10,
    "rfid read": 15,
    "rfid write": 15,
    "rfid emulate": 10,
    "rfid raw": 30,
    "rfid raw read": 60,
    "rfid raw analyze": 10,
    "ikey": 10,
    "ikey read": 10,
    "ikey emulate": 30,
    "ikey write": 10,
    "subghz": 30,
    "subghz rx": 30,
    "subghz rx raw": 60,
    "subghz rx carrier": 5,
    "subghz tx": 5,
    "subghz tx from file": 10,
    "subghz tx carrier": 5,
    "subghz chat": 5,
    "subghz decode raw": 15,
    "subghz encrypt": 15,
    # IR: replay/decode files are quick; universal sends can walk a remote list.
    "ir": 30,
    "ir rx": 30,
    "ir rx raw": 60,
    "ir tx": 5,
    "ir tx raw": 5,
    "ir decode": 15,
    "ir universal": 15,
    "ir universal list": 10,
    # Scripts stream output for their whole runtime, hence the longer budget.
    "js": 30,
    "powershell": 30,
    "badusb": 30,
    "log": 2,
    "loader": 10,
}

DEFAULT_TIMEOUT = 5
PROBE_TIMEOUT = 1.0

REBOOT_TIMEOUTS = {
    "normal": 10,
    "dfu": 30,
}

REBOOT_COMMANDS = {
    "normal": "power reboot",
    "dfu": "power reboot2dfu",
}

DEVICE_INFO_TTL = 2.0

# Task buffer bounds (§15.4): overflow drops the oldest lines so a runaway
# scan cannot exhaust memory; the loss is byte-accounted in `bytes_lost`.
MAX_TASK_LINES = 10_000
MAX_TASK_BYTES = 1024 * 1024
# A caller may extend a stream, but not into an unbounded/DoS range.
MAX_STREAM_DURATION_S = 86_400
TASK_READ_TIMEOUT = 0.1
# Read-poll hint only. Silence is never a terminal condition (D3-13/D5-29):
# a scan ends only on a prompt, caller `scan_timeout`, stop, or disconnect.
TASK_IDLE_TIMEOUT = 0.5
# After stop's Ctrl-C, wait this long for the CLI prompt to prove the scan
# released the port before declaring the device unusable.
TASK_STOP_DRAIN_TIMEOUT = 2.0
# Join budget must cover the drain above; the extra second keeps a drain
# timeout reportable as a device error rather than "thread did not exit".
TASK_STOP_JOIN_TIMEOUT = 3.0
# Lifecycle transitions (connect/disconnect/reconnect/reboot) share one lock.
LIFECYCLE_LOCK_TIMEOUT = 5.0

STORAGE_WRITE_BANNER = b"Just write your text data"
STORAGE_WRITE_BLOCK = 512

FLIPPER_VID_PID = (0x0483, 0x5740)


class DeviceLockError(RuntimeError):
    """One live process already owns the Flipper device."""


class DeviceLock:
    """Exclusive per-device lock held for the life of the MCP server."""

    def __init__(self, key: str, path: Optional[str] = None):
        self.key = key
        self.path = path or self.default_path(key)
        self._fd: Optional[int] = None

    @staticmethod
    def default_path(key: str) -> str:
        root = os.environ.get("XDG_RUNTIME_DIR")
        if not root:
            root = os.path.join(os.path.expanduser("~"), ".cache", "agentflipper")
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
        return os.path.join(root, f"device-{digest}.lock")

    @classmethod
    def for_port(cls, port: str) -> "DeviceLock":
        return cls(cls.device_key(port))

    @staticmethod
    def device_key(port: str) -> str:
        matches = list(serial.tools.list_ports.comports())
        if port != "auto":
            matches = [p for p in matches if p.device == port]
        else:
            matches = [p for p in matches if (p.vid, p.pid) == FLIPPER_VID_PID]
        if len(matches) == 1:
            match = matches[0]
            serial_number = getattr(match, "serial_number", None)
            if serial_number and match.vid is not None and match.pid is not None:
                return f"{match.vid:04x}:{match.pid:04x}:{serial_number}"
            return f"port:{match.device}"
        return "agentflipper-global"

    def acquire(self) -> None:
        if fcntl is None and msvcrt is None:
            raise DeviceLockError("file locking is unavailable on this host")
        parent = os.path.dirname(self.path)
        os.makedirs(parent, mode=0o700, exist_ok=True)
        flags = os.O_RDWR | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise DeviceLockError(f"Could not open lock file at {self.path}") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise DeviceLockError(f"Lock path {self.path} is not a regular file")
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError as exc:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    owner = os.read(fd, 64).decode("ascii", "replace").strip()
                except OSError:
                    owner = ""
                raise DeviceLockError(
                    f"Flipper already locked at {self.path}"
                    + (f" by PID {owner}" if owner else "")
                ) from exc
            os.ftruncate(fd, 0)
            os.write(fd, f"{os.getpid()}\n".encode("ascii"))
            self._fd = fd
        except BaseException:
            os.close(fd)
            raise

    def release(self) -> None:
        if self._fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
            else:
                os.lseek(self._fd, 0, os.SEEK_SET)
                msvcrt.locking(self._fd, msvcrt.LK_UNLCK, 1)
        finally:
            os.close(self._fd)
            self._fd = None

    def __enter__(self) -> "DeviceLock":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()

# Tiers worth an audit line; `read`/`mutate` are optional per §14.7 and every
# extra line is I/O on the hot path, so they are skipped.
_AUDITED_TIERS = GATED_TIERS


def _timeout_for_command(command: str) -> int:
    """Longest matching prefix in `CMD_TIMEOUTS` wins; else `DEFAULT_TIMEOUT`.

    Matching is token-based, not raw-string, so `storage read` never matches
    `storage reading` and `subghz rx raw` never falls through to `subghz rx`.
    """
    tokens = canonicalize_tokens(command.lower().split())
    best_key = ""
    for key in CMD_TIMEOUTS:
        parts = key.split()
        if len(parts) > len(tokens):
            continue
        if tokens[: len(parts)] == parts and len(key) > len(best_key):
            best_key = key
    return CMD_TIMEOUTS[best_key] if best_key else DEFAULT_TIMEOUT


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SerialBuffer:
    """Thread-safe byte buffer filled by the reader thread (§15.5)."""

    def __init__(self) -> None:
        self._data = bytearray()
        self._lock = threading.Lock()

    def append(self, data: bytes) -> None:
        with self._lock:
            self._data.extend(data)

    def read_available(self) -> bytes:
        with self._lock:
            out = bytes(self._data)
            self._data.clear()
            return out

    def read_until(self, delimiter: bytes, timeout: float) -> bytes:
        """Return up to and including `delimiter`; on timeout return the partial.

        Consumes exactly what it returns, so a late delimiter stays in the
        buffer rather than reappearing at the front of the next response.
        """
        deadline = time.monotonic() + timeout
        with self._lock:
            while True:
                idx = self._data.find(delimiter)
                if idx != -1:
                    end = idx + len(delimiter)
                    out = bytes(self._data[:end])
                    del self._data[:end]
                    return out
                if time.monotonic() >= deadline:
                    out = bytes(self._data)
                    self._data.clear()
                    return out
                self._lock.release()
                try:
                    time.sleep(0.005)
                finally:
                    self._lock.acquire()

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def read_until_any(
        self, markers: "list[bytes]", timeout: float
    ) -> "tuple[bytes, Optional[bytes]]":
        """Return up to and including the first of `markers`, plus that marker.

        Consumes exactly what it returns. On timeout returns everything buffered
        and `None`, so a listener that never answered is still drained for the
        caller to inspect rather than left wedged.
        """
        deadline = time.monotonic() + timeout
        with self._lock:
            while True:
                best_end: Optional[int] = None
                best_marker: Optional[bytes] = None
                for marker in markers:
                    idx = self._data.find(marker)
                    if idx == -1:
                        continue
                    end = idx + len(marker)
                    if best_end is None or end < best_end:
                        best_end = end
                        best_marker = marker
                if best_end is not None:
                    out = bytes(self._data[:best_end])
                    del self._data[:best_end]
                    return out, best_marker
                if time.monotonic() >= deadline:
                    out = bytes(self._data)
                    self._data.clear()
                    return out, None
                self._lock.release()
                try:
                    time.sleep(0.005)
                finally:
                    self._lock.acquire()

    def read_chunk(self, timeout: float) -> bytes:
        """Wait up to `timeout` for data, then drain everything buffered.

        The running scan is the buffer's only consumer (D3-14), so draining is
        safe. Empty means the caller's idle timeout fired.
        """
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                if self._data:
                    out = bytes(self._data)
                    self._data.clear()
                    return out
            if time.monotonic() >= deadline:
                return b""
            time.sleep(0.005)

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)


def _truncate_utf8(text: str, max_bytes: int) -> "tuple[str, int]":
    """Keep the longest UTF-8 prefix that fits `max_bytes`; return lost bytes."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, 0
    prefix = raw[:max_bytes].decode("utf-8", errors="ignore")
    kept = len(prefix.encode("utf-8"))
    return prefix, len(raw) - kept


class _Task:
    """One background scan and its accumulated output (§15.4).

    The buffer is never trimmed on completion (D3-11): a finished task keeps its
    full capture until the next `start_task` replaces `self._task`, which is the
    documented eviction point. While running it is bounded by `MAX_TASK_LINES`
    and `MAX_TASK_BYTES`; every byte discarded is counted in `bytes_lost` and
    any truncated line flips `truncated`.
    """

    def __init__(
        self,
        command: str,
        max_duration_s: Optional[float] = None,
        *,
        grant: Optional[str] = None,
        approval: Optional[str] = None,
        cap_source: Optional[str] = None,
        requested_max_duration_s: Optional[float] = None,
        grant_details: Optional[Dict[str, Any]] = None,
        frequency_hz: Optional[int] = None,
        frequency_known: Optional[bool] = None,
    ) -> None:
        self.task_id = f"task_{uuid.uuid4().hex[:8]}"
        self.command = command
        self.max_duration_s = max_duration_s
        self.requested_max_duration_s = requested_max_duration_s
        self.effective_max_duration_s = max_duration_s
        self.grant = grant
        self.approval = approval
        self.cap_source = cap_source
        self.grant_details = dict(grant_details or {})
        self.frequency_hz = frequency_hz
        self.frequency_known = frequency_known
        self.audit_failed = False
        self.status = "running"
        self.ended_by: Optional[str] = None
        self.error: Optional[str] = None
        self.started_at = time.monotonic()
        self.ended_at: Optional[float] = None
        self.started_iso = _utc_now()
        self.stop_requested = threading.Event()
        # Ordered with `command_sent`: stop must never send Ctrl-C before the
        # scan command reaches the wire, or the scan would start unstopped.
        self.command_sent = threading.Event()
        self.ctrl_c_sent = threading.Event()
        self.thread: Optional[threading.Thread] = None

        self._lines = deque()
        self._bytes = 0
        self.bytes_lost = 0
        self.truncated = False
        self._lock = threading.Lock()
        self._pending = b""

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        with self._lock:
            data = self._pending + chunk
            parts = data.split(b"\n")
            # Keep the unterminated tail; it may be a half frame on the wire.
            tail = parts.pop()
            if len(tail) > MAX_TASK_BYTES:
                # A newline-free run must not grow without bound either.
                self.bytes_lost += len(tail) - MAX_TASK_BYTES
                self.truncated = True
                tail = tail[:MAX_TASK_BYTES]
            self._pending = tail
            for raw in parts:
                self._append(raw.decode("utf-8", errors="replace").rstrip("\r"))

    def _append(self, line: str) -> None:
        cost = len(line.encode("utf-8")) + 1
        # Evict oldest lines until the new one fits both bounds. Count the
        # dropped bytes, not lines: the field is `bytes_lost`.
        while self._lines and (
            len(self._lines) + 1 > MAX_TASK_LINES
            or self._bytes + cost > MAX_TASK_BYTES
        ):
            self.truncated = True
            dropped = self._lines.popleft()
            dropped_cost = len(dropped.encode("utf-8")) + 1
            self._bytes -= dropped_cost
            self.bytes_lost += dropped_cost
        if cost > MAX_TASK_BYTES:
            # A single line larger than the whole budget is truncated and
            # flagged (D3-12), never silently dropped into `data: []`.
            kept, lost = _truncate_utf8(line, MAX_TASK_BYTES - 1)
            self.truncated = True
            self.bytes_lost += lost
            self._lines.append(kept)
            self._bytes += len(kept.encode("utf-8")) + 1
            return
        self._lines.append(line)
        self._bytes += cost

    def _snapshot_lines(self) -> List[str]:
        with self._lock:
            return list(self._lines)

    def pending_has_prompt(self) -> bool:
        """True when the unterminated tail already holds the CLI prompt.

        The reader can deliver `>` and `:` in separate chunks; checking only
        the current chunk would miss a completed scan until the cap.
        """
        with self._lock:
            return PROMPT in self._pending

    def terminal_prompt_seen(self) -> bool:
        """True only for the bare CLI prompt, not the `>: <command>` echo.

        A stream starts with the prompt in front of the echoed command. That
        is not completion; only a line/tail that is exactly `>:` is.
        """
        prompt = PROMPT.decode("utf-8", "replace")
        with self._lock:
            if self._pending.rstrip().endswith(PROMPT):
                return True
            return any(line.strip() == prompt for line in self._lines)

    def end(self, status: str, ended_by: str, error: Optional[str] = None) -> bool:
        """Terminal transition: freeze elapsed time before publishing status.

        First terminal result wins: a late writer (the thread after a stopped
        join, or teardown after an error) cannot overwrite the recorded end.
        Returns True only for the call that performed the transition.
        """
        with self._lock:
            if self.status != "running":
                return False
            self.ended_at = time.monotonic()
            self.ended_by = ended_by
            self.error = error
            self.status = status
            return True

    def firmware_error_text(self) -> Optional[str]:
        return firmware_error("\n".join(self._snapshot_lines()), self.command)

    def status_dict(self) -> Dict[str, Any]:
        end = self.ended_at if self.ended_at is not None else time.monotonic()
        failure = self.firmware_error_text()
        command_ok: Optional[bool]
        if self.status == "complete" and failure is None:
            command_ok = True
        elif self.status == "error" or failure is not None:
            command_ok = False
        else:
            command_ok = None
        result = {
            "success": self.status != "error" and failure is None,
            "task_id": self.task_id,
            "command": self.command,
            "status": self.status,
            "ended_by": self.ended_by,
            "data": self._snapshot_lines(),
            "bytes_lost": self.bytes_lost,
            "truncated": self.truncated,
            "elapsed_s": round(end - self.started_at, 3),
            "error": self.error,
            "firmware_error": failure,
            "command_ok": command_ok,
            "max_duration_s": self.max_duration_s,
            "requested_max_duration_s": self.requested_max_duration_s,
            "effective_max_duration_s": self.effective_max_duration_s,
            "cap_source": self.cap_source,
            "grant": self.grant,
            "approval": self.approval,
            "audit_failed": self.audit_failed,
            "requested_hz": self.frequency_hz,
        }
        result.update(parse_rssi_report("\n".join(self._snapshot_lines())))
        return result


class FlipperZeroManager:
    def __init__(
        self,
        port: str,
        config: Optional[Dict[str, Any]] = None,
        device: Optional[FlipperDevice] = None,
        audit: Optional[AuditLog] = None,
    ):
        self.port = port
        self.config = config if config is not None else load_config()
        safety = self.config.get("safety") or {}
        self.audit = (
            audit
            if audit is not None
            else AuditLog(safety.get("audit_log_path", DEFAULT_AUDIT_LOG_PATH))
        )
        self._device = device if device is not None else PyFlipperDevice(port)
        self._device_injected = device is not None

        self._buffer = SerialBuffer()
        self._connected = False
        # Lock order: _lifecycle_lock -> _task_lock -> _write_lock ->
        # SerialBuffer._lock. _state_lock is a leaf guard for `_connected`;
        # never hold it while acquiring another lock.
        self._state_lock = threading.Lock()
        self._lifecycle_lock = threading.RLock()
        self._reader_thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._write_lock = threading.Lock()
        # Serializes a whole request/response exchange so two concurrent
        # tool calls cannot swap replies on one serial line.
        self._request_lock = threading.Lock()

        self._info_cache: Optional[Dict[str, Any]] = None
        self._info_cached_at = 0.0

        self._task_lock = threading.Lock()
        self._task: Optional[_Task] = None

        # Sticky guard (D10-8): set when a stop cannot prove the old task
        # thread dead. Every wire writer refuses until the thread exits.
        self._bus_stuck = False
        self._bus_stuck_task_id: Optional[str] = None
        self._bus_stuck_thread: Optional[threading.Thread] = None

        if port == "auto":
            resolved, error = self._discover()
            if error is not None:
                raise ValueError(error["message"])
            if resolved is not None:
                self.port = resolved
                self._device = PyFlipperDevice(resolved)

    # --- discovery (§16.3) ------------------------------------------------

    @staticmethod
    def _discover():
        """Return (port, None) on a unique match, (None, None) on none,
        (None, error_envelope) on an ambiguous match — never guess."""
        matches = [
            p.device
            for p in serial.tools.list_ports.comports()
            if (p.vid, p.pid) == FLIPPER_VID_PID
        ]
        if len(matches) == 1:
            return matches[0], None
        if not matches:
            return None, None
        return None, refusal(
            "auto",
            "refused_input",
            "invalid_parameter",
            message=(
                "Multiple Flipper Zero devices found; specify port explicitly: "
                + ", ".join(sorted(matches))
            ),
        )

    # --- lifecycle --------------------------------------------------------

    def connect(self, timeout: float = 5.0) -> bool:
        if not self._acquire_lifecycle():
            return False
        try:
            return self._connect_locked(timeout)
        finally:
            self._lifecycle_lock.release()

    def _connect_locked(self, timeout: float = 5.0) -> bool:
        with self._state_lock:
            if self._connected:
                return True
        # Discovery belongs inside the lifecycle critical section (D10-8):
        # an `auto` port may have moved since construction.
        if self.port == "auto":
            resolved, error = self._discover()
            if error is not None or resolved is None:
                return False
            self.port = resolved
            self._device = PyFlipperDevice(resolved)
        if self.port != "auto" and not os.path.exists(self.port):
            # The configured path can vanish on re-enumeration (ttyACM0 ->
            # ttyACM1). Re-discover by VID/PID and rebind before giving up.
            if self._device_injected:
                return False
            resolved, error = self._discover()
            if error is not None or resolved is None:
                return False
            self.port = resolved
            self._device = PyFlipperDevice(resolved)
        try:
            if not self._device.connect(timeout):
                return False
            self._stop.clear()
            self._reader_thread = threading.Thread(
                target=self._reader_loop, name="flipper-reader", daemon=True
            )
            self._reader_thread.start()
            with self._state_lock:
                self._connected = True
            return True
        except Exception:
            # RLock: re-entrant on this thread, so teardown cannot self-deadlock.
            self._teardown_locked()
            return False

    def disconnect(self) -> None:
        if not self._acquire_lifecycle():
            return
        try:
            self._teardown_locked()
        finally:
            self._lifecycle_lock.release()

    def shutdown(self) -> None:
        """Stop any running task and join the reader thread on server exit.

        The server's exit hook should call this (that hook lives in
        `server.py`); `disconnect()` performs the same teardown for normal use.
        """
        self.disconnect()

    def _acquire_lifecycle(self, timeout: float = LIFECYCLE_LOCK_TIMEOUT) -> bool:
        return self._lifecycle_lock.acquire(timeout=timeout)

    def _teardown(self) -> None:
        if not self._acquire_lifecycle():
            return
        try:
            self._teardown_locked()
        finally:
            self._lifecycle_lock.release()

    def _teardown_locked(self) -> None:
        # Tasks consume the reader-fed buffer, but they must stop before the
        # reader is joined and the port closes.
        self._stop_all_tasks()
        with self._state_lock:
            self._connected = False
        self._stop.set()
        thread = self._reader_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        self._reader_thread = None
        try:
            self._device.disconnect()
        except Exception:
            pass
        self._buffer.clear()
        self._info_cache = None
        # Only a confirmed-dead old task thread clears the sticky guard.
        self._clear_bus_stuck_if_dead()

    def _reader_loop(self) -> None:
        # The one and only device read call site (D1-5 / D5-29).
        while not self._stop.is_set():
            try:
                chunk = self._device.read(MAX_READ_CHUNK, PORT_READ_TIMEOUT)
            except Exception:
                # Port died: drop the cached flag; the next probe/reconnect
                # reports it rather than pretending the link is healthy.
                with self._state_lock:
                    self._connected = False
                return
            if chunk:
                self._buffer.append(chunk)

    # --- health -----------------------------------------------------------

    def is_connected(self, probe: bool = False) -> bool:
        if not probe:
            return self._connected
        if not self._connected:
            return False
        # A probe clears and reads the shared buffer, so it would steal the
        # active scan's frames. The cached flag is the honest answer then.
        if self.active_task_id() is not None:
            return True
        try:
            with self._request_lock:
                with self._write_lock:
                    self._buffer.clear()
                    self._device.write(b"info\r")
                response = self._buffer.read_until(PROMPT, PROBE_TIMEOUT)
        except Exception:
            response = b""
        if not response:
            with self._state_lock:
                self._connected = False
            return False
        return True

    # --- commands ---------------------------------------------------------

    def _audit(self, entry: Dict[str, Any]) -> bool:
        """Best-effort audit write; a failure never masks the action result."""
        try:
            self.audit.write(entry)
            return True
        except Exception:
            logger.exception("audit write failed")
            return False

    def _command_frequency(
        self, command: str, tier: Optional[str]
    ) -> "tuple[Optional[int], bool]":
        """Frequency for the audit/gate, and whether its band is knowable."""
        if tier != "transmit":
            return None, True
        tokens = canonicalize_tokens(command.strip().lower().split())
        if tokens[:4] == ["subghz", "tx", "from", "file"]:
            return None, False
        freq = _escalation_frequency(command)
        if freq is None:
            # IR carries no RF band but is still a known-frequency action.
            return None, True
        return freq, True

    def _fallback_authorization(
        self,
        command: str,
        allow_transmit: bool,
        confirm: Optional[str],
    ) -> Dict[str, Any]:
        """Mirror the resolver contract until `safety.resolve_authorization` ships."""
        tier = classify(command)
        safety = self.config.get("safety") or {}
        freq, frequency_known = self._command_frequency(command, tier)
        blocked = _find_blocked_band(freq) if freq is not None else None
        gate = check_command(
            command,
            config=self.config,
            allow_transmit=allow_transmit,
            confirm=confirm,
        )

        standing = False
        if tier == "transmit" and safety.get("standing_tx") is True:
            if frequency_known and blocked is None:
                if freq is None:
                    standing = (
                        canonicalize_tokens(command.strip().lower().split())[:1]
                        == ["ir"]
                    )
                else:
                    human = safety.get("human_authorized") or []
                    bands = safety.get("allowed_tx_bands") or []
                    standing = any(
                        _range_contains(entry, freq)
                        and isinstance(entry.get("authorized_by"), str)
                        and entry["authorized_by"].strip() != ""
                        for entry in human
                    ) or any(
                        _range_contains(entry, freq)
                        and entry.get("standing") is True
                        for entry in bands
                    )
        if gate is not None and standing and gate.get("code") == "safety_approval_required":
            gate = None

        if tier not in GATED_TIERS:
            grant, approval = "n/a", "n/a"
        elif standing:
            approval = "standing"
            if blocked is not None:
                grant = "blocked_override"
            elif freq is None:
                grant = "none"
            elif any(
                _range_contains(e, freq)
                for e in safety.get("human_authorized") or []
            ):
                grant = "human_authorized"
            elif any(
                _range_contains(e, freq)
                for e in safety.get("allowed_tx_bands") or []
            ):
                grant = "ism_default"
            else:
                grant = "one_time"
        else:
            approval = "one_time"
            if tier != "transmit":
                grant = "one_time"
            elif not frequency_known:
                grant = "none"
            elif blocked is not None:
                grant = "blocked_override"
            elif freq is None:
                grant = "one_time"
            elif any(
                _range_contains(e, freq)
                for e in safety.get("human_authorized") or []
            ):
                grant = "human_authorized"
            elif any(
                _range_contains(e, freq)
                for e in safety.get("allowed_tx_bands") or []
            ):
                grant = "ism_default"
            else:
                grant = "one_time"

        return {
            "tier": tier,
            "frequency_hz": freq,
            "frequency_known": frequency_known,
            "blocked_band": blocked,
            "override": None,
            "grant": grant,
            "approval": approval,
            "allowed": gate is None,
            "refusal": gate,
        }

    def _authorization(
        self,
        command: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Dict[str, Any]:
        """One decision object; the resolver when present, mirrored fallback else."""
        if resolve_authorization is not None:
            try:
                result = resolve_authorization(
                    command,
                    self.config,
                    allow_transmit,
                    confirm,
                )
            except Exception:
                logger.exception("resolve_authorization failed")
                result = None
            if isinstance(result, dict):
                result.setdefault("grant", "n/a")
                result.setdefault("approval", "n/a")
                result.setdefault("frequency_hz", None)
                result.setdefault("frequency_known", True)
                result.setdefault("tier", classify(command))
                return result
        return self._fallback_authorization(command, allow_transmit, confirm)

    def _grant_details(
        self,
        command: str,
        authorization: Optional[Dict[str, Any]] = None,
        *,
        tier: Optional[str] = None,
        grant: Optional[str] = None,
        approval: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Grant/approval plus, for a blocked-band override, its own record.

        §14.7/§14.3 require the override's reason, authorizer and band in the
        audit line; the bare grant name alone leaves the audit trail unable to
        say who authorized crossing a safety-of-life band.
        """
        auth = authorization or {}
        tier = tier if tier is not None else auth.get("tier") or classify(command)
        details: Dict[str, Any] = {
            "grant": grant if grant is not None else auth.get("grant", "n/a"),
            "approval": (
                approval if approval is not None else auth.get("approval", "n/a")
            ),
        }
        if tier not in GATED_TIERS or details["grant"] != "blocked_override":
            return details
        safety = self.config.get("safety") or {}
        freq = auth.get("frequency_hz")
        if freq is None:
            freq = _escalation_frequency(command)
        if freq is None:
            return details
        band = _find_blocked_band(freq)
        if band is None:
            return details
        details["band"] = band[2]
        details["band_range_hz"] = list(band[:2])
        override = _find_override(safety.get("blocked_band_overrides"), freq)
        if override is not None:
            if isinstance(override.get("reason"), str):
                details["override_reason"] = override["reason"]
            if isinstance(override.get("authorized_by"), str):
                details["authorized_by"] = override["authorized_by"]
            rng = override.get("range_hz")
            if isinstance(rng, (list, tuple)) and len(rng) == 2:
                details["override_range_hz"] = list(rng)
        return details

    def _audit_allowed(
        self,
        tier: Optional[str],
        command: str,
        result: str,
        elapsed_ms: int,
        authorization: Optional[Dict[str, Any]] = None,
    ) -> bool:
        auth = authorization or {}
        entry: Dict[str, Any] = {
            "ts": _utc_now(),
            "tier": tier,
            "command": command,
            "frequency_hz": auth.get("frequency_hz"),
            "decision": "allowed",
        }
        if tier in GATED_TIERS:
            entry.update(self._grant_details(command, auth, tier=tier))
        entry.update({"result": result, "elapsed_ms": elapsed_ms})
        return self._audit(entry)

    def _bus_stuck_refusal(self, command: str) -> Optional[Dict[str, Any]]:
        """Sticky guard: a wire writer cannot run while an old task threads lives."""
        with self._task_lock:
            if not self._bus_stuck:
                return None
            thread = self._bus_stuck_thread
            task_id = self._bus_stuck_task_id
            if thread is not None and not thread.is_alive():
                self._bus_stuck = False
                self._bus_stuck_task_id = None
                self._bus_stuck_thread = None
                return None
        envelope = refusal(
            command,
            "stop_failed",
            "bus_stuck",
            message=(
                f"Task {task_id} is still using the serial bus; refusing to write. "
                "Reconnect once its thread has exited."
            ),
        )
        envelope["task_id"] = task_id
        return envelope

    def _mark_bus_stuck(
        self, task: "_Task", thread: Optional[threading.Thread]
    ) -> None:
        with self._task_lock:
            self._bus_stuck = True
            self._bus_stuck_task_id = task.task_id
            self._bus_stuck_thread = thread

    def _clear_bus_stuck_if_dead(self) -> None:
        with self._task_lock:
            thread = self._bus_stuck_thread
            if self._bus_stuck and (thread is None or not thread.is_alive()):
                self._bus_stuck = False
                self._bus_stuck_task_id = None
                self._bus_stuck_thread = None

    def send_command(
        self,
        command: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Dict[str, Any]:
        started = time.monotonic()
        command = command.strip()
        if not self._connected:
            return refusal(
                command,
                "not_connected",
                "not_connected",
                message="Device not connected. Use reconnect.",
            )

        tier = classify(command) if command else None

        stuck = self._bus_stuck_refusal(command)
        if stuck is not None:
            return stuck

        if tier in GATED_TIERS and not is_safety_active():
            return refusal(
                command,
                "refused_input",
                "internal_error",
                message="safety gate self-test failed",
                tier=tier,
            )

        authorization = self._authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        if not authorization.get("allowed"):
            gate = authorization.get("refusal")
            if not isinstance(gate, dict):
                gate = refusal(
                    command,
                    "refused_input",
                    "internal_error",
                    message="authorization refused without an envelope",
                    tier=tier,
                )
            entry = dict(gate)
            entry["success"] = False
            if tier in _AUDITED_TIERS:
                audited = self._audit(
                    {
                        "ts": _utc_now(),
                        "tier": tier,
                        "command": command,
                        "frequency_hz": gate.get("frequency_hz"),
                        "decision": "refused",
                        "reason": gate.get("status") or gate.get("code"),
                        "result": "refused",
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                    }
                )
                if not audited:
                    entry["audit_failed"] = True
            return entry

        if tier in GATED_TIERS:
            if not self.audit.is_healthy():
                return refusal(
                    command,
                    "refused_input",
                    "internal_error",
                    message="audit log unavailable; gated action refused",
                    tier=tier,
                    frequency_hz=authorization.get("frequency_hz"),
                )

        timeout = _timeout_for_command(command)
        try:
            with self._request_lock:
                # One consumer per buffer (D3-14): re-check under the request
                # lock so a task cannot start between the check and the write.
                active = self.active_task_id()
                if active is not None:
                    refused = refusal(
                        command,
                        "refused_input",
                        "task_already_running",
                        message=f"Task {active} is running; stop it with scan_stop first.",
                    )
                    refused["task_id"] = active
                    refused["retry_after_ms"] = 500
                    return refused
                with self._write_lock:
                    self._buffer.clear()
                    self._device.write((command + "\r").encode("utf-8"))
                raw = self._buffer.read_until(PROMPT, timeout)
        except Exception as exc:
            with self._state_lock:
                self._connected = False
            return refusal(
                command,
                "not_connected",
                "device_unresponsive",
                message=str(exc),
                tier=tier,
            )

        if not raw or not raw.endswith(PROMPT):
            self._audit_allowed(
                tier,
                command,
                "timeout",
                int((time.monotonic() - started) * 1000),
                authorization,
            )
            return refusal(
                command,
                "timeout",
                "timeout",
                message=f"Command exceeded {timeout}s without a prompt.",
                tier=tier,
            )

        response = raw[: -len(PROMPT)].decode("utf-8", errors="replace").strip()
        failure = firmware_error(response, command)
        command_ok = False if failure else None
        audit_failed = False
        if tier in _AUDITED_TIERS:
            audit_failed = not self._audit_allowed(
                tier,
                command,
                "failed" if failure else "ok",
                int((time.monotonic() - started) * 1000),
                authorization,
            )
        result = {
            "success": failure is None,
            "response": response or "OK",
            "sent": True,
            "tier": tier,
            "transport_ok": True,
            "command_ok": command_ok,
        }
        if failure:
            result["firmware_error"] = failure
        if audit_failed:
            result["audit_failed"] = True
        return result

    def execute_commands(
        self,
        commands: List[str],
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        commands = [raw.strip() for raw in commands if raw and raw.strip()]
        # Counts the whole batch before any command touches the wire: a manual
        # mode approval covers one gated action, so two in one batch would
        # hide the second behind the first (§14.9).
        gate = batch_gate(commands, self.config)
        if gate is not None:
            self._audit(
                {
                    "ts": _utc_now(),
                    "tier": None,
                    "command": None,
                    "frequency_hz": None,
                    "decision": "refused",
                    "reason": "batch_gate",
                    "result": "refused",
                    "elapsed_ms": 0,
                }
            )
            return [gate]

        results: List[Dict[str, Any]] = []
        for cmd in commands:
            result = self.send_command(
                cmd, allow_transmit=allow_transmit, confirm=confirm
            )
            entry = {"command": cmd}
            entry.update(result)
            results.append(entry)
            if result.get("code") == "not_connected":
                break
        return results

    # --- interactive storage write (§16.4, D7-34) -------------------------

    def _stat_path(
        self, path: str
    ) -> "tuple[Dict[str, Any], Optional[Dict[str, Any]]]":
        """Best-effort `storage stat`; returns (parsed, actionable refusal)."""
        result = self.send_command(f"storage stat {path}")
        if not result.get("success"):
            if result.get("code") in ("task_already_running", "bus_stuck"):
                return {}, result
            return {}, None
        return parse_storage_stat(result.get("response", "")), None

    def storage_write(
        self,
        path: str,
        content: str,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        """Drive the `storage write` listener (D10-4).

        Precondition the parent, wait for the literal banner (not the prompt),
        then write content + ETX. A prompt before the banner means the listener
        never opened, so no payload is sent. Verification uses parsed pre/post
        `storage stat`; otherwise `command_ok` stays null.
        """
        command = f"storage write {path}"
        if not self._connected:
            return refusal(
                command,
                "not_connected",
                "not_connected",
                message="Device not connected. Use reconnect.",
            )
        stuck = self._bus_stuck_refusal(command)
        if stuck is not None:
            return stuck
        active = self.active_task_id()
        if active is not None:
            refused = refusal(
                command,
                "refused_input",
                "task_already_running",
                message=f"Task {active} is running; stop it first.",
            )
            refused["task_id"] = active
            refused["retry_after_ms"] = 500
            return refused

        authorization = self._authorization(command)
        if not authorization.get("allowed"):
            gate = authorization.get("refusal")
            if isinstance(gate, dict):
                entry = dict(gate)
                entry["success"] = False
                return entry
            return refusal(
                command,
                "refused_input",
                "internal_error",
                message="authorization refused without an envelope",
            )

        # Preconditions run before the request lock: `storage stat` itself uses
        # `send_command`, which takes that lock (D10-4).
        parent = path.rsplit("/", 1)[0] or "/"
        parent_stat, parent_refusal = self._stat_path(parent)
        if parent_refusal is not None:
            return parent_refusal
        if parent_stat.get("exists") is False:
            return refusal(
                command,
                "refused_input",
                "not_found",
                message=f"Parent directory {parent!r} does not exist on the device.",
            )
        pre_stat, pre_refusal = self._stat_path(path)
        if pre_refusal is not None:
            return pre_refusal

        payload = content.encode("utf-8")
        filler_sent = len(payload) % STORAGE_WRITE_BLOCK == 0
        try:
            with self._request_lock:
                # Re-check under the lock: a task can start between the check
                # above and the readiness exchange.
                stuck = self._bus_stuck_refusal(command)
                if stuck is not None:
                    return stuck
                active = self.active_task_id()
                if active is not None:
                    refused = refusal(
                        command,
                        "refused_input",
                        "task_already_running",
                        message=f"Task {active} is running; stop it first.",
                    )
                    refused["task_id"] = active
                    return refused
                with self._write_lock:
                    self._buffer.clear()
                    self._device.write((command + "\r").encode("utf-8"))
                window, marker = self._buffer.read_until_any(
                    [STORAGE_WRITE_BANNER, PROMPT], timeout
                )
                saw_banner = marker == STORAGE_WRITE_BANNER
                saw_prompt = marker == PROMPT
                if saw_prompt and not saw_banner:
                    return refusal(
                        command,
                        "refused_input",
                        "storage_write_failed",
                        message=(
                            "The listener closed before its banner "
                            "(prompt first); no payload was written."
                        ),
                    )
                if not saw_banner:
                    # Unknown readiness: send ETX once and drain, but never
                    # assume the listener is closed and leave it wedged.
                    with self._write_lock:
                        self._device.write(b"\x03")
                    drained = self._buffer.read_until(PROMPT, timeout)
                    return {
                        "success": True,
                        "path": path,
                        "bytes_written": 0,
                        "sent": True,
                        "transport_ok": bool(drained or window),
                        "command_ok": None,
                        "filler_sent": False,
                        "status": "unverified",
                    }
                # A prompt arriving after the banner means the listener closed
                # in the readiness window; writing a payload would leak it to
                # the CLI. Abort before any content.
                extra = self._buffer.read_available()
                if PROMPT in extra:
                    return refusal(
                        command,
                        "refused_input",
                        "storage_write_failed",
                        message=(
                            "The listener returned to its prompt after the "
                            "banner; no payload was written."
                        ),
                    )
                with self._write_lock:
                    if payload:
                        self._device.write(payload)
                    if filler_sent:
                        self._device.write(b"\r")
                    self._device.write(b"\x03")
                raw = self._buffer.read_until(PROMPT, timeout)
        except Exception as exc:
            with self._state_lock:
                self._connected = False
            return refusal(
                command,
                "not_connected",
                "device_unresponsive",
                message=str(exc),
            )
        if not raw or not raw.endswith(PROMPT):
            return refusal(
                command,
                "timeout",
                "timeout",
                message=f"storage write exceeded {timeout}s without a prompt.",
            )

        # Postcondition after the interactive exchange: never call send_command
        # while holding `_request_lock`.
        post_stat, _ = self._stat_path(path)
        expected = len(payload) + (1 if filler_sent else 0)
        command_ok: Optional[bool] = None
        if pre_stat and post_stat:
            pre_size = pre_stat.get("size") if pre_stat.get("exists") is not False else 0
            post_size = post_stat.get("size") if post_stat.get("exists") is not False else 0
            if pre_size is not None and post_size is not None:
                command_ok = post_size == pre_size + expected
        return {
            "success": True,
            "path": path,
            "bytes_written": len(payload),
            "sent": True,
            "transport_ok": True,
            "command_ok": command_ok,
            "filler_sent": filler_sent,
            "verified": command_ok is not None,
        }

    # --- device info ------------------------------------------------------

    def device_info(self, refresh: bool = False) -> Dict[str, Any]:
        """Three CLI reads parsed locally (D1-5).

        During a scan the underlying `send_command` refuses with
        `task_already_running`; this method propagates that refusal rather than
        returning a half-filled dict, so callers see the actionable hint.
        """
        if not self._connected:
            return refusal(
                "device_info",
                "not_connected",
                "not_connected",
                message="Device not connected. Use reconnect.",
            )

        now = time.monotonic()
        if (
            not refresh
            and self._info_cache is not None
            and now - self._info_cached_at < DEVICE_INFO_TTL
        ):
            return dict(self._info_cache)

        device, device_refusal = self._info_via_cli("info device", parse_device_info)
        if device_refusal is not None:
            return device_refusal
        power, power_refusal = self._info_via_cli("info power", parse_power_info)
        if power_refusal is not None:
            return power_refusal
        storage, storage_refusal = self._info_via_cli(
            "storage info /ext", parse_storage_info
        )
        if storage_refusal is not None:
            return storage_refusal

        info = normalize_device_info(device)
        info["battery_level_pct"] = power.get("battery_level_pct") or 0
        info["battery_charging"] = power.get("battery_charging", False)
        info["storage_total_bytes"] = int(storage.get("total_kb") or 0) * 1024
        info["storage_free_bytes"] = int(storage.get("free_kb") or 0) * 1024

        self._info_cache = info
        self._info_cached_at = now
        return dict(info)

    def _info_via_cli(self, command: str, parser):
        """Run one info command and parse its reply.

        Returns `(parsed, refusal)`; a refusal is propagated only for the
        scan-busy case, which is actionable. Other failures degrade to an empty
        parse so one missing command does not hide the rest.
        """
        result = self.send_command(command)
        if not result.get("success"):
            # A stale/absent port must not be rendered as a half-filled
            # placeholder device. Propagate the actionable failure.
            return {}, result
        return parser(result.get("response", "")), None

    # --- reboot / reconnect ----------------------------------------------

    def _read_uptime(self) -> Optional[int]:
        result = self.send_command("uptime")
        if not result.get("success"):
            return None
        return parse_uptime(result.get("response", ""))

    def _audit_reboot(
        self,
        command: str,
        authorization: Dict[str, Any],
        result: str,
        command_ok: Optional[bool],
        elapsed_ms: int,
        extra: Optional[Dict[str, Any]] = None,
    ) -> bool:
        entry: Dict[str, Any] = {
            "ts": _utc_now(),
            "tier": "destroy",
            "command": command,
            "frequency_hz": None,
            "decision": "allowed",
            "result": result,
            "command_ok": command_ok,
            "elapsed_ms": elapsed_ms,
        }
        entry.update(self._grant_details(command, authorization, tier="destroy"))
        if extra:
            entry.update(extra)
        return self._audit(entry)

    def _rebind_after_reboot(self) -> None:
        """Re-discover by VID/PID and rebind; a moved ttyACM is a success."""
        if self._device_injected:
            return
        resolved, error = self._discover()
        if error is None and resolved is not None:
            self.port = resolved
            self._device = PyFlipperDevice(resolved)

    def reboot(
        self,
        mode: str = "normal",
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Dict[str, Any]:
        if mode not in REBOOT_COMMANDS:
            return refusal(
                f"reboot {mode}",
                "refused_input",
                "invalid_mode",
                message=f"Invalid mode: {mode}. Valid modes: {list(REBOOT_COMMANDS)}",
            )

        if not self._connected:
            return refusal(
                f"reboot {mode}",
                "not_connected",
                "not_connected",
                message="Device not connected. Use reconnect.",
            )

        command = REBOOT_COMMANDS[mode]
        stuck = self._bus_stuck_refusal(command)
        if stuck is not None:
            return stuck
        active = self.active_task_id()
        if active is not None:
            return self._task_busy(active)

        # Reboot is a destroy/terminal action: use the same gate as every other
        # gated command (read-only, self-test, approval, audit health).
        gate_refusal, authorization = self._task_gate_authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        if gate_refusal is not None:
            entry = dict(gate_refusal)
            entry["success"] = False
            return entry

        timeout = REBOOT_TIMEOUTS[mode]
        started = time.monotonic()
        if not self._acquire_lifecycle():
            return refusal(
                command,
                "refused_input",
                "internal_error",
                message="Another lifecycle transition is in progress.",
            )
        try:
            # Precondition: prove the pre-reset uptime before the write.
            pre_uptime = self._read_uptime()

            try:
                with self._write_lock:
                    self._device.write((command + "\r").encode("utf-8"))
            except Exception as exc:
                with self._state_lock:
                    self._connected = False
                self._audit_reboot(
                    command, authorization, "failed", None,
                    int((time.monotonic() - started) * 1000),
                    {"error": str(exc)},
                )
                return refusal(
                    command,
                    "not_connected",
                    "device_unresponsive",
                    message=str(exc),
                    tier="destroy",
                )

            self._teardown_locked()

            if mode == "dfu":
                # DFU enumerates as a different USB identity; never poll CDC.
                self._audit_reboot(
                    command, authorization, "accepted", None,
                    int((time.monotonic() - started) * 1000),
                    {"accepted": True, "reconnect_required": True},
                )
                return {
                    "success": True,
                    "accepted": True,
                    "reconnect_required": True,
                    "transport_ok": True,
                    "command_ok": None,
                }

            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self._port_present():
                    break
                time.sleep(0.5)
            if not self._port_present():
                self._audit_reboot(
                    command, authorization, "failed", False,
                    int((time.monotonic() - started) * 1000),
                    {"error": "device did not reappear"},
                )
                return {
                    "success": False,
                    "error": (
                        f"Device did not reappear on {self.port} within {timeout}s"
                    ),
                    "transport_ok": False,
                    "command_ok": False,
                }

            self._rebind_after_reboot()
            boot_start = time.monotonic()
            if not self._connect_locked():
                self._audit_reboot(
                    command, authorization, "failed", False,
                    int((time.monotonic() - started) * 1000),
                    {"error": "reconnect failed"},
                )
                return {
                    "success": False,
                    "error": "Device reappeared but connection failed",
                    "transport_ok": False,
                    "command_ok": False,
                }

            post_uptime = self._read_uptime()
            if pre_uptime is None or post_uptime is None:
                command_ok: Optional[bool] = None
            else:
                command_ok = post_uptime < pre_uptime
            result = "ok" if command_ok is True else (
                "unverified" if command_ok is None else "failed"
            )
            self._audit_reboot(
                command, authorization, result, command_ok,
                int((time.monotonic() - started) * 1000),
                {
                    "pre_uptime_s": pre_uptime,
                    "post_uptime_s": post_uptime,
                },
            )
            return {
                "success": True,
                "boot_time_ms": int((time.monotonic() - boot_start) * 1000),
                "transport_ok": True,
                "command_ok": command_ok,
                "pre_uptime_s": pre_uptime,
                "post_uptime_s": post_uptime,
            }
        finally:
            self._lifecycle_lock.release()

    def power_off(
        self,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Power the device down (terminal, destroy tier).

        There is no prompt to wait for and no reconnect: the port disappears.
        """
        command = "power off"
        if not self._connected:
            return refusal(
                command,
                "not_connected",
                "not_connected",
                message="Device not connected. Use reconnect.",
            )
        stuck = self._bus_stuck_refusal(command)
        if stuck is not None:
            return stuck
        gate_refusal, authorization = self._task_gate_authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        if gate_refusal is not None:
            return gate_refusal
        try:
            with self._write_lock:
                self._device.write((command + "\r").encode("utf-8"))
        except Exception as exc:
            with self._state_lock:
                self._connected = False
            return refusal(
                command,
                "not_connected",
                "device_unresponsive",
                message=str(exc),
                tier="destroy",
            )
        self._audit_reboot(
            command, authorization, "sent", None, 0,
            {"powered_off": True},
        )
        self._teardown_locked()
        return {
            "success": True,
            "powered_off": True,
            "transport_ok": True,
            "command_ok": None,
        }

    def _port_present(self) -> bool:
        if self.port == "auto":
            resolved, error = self._discover()
            return error is None and resolved is not None
        if os.path.exists(self.port):
            return True
        resolved, error = self._discover()
        return error is None and resolved is not None

    # --- task layer (§15.4) -----------------------------------------------

    def active_task_id(self) -> Optional[str]:
        """Return the running task's id, or None. Lets the status tool report it."""
        with self._task_lock:
            task = self._task
            if task is not None and task.status == "running":
                return task.task_id
            return None

    def start_task(
        self,
        command: str,
        scan_timeout: Optional[float] = None,
        *,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
        max_duration_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Start a streaming command (D8-39).

        A gated stream is authorized **at start** by the same gate a one-shot
        command uses; a refusal writes nothing and creates no task. The cap
        policy lives in `_resolve_stream_cap`.
        """
        command = command.strip()
        if not command:
            return {
                "success": False,
                "status": "refused_input",
                "code": "invalid_parameter",
                "message": "command must not be empty.",
            }
        for field, value in (
            ("max_duration_s", max_duration_s),
            ("scan_timeout", scan_timeout),
        ):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
                or value > MAX_STREAM_DURATION_S
            ):
                return {
                    "success": False,
                    "status": "refused_input",
                    "code": "invalid_parameter",
                    "message": (
                        f"{field} must be finite, positive, and at most "
                        f"{MAX_STREAM_DURATION_S} seconds."
                    ),
                }
        # Check before constructing: return `not_connected` without leaving a
        # dead, queryable task in the single slot.
        if not self._connected:
            return {
                "success": False,
                "status": "not_connected",
                "code": "not_connected",
                "message": "Device not connected. Use reconnect.",
            }
        active = self.active_task_id()
        stuck = self._bus_stuck_refusal(command)
        if stuck is not None:
            return stuck
        if active is not None:
            return self._task_busy(active)

        tier = classify(command)
        # A task writes straight to the wire, so it runs `send_command`'s gate;
        # without it `scan_start` could transmit unapproved (M2).
        refusal, authorization = self._task_gate_authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        if refusal is not None:
            self._audit_refused_task(command, tier, refusal)
            return refusal

        approval = authorization.get("approval") if tier in GATED_TIERS else None
        requested = max_duration_s if max_duration_s is not None else scan_timeout
        cap, cap_source = self._resolve_stream_cap(
            tier, approval, max_duration_s, scan_timeout
        )
        grant = (
            authorization.get("grant") if tier in GATED_TIERS else None
        )
        with self._request_lock, self._task_lock:
            active_task = self._task
            if active_task is not None and active_task.status == "running":
                return self._task_busy(active_task.task_id)
            grant_details = (
                self._grant_details(
                    command,
                    authorization,
                    tier=tier,
                    grant=grant,
                    approval=approval,
                )
                if tier in GATED_TIERS
                else {}
            )
            task = _Task(
                command,
                cap,
                grant=grant,
                approval=approval,
                cap_source=cap_source,
                requested_max_duration_s=requested,
                grant_details=grant_details,
                frequency_hz=authorization.get("frequency_hz"),
                frequency_known=authorization.get("frequency_known"),
            )
            self._task = task

        task.thread = threading.Thread(
            target=self._run_task,
            args=(task,),
            name=f"flipper-{task.task_id}",
            daemon=True,
        )
        # Read-tier auditing is optional (§14.7) and gets exactly one line at
        # the end; gated tiers keep the start line plus the terminal one.
        if tier in GATED_TIERS:
            if not self._audit_task("allowed", task, phase="start"):
                task.audit_failed = True
        task.thread.start()
        return {
            "task_id": task.task_id,
            "status": "running",
            "started_at": task.started_iso,
            "max_duration_s": task.max_duration_s,
            "requested_max_duration_s": task.requested_max_duration_s,
            "cap_source": task.cap_source,
            "grant": task.grant,
            "approval": task.approval,
        }

    def authorize(
        self,
        command: str,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Pure authorization check for a tool preflight; never touches the wire."""
        return self._authorization(command, allow_transmit, confirm)

    @staticmethod
    def _task_busy(task_id: str) -> Dict[str, Any]:
        return {
            "success": False,
            "status": "refused_input",
            "code": "task_already_running",
            "task_id": task_id,
            "retry_after_ms": 500,
            "message": (
                f"Task {task_id} is running; stop it or wait "
                "for it to finish before starting another."
            ),
        }

    def _resolve_stream_cap(
        self,
        tier: str,
        approval: Optional[str],
        requested: Optional[float],
        scan_timeout: Optional[float],
    ) -> "tuple[Optional[float], Optional[str]]":
        """Effective duration and where it came from (D10-3).

        `gated_stream_standing_max_s` is a **default** for standing starts, not
        a ceiling: the caller may raise it. `gated_stream_max_s` is the only
        hard ceiling and clamps every gated stream. One-time starts take the
        caller's value (or none).
        """
        safety = self.config.get("safety") or {}
        gated = tier in GATED_TIERS
        caller_value = requested if requested is not None else scan_timeout
        cap: Optional[float] = None
        source: Optional[str] = None
        if gated and approval == "standing":
            default = safety.get("gated_stream_standing_max_s", 300)
            if caller_value is not None:
                cap, source = float(caller_value), "caller"
            elif default is not None:
                cap, source = float(default), "standing"
        elif caller_value is not None:
            cap, source = float(caller_value), "caller"
        if gated:
            ceiling = safety.get("gated_stream_max_s")
            if ceiling is not None and (cap is None or cap > ceiling):
                cap, source = float(ceiling), "ceiling"
        return cap, source

    def _audit_refused_task(
        self, command: str, tier: str, refusal: Dict[str, Any]
    ) -> None:
        if tier not in _AUDITED_TIERS:
            return
        self._audit(
            {
                "ts": _utc_now(),
                "tier": tier,
                "command": command,
                "frequency_hz": refusal.get("frequency_hz"),
                "decision": "refused",
                "phase": "start",
                "reason": refusal.get("status") or refusal.get("code"),
                "result": "refused",
                "elapsed_ms": 0,
            }
        )

    def _task_gate(
        self,
        command: str,
        *,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Return a §14.5 refusal envelope for `command`, or None to proceed."""
        refusal_envelope, _ = self._task_gate_authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        return refusal_envelope

    def _task_gate_authorization(
        self,
        command: str,
        *,
        allow_transmit: bool = False,
        confirm: Optional[str] = None,
    ) -> "tuple[Optional[Dict[str, Any]], Dict[str, Any]]":
        """Gate plus the resolved authorization, so the caller freezes it."""
        tier = classify(command)
        if tier in GATED_TIERS and not is_safety_active():
            return (
                refusal(
                    command,
                    "refused_input",
                    "internal_error",
                    message="safety gate self-test failed",
                    tier=tier,
                ),
                {},
            )
        authorization = self._authorization(
            command, allow_transmit=allow_transmit, confirm=confirm
        )
        if not authorization.get("allowed"):
            gate = authorization.get("refusal")
            if not isinstance(gate, dict):
                gate = refusal(
                    command,
                    "refused_input",
                    "internal_error",
                    message="authorization refused without an envelope",
                    tier=tier,
                )
            entry = dict(gate)
            entry["success"] = False
            return entry, authorization
        if tier in GATED_TIERS and not self.audit.is_healthy():
            return (
                refusal(
                    command,
                    "refused_input",
                    "internal_error",
                    message="audit log unavailable; gated action refused",
                    tier=tier,
                    frequency_hz=authorization.get("frequency_hz"),
                ),
                authorization,
            )
        return None, authorization

    def _audit_task(
        self,
        decision: str,
        task: "_Task",
        result: Optional[str] = None,
        reason: Optional[str] = None,
        phase: str = "end",
    ) -> bool:
        """One audit line: a gated start/finish pair, or one read-tier end line.

        Read-tier tasks get a single terminal line (§14.7). Gated lines use the
        frozen grant/approval recorded at start, never a fresh decision.
        """
        tier = classify(task.command)
        entry: Dict[str, Any] = {
            "ts": _utc_now(),
            "tier": tier,
            "command": task.command,
            "frequency_hz": task.frequency_hz,
            "decision": decision,
            "phase": phase,
        }
        if decision == "allowed" and tier in GATED_TIERS:
            details = dict(task.grant_details or {})
            if not details:
                details = self._grant_details(
                    task.command,
                    tier=tier,
                    grant=task.grant,
                    approval=task.approval,
                )
            entry.update(details)
        if reason is not None:
            entry["reason"] = reason
        if phase == "start":
            entry["max_duration_s"] = task.max_duration_s
            entry["cap_source"] = task.cap_source
        entry.update(
            {
                "result": result if result is not None else "running",
                "task_id": task.task_id,
                "elapsed_ms": int((time.monotonic() - task.started_at) * 1000),
            }
        )
        if phase == "end":
            entry["ended_by"] = task.ended_by
            if task.ended_at is not None:
                entry["elapsed_s"] = round(task.ended_at - task.started_at, 3)
        return self._audit(entry)

    def _audit_terminal(self, task: "_Task") -> None:
        """Never let a task end without a terminal audit record.

        The normal entry can fail while computing classification or grant
        details; log that and fall back to a minimal line that still carries
        the frozen grant/approval and phase.
        """
        try:
            if self._audit_task("allowed", task, result=task.status):
                return
            task.audit_failed = True
        except Exception:
            task.audit_failed = True
            logger.exception("terminal audit failed for %s", task.task_id)
        try:
            tier = classify(task.command)
        except Exception:
            tier = "read"
        try:
            audited = self._audit(
                {
                    "ts": _utc_now(),
                    "tier": tier,
                    "command": task.command,
                    "decision": "allowed",
                    "phase": "end",
                    "frequency_hz": task.frequency_hz,
                    "grant": task.grant,
                    "approval": task.approval,
                    "result": task.status,
                    "task_id": task.task_id,
                    "elapsed_ms": int((time.monotonic() - task.started_at) * 1000),
                    "reason": "audit_fallback",
                }
            )
            if not audited:
                task.audit_failed = True
        except Exception:
            task.audit_failed = True
            logger.exception("terminal audit fallback failed for %s", task.task_id)

    def task_status(self, task_id: str) -> Dict[str, Any]:
        task = self._lookup_task(task_id)
        if task is None:
            return self._unknown_task(task_id)
        return task.status_dict()

    def stop_task(self, task_id: str) -> Dict[str, Any]:
        task = self._lookup_task(task_id)
        if task is None:
            return self._unknown_task(task_id)
        if task.status == "running":
            # Timeout + stop flag, never a cross-thread port close (D5-21).
            task.ctrl_c_sent.set()
            task.stop_requested.set()
            # A scan command can still be in flight when stop arrives; sending
            # Ctrl-C first would let the scan start with no interrupt behind it.
            task.command_sent.wait(timeout=TASK_STOP_JOIN_TIMEOUT)
            try:
                with self._write_lock:
                    self._device.write(b"\x03")
            except Exception:
                pass
            thread = task.thread
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=TASK_STOP_JOIN_TIMEOUT)
            if thread is not None and thread.is_alive():
                # Sticky guard: the old thread may still write; refuse every
                # wire writer until it is confirmed dead (D10-8).
                self._mark_bus_stuck(task, thread)
                return {
                    "success": False,
                    "task_id": task.task_id,
                    "status": "error",
                    "code": "internal_error",
                    "bus_stuck": True,
                    "message": (
                        "Task thread did not exit before the deadline; the "
                        "connection was left as-is and wire writes are refused "
                        "until it exits."
                    ),
                }
            self._clear_bus_stuck_if_dead()
            if task.status == "running":
                # No task thread performed the drain (defensive path).
                task.end("cancelled", "stop")
            # The task thread's `finally` owns the single terminal audit line.
        return {"success": True, "task_id": task.task_id, "status": task.status}

    def _lookup_task(self, task_id: str) -> Optional["_Task"]:
        with self._task_lock:
            task = self._task
        if task is None or task.task_id != task_id:
            return None
        return task

    @staticmethod
    def _unknown_task(task_id: str) -> Dict[str, Any]:
        return {
            "success": False,
            "status": "refused_input",
            "code": "invalid_parameter",
            "message": f"Unknown task_id: {task_id!r}",
        }

    def _run_task(self, task: "_Task") -> None:
        saw_prompt = False
        timed_out = False
        cap_drained = True
        try:
            stuck = self._bus_stuck_refusal(task.command)
            if stuck is not None:
                task.command_sent.set()
                task.end("error", "stop_failed", error=stuck["message"])
                return
            # The scan is the buffer's sole consumer while it runs, so it
            # drains frames the single reader thread appends. Never read the
            # transport here (D1-5 / D5-29). Do not clear the buffer either:
            # the reader may already have drained the device into it.
            with self._write_lock:
                self._device.write((task.command + "\r").encode("utf-8"))
            task.command_sent.set()
            deadline = (
                task.started_at + task.max_duration_s
                if task.max_duration_s is not None
                else None
            )
            while not task.stop_requested.is_set() and self._connected:
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    # The cap must actually stop the stream, not just stop
                    # reading: send Ctrl-C and drain to the prompt (D8-39).
                    with self._write_lock:
                        try:
                            self._device.write(b"\x03")
                        except Exception:
                            pass
                    cap_drained = saw_prompt or self._drain_to_prompt(
                        task, TASK_STOP_DRAIN_TIMEOUT
                    )
                    break
                chunk = self._buffer.read_chunk(TASK_READ_TIMEOUT)
                if chunk:
                    task.feed(chunk)
                    if task.terminal_prompt_seen() or chunk.rstrip().endswith(PROMPT):
                        # The CLI returns to its prompt only when the verb is
                        # done; that is a real completion signal, not silence.
                        saw_prompt = True
                        break
                # Silence keeps the task running (D3-13 / D5-29). Only the
                # causes below may end it.
            if task.stop_requested.is_set():
                if task.ctrl_c_sent.is_set():
                    # Ctrl-C was sent by stop_task; wait for the prompt so the
                    # device is idle for the next command instead of "stopped"
                    # on paper while still scanning (D5-29).
                    drained = saw_prompt or self._drain_to_prompt(
                        task, TASK_STOP_DRAIN_TIMEOUT
                    )
                    if drained:
                        task.end("cancelled", "stop")
                    elif not self._connected:
                        task.end("error", "device", error="device disconnected")
                    else:
                        task.end(
                            "error",
                            "device",
                            error="device did not return to its prompt after stop",
                        )
                else:
                    # Disconnect/shutdown path: no Ctrl-C was written, so there
                    # is nothing to drain.
                    task.end("cancelled", "stop")
            elif not self._connected:
                task.end("error", "device", error="device disconnected")
            elif saw_prompt:
                failure = task.firmware_error_text()
                if failure:
                    task.end("error", "firmware_usage", error=failure)
                else:
                    task.end("complete", "prompt")
            elif timed_out:
                if cap_drained or not self._connected:
                    task.end("cancelled", "timeout")
                else:
                    task.end(
                        "error",
                        "device",
                        error="device did not return to its prompt after the cap",
                    )
            else:
                task.end("error", "device", error="device disconnected")
        except Exception as exc:
            if task.stop_requested.is_set():
                task.end("cancelled", "stop")
            else:
                task.end("error", "error", error=str(exc))
        finally:
            # The end-of-task audit line (§14.7): gated tiers also have a
            # start line; read tiers get this single line. Never skip it.
            self._audit_terminal(task)

    def _drain_to_prompt(self, task: "_Task", timeout: float) -> bool:
        """Consume output until the CLI prompt reappears, or `timeout`.

        Runs on the task thread, still the buffer's only consumer (D3-14).
        Frames arriving after Ctrl-C are retained rather than discarded.
        """
        deadline = time.monotonic() + timeout
        while self._connected and time.monotonic() < deadline:
            chunk = self._buffer.read_chunk(TASK_READ_TIMEOUT)
            if not chunk:
                continue
            task.feed(chunk)
            if task.terminal_prompt_seen() or chunk.rstrip().endswith(PROMPT):
                return True
        return False

    def _stop_all_tasks(self) -> None:
        with self._task_lock:
            task = self._task
        if task is None or task.status != "running":
            return
        task.stop_requested.set()
        thread = task.thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=TASK_STOP_JOIN_TIMEOUT)
        if thread is not None and thread.is_alive():
            self._mark_bus_stuck(task, thread)
            task.end("error", "stop_failed", error="task thread did not exit")
            return
        if task.status == "running":
            task.end("cancelled", "stop")
        self._clear_bus_stuck_if_dead()

    def reconnect(self) -> Dict[str, Any]:
        if not self._acquire_lifecycle():
            return {
                "success": False,
                "error": "Another lifecycle transition is in progress.",
            }
        try:
            self._teardown_locked()
            if self._connect_locked():
                if self.is_connected(probe=True):
                    return {"success": True}
                self._teardown_locked()
                return {"success": False, "error": f"Connected but device did not answer on {self.port}"}
            return {"success": False, "error": f"Failed to connect on {self.port}"}
        finally:
            self._lifecycle_lock.release()
