"""Transport abstraction over a Flipper Zero (design §16.7).

`FlipperZeroManager` depends on `FlipperDevice`, never on PyFlipper directly, so
future transports (BLE, RPC) slot in without touching the server layer.
"""

import logging
import time
from abc import ABC, abstractmethod

logger = logging.getLogger("mcp_flipper")

PYFLIPPER_MISSING = (
    "pyflipper not installed — install the package (uv sync / pip install -e .)"
)


class FlipperDevice(ABC):
    """Minimal transport contract.

    `read()` is called only by the manager's single reader thread. Every other
    consumer (commands, scans, probes) reads the manager's `SerialBuffer`;
    `write()` is serialized by the manager's write lock. A transport must not
    read the wire from any other entry point.
    """

    @abstractmethod
    def connect(self, timeout: float) -> bool: ...

    @abstractmethod
    def disconnect(self) -> None: ...

    @abstractmethod
    def write(self, data: bytes) -> None: ...

    @abstractmethod
    def read(self, size: int, timeout: float) -> bytes: ...

    @abstractmethod
    def is_open(self) -> bool: ...


class PyFlipperDevice(FlipperDevice):
    """USB serial transport. The only class that touches PyFlipper internals."""

    def __init__(self, port: str):
        self.port = port
        self._flipper = None  # PyFlipper instance; internal to this transport
        # Last connect failure reason, for callers that only see False.
        self.last_error: str | None = None

    def _import_pyflipper(self):
        # Lazy + guarded so this module imports on machines without pyFlipper
        # (e.g. CI unit tests); mirrors the guard flipper_manager used.
        from pyflipper.pyflipper import PyFlipper

        return PyFlipper

    @property
    def _serial_port(self):
        if self._flipper is None:
            return None
        return self._flipper._serial_wrapper._serial_port

    def connect(self, timeout: float) -> bool:
        try:
            PyFlipper = self._import_pyflipper()
        except ImportError as exc:
            # A missing package is not "no device": say which one is missing.
            self.last_error = PYFLIPPER_MISSING
            logger.error("%s (port %s): %s", PYFLIPPER_MISSING, self.port, exc)
            return False
        try:
            # Constructing PyFlipper opens the port and consumes the welcome
            # banner. Do not call any PyFlipper subsystem helper here: reads
            # belong to the manager's reader thread.
            self._flipper = PyFlipper(com=self.port)
            self.last_error = None
            return True
        except Exception as exc:
            self.last_error = f"port {self.port} not found: {exc}"
            logger.warning("%s", self.last_error)
            self.disconnect()
            return False

    def disconnect(self) -> None:
        port = self._serial_port
        if port is not None:
            try:
                port.close()
            except Exception:
                pass
        self._flipper = None

    def write(self, data: bytes) -> None:
        port = self._serial_port
        if port is None:
            raise OSError("device not connected")
        port.write(data)

    def read(self, size: int, timeout: float) -> bytes:
        port = self._serial_port
        if port is None:
            raise OSError("device not connected")
        # pyserial has no per-read timeout; widen the port timeout for this
        # read then restore it so callers can't leave it permanently blocking.
        previous = port.timeout
        port.timeout = timeout
        try:
            return port.read(size)
        finally:
            port.timeout = previous

    def is_open(self) -> bool:
        port = self._serial_port
        return port is not None and port.is_open


class FakeFlipperDevice(FlipperDevice):
    """In-memory device: scripted responses + echo. Never touches hardware.

    `responses` is a queue of raw chunks the reader thread drains. `replies`
    maps a command (without the trailing `\\r`) to raw response text, so a
    test can feed captured transcripts keyed by the command that produces
    them instead of relying on queue order.
    """

    def __init__(
        self,
        responses: list[str] | None = None,
        echo: bool = True,
        replies: dict[str, str] | None = None,
    ):
        self._responses = list(responses or [])
        self._echo = echo
        self.replies = dict(replies or {})
        self._open = False
        self.written: list[bytes] = []

    def connect(self, timeout: float) -> bool:
        self._open = True
        return True

    def disconnect(self) -> None:
        self._open = False

    def is_open(self) -> bool:
        return self._open

    def write(self, data: bytes) -> None:
        self.written.append(data)
        command = data.decode("utf-8", errors="replace").strip()
        if command in self.replies:
            self._responses.append(self.replies[command])

    def read(self, size: int, timeout: float) -> bytes:
        if self._responses:
            return self._responses.pop(0).encode()
        if self._echo and self.written:
            return self.written[-1][:size]
        time.sleep(timeout)
        return b""
