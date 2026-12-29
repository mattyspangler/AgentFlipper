import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from device import FlipperDevice, FakeFlipperDevice, PyFlipperDevice  # noqa: E402


class TestAbc:
    def test_cannot_instantiate(self):
        with pytest.raises(TypeError):
            FlipperDevice()

    def test_subclasses_implement_interface(self):
        for method in ("connect", "disconnect", "write", "read", "is_open"):
            assert hasattr(FakeFlipperDevice(), method)


class TestFakeFlipperDevice:
    def test_connect_disconnect_lifecycle(self):
        dev = FakeFlipperDevice()
        assert dev.is_open() is False
        assert dev.connect(timeout=1.0) is True
        assert dev.is_open() is True
        dev.disconnect()
        assert dev.is_open() is False

    def test_read_returns_queued_responses_in_order(self):
        dev = FakeFlipperDevice(responses=["first", "second", "third"])
        dev.connect(timeout=1.0)
        assert dev.read(64, timeout=1.0) == b"first"
        assert dev.read(64, timeout=1.0) == b"second"
        assert dev.read(64, timeout=1.0) == b"third"

    def test_write_records_bytes(self):
        dev = FakeFlipperDevice()
        dev.connect(timeout=1.0)
        dev.write(b"device_info\r")
        dev.write(b"power info\r")
        assert dev.written == [b"device_info\r", b"power info\r"]

    def test_echoes_last_write_when_queue_empty(self):
        dev = FakeFlipperDevice(echo=True)
        dev.connect(timeout=1.0)
        dev.write(b"ping")
        assert dev.read(4, timeout=1.0) == b"ping"

    def test_empty_read_without_echo_returns_empty(self):
        dev = FakeFlipperDevice(echo=False)
        dev.connect(timeout=1.0)
        assert dev.read(8, timeout=0) == b""


class TestPyFlipperDevice:
    def test_module_imports_without_pyflipper(self):
        # The module must import even when pyFlipper is unavailable; the
        # import is lazy inside the class.
        assert PyFlipperDevice is not None

    def test_is_open_false_before_connect(self):
        assert PyFlipperDevice(port="/dev/null").is_open() is False

    def test_connect_without_hardware_returns_false(self):
        # A nonexistent path makes PyFlipper/serial fail, which connect() swallows.
        dev = PyFlipperDevice(port="/dev/definitely-not-a-flipper")
        assert dev.connect(timeout=1.0) is False
        assert dev.is_open() is False
        del dev

    def test_pyflipper_import_path_used(self):
        try:
            import pyflipper  # noqa: F401
        except ImportError:
            pytest.skip("pyFlipper not installed in this environment")
        assert PyFlipperDevice(port="/dev/null")._import_pyflipper() is not None
