import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flipper_manager import DeviceLock, DeviceLockError


def test_second_holder_is_refused_and_release_works(tmp_path):
    path = tmp_path / "device.lock"
    first = DeviceLock("device-key", path=str(path))
    second = DeviceLock("device-key", path=str(path))
    first.acquire()
    try:
        with pytest.raises(DeviceLockError):
            second.acquire()
    finally:
        first.release()
    second.acquire()
    second.release()


def test_stale_lock_file_is_acquired(tmp_path):
    path = tmp_path / "device.lock"
    path.write_text("999999\n", encoding="utf-8")
    lock = DeviceLock("device-key", path=str(path))
    lock.acquire()
    try:
        assert path.read_text(encoding="utf-8").strip() == str(os.getpid())
    finally:
        lock.release()


def test_device_key_uses_usb_serial_for_same_device(monkeypatch):
    import flipper_manager

    ports = [
        SimpleNamespace(device="/dev/ttyACM0", vid=0x0483, pid=0x5740, serial_number="SER"),
        SimpleNamespace(device="/dev/ttyACM1", vid=0x0483, pid=0x5740, serial_number="SER"),
    ]
    monkeypatch.setattr(flipper_manager.serial.tools.list_ports, "comports", lambda: ports)
    assert DeviceLock.device_key("/dev/ttyACM0") == DeviceLock.device_key("/dev/ttyACM1")
    assert DeviceLock.device_key("/dev/ttyACM0") == "0483:5740:SER"


def test_lock_refuses_symlink_without_truncating_target(tmp_path):
    target = tmp_path / "target.txt"
    target.write_text("do-not-touch", encoding="utf-8")
    link = tmp_path / "device.lock"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    lock = DeviceLock("device-key", path=str(link))
    with pytest.raises(DeviceLockError):
        lock.acquire()
    assert target.read_text(encoding="utf-8") == "do-not-touch"
