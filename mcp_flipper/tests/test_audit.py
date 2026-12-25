import json
import os
import stat
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from audit import AuditLog


def test_write_appends_one_line_to_fresh_file(tmp_path):
    path = str(tmp_path / "audit.log")
    AuditLog(path).write({"tier": "transmit", "decision": "allowed"})

    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    assert len(lines) == 1
    assert lines[0] == '{"tier":"transmit","decision":"allowed"}'


def test_two_writes_produce_two_parseable_lines(tmp_path):
    path = str(tmp_path / "audit.log")
    log = AuditLog(path)
    first = {"ts": "2026-11-12T14:03:11Z", "tier": "transmit", "result": "ok"}
    second = {"ts": "2026-11-12T14:05:02Z", "tier": "mutate", "result": "refused"}
    log.write(first)
    log.write(second)

    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    assert len(lines) == 2
    assert [json.loads(line) for line in lines] == [first, second]


def test_is_healthy_true_for_writable_file(tmp_path):
    assert AuditLog(str(tmp_path / "audit.log")).is_healthy() is True


def test_is_healthy_false_for_missing_parent_dir(tmp_path):
    path = str(tmp_path / "no_such_dir" / "audit.log")
    assert AuditLog(path).is_healthy() is False


def test_write_raises_oserror_for_missing_parent_dir(tmp_path):
    path = str(tmp_path / "no_such_dir" / "audit.log")
    with pytest.raises(OSError):
        AuditLog(path).write({"tier": "transmit"})


def test_write_preserves_key_insertion_order(tmp_path):
    path = str(tmp_path / "audit.log")
    entry = {
        "ts": "2026-11-12T14:03:11Z",
        "tier": "transmit",
        "command": "subghz tx",
        "frequency_hz": 433920000,
        "decision": "allowed",
        "grant": "ism_default",
        "result": "ok",
        "elapsed_ms": 41,
    }
    AuditLog(path).write(entry)

    with open(path, "r", encoding="utf-8") as fh:
        emitted = fh.readline()
    parsed = json.loads(emitted)
    assert list(parsed.keys()) == list(entry.keys())
    assert emitted.index('"ts"') < emitted.index('"tier"') < emitted.index('"command"')


def test_new_log_is_created_0600(tmp_path):
    path = tmp_path / "audit.log"
    AuditLog(str(path)).write({"tier": "transmit"})
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_existing_log_mode_is_preserved(tmp_path):
    path = tmp_path / "audit.log"
    path.write_text("", encoding="utf-8")
    os.chmod(path, 0o644)
    AuditLog(str(path)).write({"tier": "transmit"})
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o644


def test_write_refuses_symlink(tmp_path):
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW is unavailable on this platform")
    target = tmp_path / "target.log"
    target.write_text("original\n", encoding="utf-8")
    link = tmp_path / "audit.log"
    link.symlink_to(target)
    with pytest.raises(OSError):
        AuditLog(str(link)).write({"tier": "transmit"})
    assert target.read_text(encoding="utf-8") == "original\n"


def test_is_healthy_false_for_symlink(tmp_path):
    if not hasattr(os, "O_NOFOLLOW"):
        pytest.skip("O_NOFOLLOW is unavailable on this platform")
    target = tmp_path / "target.log"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "audit.log"
    link.symlink_to(target)
    assert AuditLog(str(link)).is_healthy() is False


def test_fifo_is_unhealthy_and_does_not_block(tmp_path):
    if not hasattr(os, "mkfifo") or not hasattr(os, "O_NONBLOCK"):
        pytest.skip("FIFO/O_NONBLOCK is unavailable on this platform")
    path = tmp_path / "audit.fifo"
    os.mkfifo(path)
    assert AuditLog(str(path)).is_healthy() is False
    with pytest.raises(OSError):
        AuditLog(str(path)).write({"tier": "transmit"})


def test_directory_is_unhealthy_and_not_written(tmp_path):
    assert AuditLog(str(tmp_path)).is_healthy() is False
    with pytest.raises(OSError):
        AuditLog(str(tmp_path)).write({"tier": "transmit"})


def test_persistent_fd_survives_rotation(tmp_path):
    """Documents the chosen rotation behaviour: restart after rotating the log."""
    path = tmp_path / "audit.log"
    rotated = tmp_path / "audit.log.old"
    log = AuditLog(str(path))
    log.write({"n": 1})
    path.rename(rotated)
    path.write_text("", encoding="utf-8")
    log.write({"n": 2})
    log.close()

    assert [json.loads(line) for line in rotated.read_text(encoding="utf-8").splitlines()] == [
        {"n": 1},
        {"n": 2},
    ]
    assert path.read_text(encoding="utf-8") == ""
