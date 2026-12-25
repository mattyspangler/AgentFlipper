import json
import sys
import os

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
