import os
import re
import sys
import time

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import copy  # noqa: E402
from unittest.mock import patch  # noqa: E402

from config import DEFAULT_CONFIG  # noqa: E402
from device import FakeFlipperDevice  # noqa: E402
from flipper_manager import (  # noqa: E402
    MAX_TASK_BYTES,
    TASK_IDLE_TIMEOUT,
    FlipperZeroManager,
    _Task,
)


class QuietDevice(FakeFlipperDevice):
    """Finite scripted reader: pops responses then sleeps without echoing.

    The base fake echoes the last write forever, which would keep a scan
    "running" until the test's own timeout — this keeps runs deterministic.
    """

    def __init__(self, responses=None, replies=None):
        super().__init__(responses=responses, echo=False, replies=replies)


class HandlerDevice(FakeFlipperDevice):
    """Responds from a callable so a test can vary repeated commands."""

    def __init__(self, handler):
        super().__init__(responses=[], echo=False)
        self.handler = handler
        self.calls = []

    def write(self, data):
        self.written.append(data)
        text = data.decode("utf-8", errors="replace").strip()
        self.calls.append(text)
        response = self.handler(text, data)
        if response is not None:
            self._responses.append(response)


@pytest.fixture
def audit(tmp_path):
    from audit import AuditLog

    return AuditLog(str(tmp_path / "audit.log"))


def make_config(**safety):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"].update(safety)
    return config


def make_manager(audit, device, config=None):
    # A real path keeps `connect()` from touching discovery on a fake device.
    return FlipperZeroManager(
        port=__file__,
        config=config if config is not None else make_config(),
        device=device,
        audit=audit,
    )


def read_audit(audit):
    import json

    if not os.path.exists(audit.path):
        return []
    with open(audit.path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def wait_for(predicate, timeout=3.0, interval=0.01):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


@pytest.fixture
def manager(audit):
    # A real CLI prints its prompt when Ctrl-C ends a scan; stop_task's drain
    # relies on that, so the default fake must model it.
    m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}))
    assert m.connect() is True
    yield m
    m.disconnect()


def finished(manager, task_id):
    return lambda: manager.task_status(task_id)["status"] != "running"


class TestStartTask:
    def test_returns_running_task_with_hex_id(self, manager):
        result = manager.start_task("subghz rx 433920000 0")
        assert re.fullmatch(r"task_[0-9a-f]{8}", result["task_id"])
        assert result["status"] == "running"
        assert "started_at" in result
        manager.stop_task(result["task_id"])

    def test_second_start_refused_with_active_id(self, manager):
        first = manager.start_task("subghz rx 433920000 0")
        second = manager.start_task("nfc detect")
        assert second["success"] is False
        assert second["code"] == "task_already_running"
        assert second["task_id"] == first["task_id"]
        manager.stop_task(first["task_id"])

    def test_start_after_complete_allowed(self, audit):
        m = make_manager(audit, QuietDevice(responses=["frame\n>:"]))
        assert m.connect() is True
        try:
            first = m.start_task("subghz rx 433920000 0")
            assert wait_for(finished(m, first["task_id"])) is True
            second = m.start_task("subghz rx 433920000 0")
            assert second["status"] == "running"
        finally:
            m.disconnect()


class TestTaskStatus:
    def test_running_accumulates_data(self, manager):
        manager._device._responses = ["a\nb\n", "c\n"]
        result = manager.start_task("subghz rx 433920000 0")
        task_id = result["task_id"]
        status = manager.task_status(task_id)
        assert status["status"] in ("running", "complete")
        assert wait_for(lambda: "c" in manager.task_status(task_id)["data"]) is True
        status = manager.task_status(task_id)
        assert status["data"][:3] == ["a", "b", "c"]
        assert status["bytes_lost"] == 0
        assert status["command"] == "subghz rx 433920000 0"

    def test_completes_when_prompt_arrives(self, audit):
        m = make_manager(audit, QuietDevice())
        assert m.connect() is True
        # Seeded after connect: the reader thread would otherwise race the
        # scan for the scripted chunks.
        m._device._responses = ["one\n", "two\n>:"]
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            assert wait_for(finished(m, task_id)) is True
            status = m.task_status(task_id)
            assert status["status"] == "complete"
            assert status["ended_by"] == "prompt"
            assert status["error"] is None
            assert status["data"] == ["one", "two"]
        finally:
            m.disconnect()


class TestStopTask:
    def test_stop_cancels(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        stopped = manager.stop_task(task_id)
        assert stopped == {"success": True, "task_id": task_id, "status": "cancelled"}
        status = manager.task_status(task_id)
        assert status["status"] == "cancelled"
        assert status["ended_by"] == "stop"
        assert status["success"] is True
        assert b"\x03" in manager._device.written

    def test_next_command_succeeds_after_stop(self, manager):
        manager._device.replies["led bl 0"] = ">:"
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        assert manager.stop_task(task_id)["status"] == "cancelled"
        result = manager.send_command("led bl 0")
        assert result["success"] is True
        assert result["response"] == "OK"


class TestUnknownTask:
    def test_status_unknown(self, manager):
        result = manager.task_status("task_deadbeef")
        assert result["success"] is False
        assert result["code"] == "invalid_parameter"

    def test_stop_unknown(self, manager):
        result = manager.stop_task("task_deadbeef")
        assert result["success"] is False
        assert result["code"] == "invalid_parameter"


class TestBufferBound:
    def test_overflow_drops_oldest(self, manager):
        lines = "".join(f"line{i}\n" for i in range(10_050))
        manager._device._responses = [lines, ">:"]
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        assert wait_for(finished(manager, task_id)) is True
        status = manager.task_status(task_id)
        assert status["bytes_lost"] > 0
        assert len(status["data"]) <= 10_000
        assert status["data"][-1] == "line10049"

    def test_bytes_lost_counts_bytes_not_lines(self, manager):
        # Ten 200 KB lines: only five fit under the 1 MiB budget, so five are
        # evicted. A line counter would report 5; the contract is bytes.
        manager._device._responses = ["x" * 200_000 + "\n"] * 10 + [">:"]
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        assert wait_for(finished(manager, task_id)) is True
        status = manager.task_status(task_id)
        assert len(status["data"]) == 5
        assert status["bytes_lost"] == 5 * (200_000 + 1)

    def test_over_cap_single_line_is_truncated_not_dropped(self, manager):
        manager._device._responses = ["q" * (2 * 1024 * 1024) + "\n", ">:"]
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        assert wait_for(finished(manager, task_id)) is True
        status = manager.task_status(task_id)
        assert len(status["data"]) == 1
        assert status["data"][0] != ""
        assert len(status["data"][0].encode("utf-8")) == MAX_TASK_BYTES - 1
        assert status["truncated"] is True
        assert status["bytes_lost"] == 2 * 1024 * 1024 - (MAX_TASK_BYTES - 1)

    def test_pending_tail_is_bounded(self, manager):
        # 8 MiB with no newline: the unterminated tail must be capped too.
        manager._device._responses = ["z" * (8 * 1024 * 1024), ">:"]
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        assert wait_for(finished(manager, task_id)) is True
        task = manager._task
        assert len(task._pending) == MAX_TASK_BYTES
        status = manager.task_status(task_id)
        assert status["bytes_lost"] == 8 * 1024 * 1024 + 2 - MAX_TASK_BYTES
        assert status["truncated"] is True


class TestTaskRetention:
    def test_completed_task_keeps_full_buffer(self, audit):
        # D3-11: a finished task keeps its capture until the next start_task.
        m = make_manager(audit, QuietDevice(responses=["one\n", "two\n>:"]))
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            assert wait_for(finished(m, task_id)) is True
            before = m.task_status(task_id)["data"]
            time.sleep(0.15)
            after = m.task_status(task_id)["data"]
        finally:
            m.disconnect()
        assert before == ["one", "two"]
        assert after == before

    def test_elapsed_s_frozen_after_terminal(self, audit):
        m = make_manager(audit, QuietDevice(responses=["one\n>:"]))
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            assert wait_for(finished(m, task_id)) is True
            first = m.task_status(task_id)["elapsed_s"]
            time.sleep(0.15)
            second = m.task_status(task_id)["elapsed_s"]
        finally:
            m.disconnect()
        assert second == first


class TestEndedBy:
    def test_idle_silence_does_not_end_task(self, audit):
        # D3-13/D5-29: silence is a watchdog hint, never completion. A live
        # `subghz rx` can be quiet for seconds between frames.
        m = make_manager(audit, QuietDevice())
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            time.sleep(TASK_IDLE_TIMEOUT + 0.3)
            status = m.task_status(task_id)
            assert status["status"] == "running"
            assert m.active_task_id() == task_id
        finally:
            m.disconnect()
        assert m.task_status(task_id)["status"] == "cancelled"

    def test_prompt_sets_ended_by_prompt(self, audit):
        m = make_manager(audit, QuietDevice(responses=["frame\n>:"]))
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            assert wait_for(finished(m, task_id)) is True
            status = m.task_status(task_id)
        finally:
            m.disconnect()
        assert status["status"] == "complete"
        assert status["ended_by"] == "prompt"
        assert status["data"] == ["frame"]

    def test_scan_timeout_cancels(self, audit):
        # The cap now sends Ctrl-C and drains (D8-39), so the fake must
        # answer the interrupt with a prompt like the real CLI does.
        m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}))
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0", scan_timeout=0.2)["task_id"]
            assert wait_for(finished(m, task_id)) is True
            status = m.task_status(task_id)
        finally:
            m.disconnect()
        assert status["status"] == "cancelled"
        assert status["ended_by"] == "timeout"

    def test_stop_without_prompt_marks_device_error(self, audit, monkeypatch):
        # Ctrl-C got no prompt back: do not pretend the port is usable.
        monkeypatch.setattr("flipper_manager.TASK_STOP_DRAIN_TIMEOUT", 0.15)
        m = make_manager(audit, QuietDevice())
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            manager_stopped = m.stop_task(task_id)
            status = m.task_status(task_id)
        finally:
            m.disconnect()
        assert manager_stopped["status"] == "error"
        assert status["status"] == "error"
        assert status["ended_by"] == "device"
        assert status["error"]


class TestStartNotConnected:
    def test_not_connected_does_not_construct_task(self, audit):
        m = make_manager(audit, QuietDevice())
        assert m.is_connected() is False
        result = m.start_task("subghz rx 433920000 0")
        assert result["success"] is False
        assert result["code"] == "not_connected"
        assert m._task is None


class TestShutdown:
    def test_shutdown_stops_task_and_joins_reader(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        reader = manager._reader_thread
        assert reader is not None
        manager.shutdown()
        assert manager.task_status(task_id)["status"] == "cancelled"
        assert manager.is_connected() is False
        assert reader.is_alive() is False


class TestDisconnectStopsTask:
    def test_disconnect_cancels_running_task(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        manager.disconnect()
        assert manager.task_status(task_id)["status"] == "cancelled"
        assert manager.is_connected() is False


class TestTaskGate:
    """M2: the task path runs the same gate and audit as send_command."""

    def test_blocked_band_task_refused_never_touches_wire(self, manager):
        result = manager.start_task("subghz tx 11AA22BB 406000000 100 1 0")
        assert result["success"] is False
        assert result["code"] == "safety_blocked_band"
        assert manager._device.written == []
        entries = read_audit(manager.audit)
        assert entries[-1]["decision"] == "refused"
        assert entries[-1]["result"] == "refused"
        assert entries[-1]["command"] == "subghz tx 11AA22BB 406000000 100 1 0"

    def test_transmit_task_needs_approval(self, manager):
        result = manager.start_task("subghz tx 11AA22BB 433920000 100 1 0")
        assert result["success"] is False
        assert result["code"] == "safety_approval_required"
        assert manager._device.written == []

    def test_read_only_task_refused(self, audit):
        m = make_manager(audit, QuietDevice(), config=make_config(read_only=True))
        assert m.connect() is True
        try:
            # Read-only refuses every mutate, including a non-RF scan verb.
            result = m.start_task("storage copy /ext/a /ext/b")
        finally:
            m.disconnect()
        assert result["success"] is False
        assert result["code"] == "safety_read_only"
        assert m._device.written == []

    def test_safety_inactive_refuses_gated_task(self, manager):
        with patch("flipper_manager.is_safety_active", return_value=False):
            result = manager.start_task("storage format /ext")
        assert result["success"] is False
        assert result["code"] == "internal_error"
        assert result["message"] == "safety gate self-test failed"

    def test_unhealthy_audit_refuses_gated_task(self, tmp_path):
        from audit import AuditLog

        audit = AuditLog(str(tmp_path / "missing-dir" / "audit.log"))
        m = make_manager(audit, QuietDevice())
        assert m.connect() is True
        allowed = {
            "tier": "destroy",
            "frequency_hz": None,
            "frequency_known": True,
            "blocked_band": None,
            "override": None,
            "grant": "one_time",
            "approval": "one_time",
            "allowed": True,
            "refusal": None,
        }
        try:
            # One-time approval satisfied, so audit health is the only gate left.
            with patch.object(m, "_authorization", return_value=allowed):
                result = m.start_task("storage format /ext")
        finally:
            m.disconnect()
        assert result["success"] is False
        assert result["code"] == "internal_error"
        assert "audit log unavailable" in result["message"]

    def test_read_tier_task_audited_once_at_end(self, audit):
        # §14.7 makes read auditing optional; emitting both a start and an end
        # line would be the double-audit this fix removes.
        m = make_manager(audit, QuietDevice(responses=["frame\n>:"]))
        assert m.connect() is True
        try:
            task_id = m.start_task("subghz rx 433920000 0")["task_id"]
            assert wait_for(finished(m, task_id)) is True
        finally:
            m.disconnect()
        entries = [e for e in read_audit(audit) if e.get("task_id") == task_id]
        assert len(entries) == 1
        assert entries[0]["decision"] == "allowed"
        assert entries[0]["result"] in ("complete", "cancelled")

    def test_gated_task_audited_at_start_and_end(self, audit):
        m = make_manager(audit, QuietDevice(responses=["frame\n>:"]))
        assert m.connect() is True
        allowed = {
            "tier": "transmit",
            "frequency_hz": 433_920_000,
            "frequency_known": True,
            "blocked_band": None,
            "override": None,
            "grant": "one_time",
            "approval": "one_time",
            "allowed": True,
            "refusal": None,
        }
        try:
            with patch.object(m, "_authorization", return_value=allowed):
                task_id = m.start_task("subghz tx 11AA22BB 433920000 100 1 0")["task_id"]
                assert wait_for(finished(m, task_id)) is True
        finally:
            m.disconnect()
        entries = [e for e in read_audit(audit) if e.get("task_id") == task_id]
        assert len(entries) == 2
        assert entries[0]["result"] == "running"
        assert entries[-1]["result"] in ("complete", "cancelled")
        assert entries[0]["decision"] == "allowed"

    def test_refused_task_is_not_running(self, manager):
        manager.start_task("subghz tx 11AA22BB 433920000 100 1 0")
        assert manager.active_task_id() is None


class TestStopTaskRaces:
    """D5-21: stop uses timeout+flag; it never closes the port to interrupt."""

    def test_stop_keeps_connection_alive(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        stopped = manager.stop_task(task_id)
        assert stopped == {"success": True, "task_id": task_id, "status": "cancelled"}
        assert manager.is_connected() is True

    def test_stop_returns_internal_error_when_thread_will_not_exit(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        task = manager._task
        alive = type("Alive", (), {"is_alive": lambda self: True, "join": lambda self, timeout=None: None})()
        task.thread = alive
        with patch.object(manager, "connect") as connect:
            stopped = manager.stop_task(task_id)
        assert stopped["success"] is False
        assert stopped["code"] == "internal_error"
        connect.assert_not_called()
        # The port is not closed to force the thread out; the connection is
        # left as-is rather than torn down (D5-21).
        assert manager.is_connected() is True


class TestGatedStreaming:
    """D8-39: authorize the state transition, cap only standing grants."""

    def test_without_approval_refused_without_task_or_wire(self, manager):
        result = manager.start_task("rfid emulate em4100 1122334455")
        assert result["success"] is False
        assert result["code"] == "safety_approval_required"
        assert manager._task is None
        assert manager._device.written == []
        entries = read_audit(manager.audit)
        assert entries[-1]["decision"] == "refused"
        assert entries[-1]["phase"] == "start"

    def test_approved_stream_starts_and_audits_start(self, manager):
        result = manager.start_task(
            "rfid emulate em4100 1122334455",
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert result["status"] == "running"
        task_id = result["task_id"]
        # Manual mode is a human-approved one-time start: no cap.
        assert result["max_duration_s"] is None
        assert result["cap_source"] is None
        entries = [
            e for e in read_audit(manager.audit) if e.get("task_id") == task_id
        ]
        start = [e for e in entries if e["phase"] == "start"]
        assert len(start) == 1
        assert start[0]["decision"] == "allowed"
        assert start[0]["grant"] == "none"
        assert start[0]["approval"] == "one_time"
        manager.stop_task(task_id)

    def test_standing_default_applies_to_standing_start(self, audit):
        config = make_config(
            standing_tx=True,
            human_authorized=[
                {"range_hz": [433_000_000, 435_000_000], "authorized_by": "test"}
            ],
        )
        m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}), config=config)
        assert m.connect() is True
        try:
            result = m.start_task("subghz tx 11 433920000 100 1 0")
            assert result["max_duration_s"] == 300
            assert result["requested_max_duration_s"] is None
            assert result["cap_source"] == "standing"
            assert result["approval"] == "standing"
            m.stop_task(result["task_id"])
        finally:
            m.disconnect()

    def test_caller_duration_raises_standing_default(self, audit):
        config = make_config(
            standing_tx=True,
            human_authorized=[
                {"range_hz": [433_000_000, 435_000_000], "authorized_by": "test"}
            ],
        )
        m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}), config=config)
        assert m.connect() is True
        try:
            result = m.start_task(
                "subghz tx 11 433920000 100 1 0",
                max_duration_s=900,
            )
            assert result["max_duration_s"] == 900
            assert result["requested_max_duration_s"] == 900
            assert result["cap_source"] == "caller"
            m.stop_task(result["task_id"])
        finally:
            m.disconnect()

    def test_operator_ceiling_clamps_caller_duration(self, audit):
        config = make_config(gated_stream_max_s=60)
        m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}), config=config)
        assert m.connect() is True
        try:
            result = m.start_task(
                "rfid emulate em4100 1122334455",
                allow_transmit=True,
                confirm="TRANSMIT",
                max_duration_s=900,
            )
            assert result["max_duration_s"] == 60
            assert result["cap_source"] == "ceiling"
            m.stop_task(result["task_id"])
        finally:
            m.disconnect()

    def test_cap_expiry_sends_ctrl_c_and_audits_timeout(self, audit):
        m = make_manager(audit, QuietDevice(replies={"\x03": ">:"}))
        assert m.connect() is True
        try:
            task_id = m.start_task(
                "rfid emulate em4100 1122334455",
                allow_transmit=True,
                confirm="TRANSMIT",
                max_duration_s=0.15,
            )["task_id"]
            assert wait_for(finished(m, task_id)) is True
            status = m.task_status(task_id)
        finally:
            m.disconnect()
        assert status["status"] == "cancelled"
        assert status["ended_by"] == "timeout"
        assert b"\x03" in m._device.written
        entries = [e for e in read_audit(audit) if e.get("task_id") == task_id]
        assert any(
            e["phase"] == "end" and e["ended_by"] == "timeout" for e in entries
        )

    def test_ungated_stream_has_no_default_cap(self, manager):
        result = manager.start_task("subghz rx 433920000 0")
        assert result["max_duration_s"] is None
        manager.stop_task(result["task_id"])

    def test_read_only_refuses_gated_stream(self, audit):
        m = make_manager(audit, QuietDevice(), config=make_config(read_only=True))
        assert m.connect() is True
        try:
            result = m.start_task(
                "rfid emulate em4100 1122334455",
                allow_transmit=True,
                confirm="TRANSMIT",
            )
        finally:
            m.disconnect()
        assert result["code"] == "safety_read_only"
        assert m._device.written == []

    def test_blocked_band_stream_refused_even_with_approval(self, manager):
        result = manager.start_task(
            "subghz tx_carrier 406000000",
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert result["code"] == "safety_blocked_band"
        assert manager._device.written == []

    def test_read_tier_streaming_verbs_start_ungated(self, manager):
        for command in ("input dump", "onewire search"):
            result = manager.start_task(command)
            assert result["status"] == "running", (command, result)
            manager.stop_task(result["task_id"])

    def test_negative_duration_is_invalid_parameter(self, manager):
        result = manager.start_task("subghz rx 433920000", max_duration_s=-1)
        assert result["code"] == "invalid_parameter"
        assert manager._task is None


class TestFirstTerminalWins:
    def test_late_end_is_ignored(self):
        task = _Task("subghz rx 433920000 0")
        assert task.end("complete", "prompt") is True
        assert task.end("error", "stop_failed", error="late") is False
        status = task.status_dict()
        assert status["status"] == "complete"
        assert status["ended_by"] == "prompt"
        assert status["error"] is None


class FakeThread:
    def __init__(self, alive=True):
        self.alive = alive

    def is_alive(self):
        return self.alive

    def join(self, timeout=None):
        return None


class TestBusStuckGuard:
    def test_failed_stop_blocks_every_wire_writer(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        fake = FakeThread(alive=True)
        manager._task.thread = fake
        stopped = manager.stop_task(task_id)
        assert stopped["success"] is False
        assert stopped["bus_stuck"] is True

        writers = [
            lambda: manager.send_command("led bl 255"),
            lambda: manager.start_task("subghz rx 433920000 0"),
            lambda: manager.storage_write("/ext/f.txt", "hi"),
            lambda: manager.power_off(allow_transmit=True, confirm="TRANSMIT"),
            lambda: manager.reboot(
                mode="normal", allow_transmit=True, confirm="TRANSMIT"
            ),
        ]
        for call in writers:
            result = call()
            assert result.get("code") == "bus_stuck", result
            assert result.get("status") == "stop_failed", result

    def test_disconnect_clears_after_thread_is_dead(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        fake = FakeThread(alive=True)
        manager._task.thread = fake
        manager.stop_task(task_id)
        assert manager._bus_stuck is True
        fake.alive = False
        manager.disconnect()
        assert manager._bus_stuck is False


class TestRebootProof:
    @staticmethod
    def _device(readings, post_device_readings=None):
        values = list(readings)
        index = {"i": 0}

        def handler(text, data):
            if text == "uptime":
                i = index["i"]
                index["i"] += 1
                if i < len(values):
                    return values[i]
                return "Uptime: 1s\r\n>:"
            return ""

        return HandlerDevice(handler)

    def _reboot(self, audit, device, **kwargs):
        with patch("flipper_manager.os.path.exists", return_value=True), patch(
            "flipper_manager.time.sleep", return_value=None
        ):
            m = make_manager(audit, device)
            assert m.connect() is True
            try:
                result = m.reboot(
                    mode="normal", allow_transmit=True, confirm="TRANSMIT", **kwargs
                )
                return m, result
            finally:
                m.disconnect()

    def test_post_uptime_below_pre_proves_reset(self, audit):
        device = self._device(
            ["Uptime: 12h34m56s\r\n>:", "Uptime: 5s\r\n>:"]
        )
        m, result = self._reboot(audit, device)
        assert result["success"] is True
        assert result["transport_ok"] is True
        assert result["command_ok"] is True
        assert result["pre_uptime_s"] == 12 * 3600 + 34 * 60 + 56
        assert result["post_uptime_s"] == 5
        entry = read_audit(audit)[-1]
        assert entry["command"] == "power reboot"
        assert entry["result"] == "ok"
        assert entry["command_ok"] is True

    def test_post_uptime_not_below_pre_is_false(self, audit):
        device = self._device(["Uptime: 100s\r\n>:", "Uptime: 200s\r\n>:"])
        _, result = self._reboot(audit, device)
        assert result["command_ok"] is False
        assert read_audit(audit)[-1]["result"] == "failed"

    def test_unparseable_uptime_is_null(self, audit):
        device = self._device(["nonsense\r\n>:", "nonsense\r\n>:"])
        _, result = self._reboot(audit, device)
        assert result["command_ok"] is None
        assert read_audit(audit)[-1]["result"] == "unverified"

    def test_refuses_while_task_runs(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        try:
            result = manager.reboot(
                mode="normal", allow_transmit=True, confirm="TRANSMIT"
            )
        finally:
            manager.stop_task(task_id)
        assert result["code"] == "task_already_running"
        assert b"power reboot\r" not in manager._device.written

    def test_rediscovers_new_tty_acm_port(self, audit):
        device = self._device(["Uptime: 100s\r\n>:"])
        new_device = self._device(["Uptime: 5s\r\n>:"])
        with patch("flipper_manager.os.path.exists", return_value=True), patch(
            "flipper_manager.time.sleep", return_value=None
        ):
            m = make_manager(audit, device)
            assert m.connect() is True
            try:
                with patch.object(
                    m, "_discover", return_value=("/dev/ttyACM1", None)
                ), patch(
                    "flipper_manager.PyFlipperDevice", return_value=new_device
                ):
                    # This test patches discovery/device explicitly; allow the
                    # injected fake to be replaced like a real re-enumerated one.
                    m._device_injected = False
                    result = m.reboot(
                        mode="normal", allow_transmit=True, confirm="TRANSMIT"
                    )
                assert m.port == "/dev/ttyACM1"
                assert result["success"] is True
                assert result["command_ok"] is True
            finally:
                m.disconnect()

    def test_dfu_does_not_poll_cdc(self, audit):
        device = self._device(["Uptime: 100s\r\n>:"])
        m = make_manager(audit, device)
        assert m.connect() is True
        try:
            with patch("flipper_manager.os.path.exists", return_value=False), patch(
                "flipper_manager.time.sleep", return_value=None
            ):
                result = m.reboot(
                    mode="dfu", allow_transmit=True, confirm="TRANSMIT"
                )
        finally:
            m.disconnect()
        assert result["success"] is True
        assert result["accepted"] is True
        assert result["command_ok"] is None


class TestStorageWrite:
    @staticmethod
    def _device(post_size, *, write_reply="Just write your text data.\r\n"):
        state = {"file_stats": 0}

        def handler(text, data):
            if text == "storage stat /ext":
                return "Directory\r\n>:"
            if text == "storage stat /ext/f.txt":
                state["file_stats"] += 1
                size = 0 if state["file_stats"] == 1 else post_size
                return f"File, size: {size}\r\n>:"
            if text == "storage write /ext/f.txt":
                return write_reply
            if data == b"\x03":
                return ">:"
            return ""

        return HandlerDevice(handler)

    def test_banner_then_writes_content_then_etx(self, audit):
        dev = self._device(8)
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", "hi\nthere")
        finally:
            m.disconnect()
        assert result["success"] is True
        assert result["bytes_written"] == len("hi\nthere")
        assert result["transport_ok"] is True
        assert result["command_ok"] is True
        assert result["filler_sent"] is False
        assert b"hi\nthere" in dev.written
        assert dev.written[-2] == b"\x03"

    def test_prompt_first_aborts_without_payload(self, audit):
        dev = self._device(8, write_reply=">:")
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", "hi")
        finally:
            m.disconnect()
        assert result["success"] is False
        assert result["code"] == "storage_write_failed"
        assert b"hi" not in dev.written
        assert b"\x03" not in dev.written

    def test_neither_marker_sends_etx_and_reports_unverified(self, audit):
        dev = self._device(0, write_reply="")
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", "hi", timeout=0.05)
        finally:
            m.disconnect()
        assert result["success"] is True
        assert result["status"] == "unverified"
        assert result["command_ok"] is None
        assert b"hi" not in dev.written
        assert b"\x03" in dev.written

    def test_prompt_after_banner_aborts_without_payload(self, audit):
        dev = self._device(
            8, write_reply="Just write your text data.\r\nJust write your text data.\r\n>:"
        )
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", "hi")
        finally:
            m.disconnect()
        assert result["success"] is False
        assert result["code"] == "storage_write_failed"
        assert b"hi" not in dev.written

    def test_512_multiple_sends_filler_before_etx(self, audit):
        content = "x" * 512
        dev = self._device(513)
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", content)
        finally:
            m.disconnect()
        assert result["filler_sent"] is True
        assert result["command_ok"] is True
        assert dev.written[-4:-1] == [content.encode(), b"\r", b"\x03"]

    def test_empty_content_sends_filler_before_etx(self, audit):
        dev = self._device(1)
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/f.txt", "")
        finally:
            m.disconnect()
        assert result["filler_sent"] is True
        assert result["bytes_written"] == 0
        assert dev.written[-3:-1] == [b"\r", b"\x03"]

    def test_parent_not_found_refuses_before_write(self, audit):
        def handler(text, data):
            if text == "storage stat /ext/missing":
                return "Storage error: no such directory\r\n>:"
            return ">:"

        dev = HandlerDevice(handler)
        m = make_manager(audit, dev)
        assert m.connect() is True
        try:
            result = m.storage_write("/ext/missing/f.txt", "hi")
        finally:
            m.disconnect()
        assert result["success"] is False
        assert result["code"] == "not_found"
        assert all(b"storage write" not in w for w in dev.written)

    def test_not_connected(self, audit):
        m = make_manager(audit, QuietDevice())
        result = m.storage_write("/ext/f.txt", "hi")
        assert result["code"] == "not_connected"
        assert m._device.written == []

    def test_refused_while_task_running(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        result = manager.storage_write("/ext/f.txt", "hi")
        assert result["code"] == "task_already_running"
        assert result["task_id"] == task_id
        manager.stop_task(task_id)


class TestDurationAndRebootGates:
    @pytest.mark.parametrize("value", [float("inf"), float("nan"), 86_401])
    def test_non_finite_or_oversized_duration_refused(self, manager, value):
        result = manager.start_task("subghz rx 433920000", max_duration_s=value)
        assert result["code"] == "invalid_parameter"
        assert manager._task is None

    def test_reboot_honors_one_time_disabled(self, audit):
        config = make_config()
        config["safety"]["approval"]["one_time_allowed"] = False
        config["safety"]["approval"]["require_confirm_phrase"] = False
        m = make_manager(audit, QuietDevice(), config=config)
        assert m.connect() is True
        try:
            result = m.reboot(
                mode="normal", allow_transmit=True, confirm="TRANSMIT"
            )
        finally:
            m.disconnect()
        assert result["code"] == "safety_approval_required"
        assert b"power reboot\r" not in m._device.written


class TestFrozenOverrideAudit:
    def test_end_audit_uses_start_override_after_config_change(self, audit):
        override = {
            "range_hz": [399_900_000, 410_000_000],
            "reason": "original enclosure authorization",
            "acknowledged": True,
            "authorized_by": "jdoe",
        }
        m = make_manager(
            audit,
            QuietDevice(replies={"\x03": ">:"}),
            config=make_config(blocked_band_overrides=[override]),
        )
        assert m.connect() is True
        try:
            result = m.start_task(
                "subghz tx_carrier 406000000",
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            assert result["status"] == "running"
            task_id = result["task_id"]
            # A config edit mid-task must not rewrite the end audit's grant.
            m.config["safety"]["blocked_band_overrides"][0]["reason"] = "changed later"
            m.stop_task(task_id)
        finally:
            m.disconnect()
        entries = [
            e for e in read_audit(audit) if e.get("task_id") == task_id
        ]
        assert entries
        for entry in entries:
            assert entry["grant"] == "blocked_override"
            assert entry["override_reason"] == "original enclosure authorization"
        assert any(e["phase"] == "start" for e in entries)
        assert any(e["phase"] == "end" for e in entries)


def test_firmware_usage_ends_task_with_error(audit):
    m = make_manager(audit, QuietDevice(responses=["Usage: nfc <cmd>\n>:"]))
    assert m.connect() is True
    try:
        task_id = m.start_task("nfc")["task_id"]
        assert wait_for(finished(m, task_id)) is True
        status = m.task_status(task_id)
    finally:
        m.disconnect()
    assert status["status"] == "error"
    assert status["ended_by"] == "firmware_usage"
    assert status["command_ok"] is False
    assert status["firmware_error"].startswith("Usage:")


def test_rx_task_reports_tuned_frequency(audit):
    m = make_manager(
        audit,
        QuietDevice(responses=["Listening at frequency: 317999725\n>:" ]),
    )
    assert m.connect() is True
    try:
        task_id = m.start_task("subghz rx 318000000 0")["task_id"]
        assert wait_for(finished(m, task_id)) is True
        status = m.task_status(task_id)
    finally:
        m.disconnect()
    assert status["requested_hz"] == 318000000
    assert status["tuned_hz"] == 317999725
