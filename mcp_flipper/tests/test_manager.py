import copy
import json
import os
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import flipper_manager  # noqa: E402
from audit import AuditLog  # noqa: E402
from config import DEFAULT_CONFIG, REGIONAL_ISM  # noqa: E402
from device import FakeFlipperDevice  # noqa: E402
from flipper_manager import FlipperZeroManager, _timeout_for_command  # noqa: E402

PORT = "/dev/ttyACM0"
RAW_FIXTURES = Path(__file__).parent / "fixtures" / "raw"


def raw_fixture(name: str) -> str:
    return (RAW_FIXTURES / name).read_bytes().decode("utf-8")


class RecordingDevice(FakeFlipperDevice):
    """Fake transport answering each write with a scripted response+prompt.

    `replies` routes raw captured transcripts by command, so the parser path
    is exercised without relying on response ordering. Without it every write
    gets `_response`, which keeps the generic command tests simple.
    """

    def __init__(self, response: str = "OK\r\n>:", replies=None):
        super().__init__(responses=[], echo=False, replies=replies)
        self._response = response
        self.read_calls = 0

    def write(self, data):
        self.written.append(data)
        command = data.decode("utf-8", errors="replace").strip()
        self._responses.append(self.replies.get(command, self._response))

    def read(self, size, timeout):
        self.read_calls += 1
        return super().read(size, timeout)


def make_config(region="EU", **safety):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"]["region"] = region
    config["safety"]["allowed_tx_bands"] = [
        dict(b) for b in REGIONAL_ISM[region]
    ]
    config["safety"].update(safety)
    return config


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.log"))


def make_manager(audit, device=None, config=None, port=PORT):
    dev = device if device is not None else RecordingDevice()
    return FlipperZeroManager(port=port, config=config, device=dev, audit=audit)


@pytest.fixture
def manager(audit):
    with patch("flipper_manager.os.path.exists", return_value=True):
        m = make_manager(audit)
        assert m.connect() is True
        yield m
        m.disconnect()


def read_audit(audit):
    if not os.path.exists(audit.path):
        return []
    with open(audit.path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class TestTimeoutForCommand:
    def test_known_prefixes(self):
        assert _timeout_for_command("led bl 255") == 2
        assert _timeout_for_command("led") == 2
        assert _timeout_for_command("gpio set D5 HIGH") == 2
        assert _timeout_for_command("device_info info") == 2
        assert _timeout_for_command("ps") == 2
        assert _timeout_for_command("storage read /ext/file") == 10
        assert _timeout_for_command("nfc detect") == 15
        assert _timeout_for_command("rfid read") == 15
        assert _timeout_for_command("subghz rx") == 30
        assert _timeout_for_command("ir rx") == 30
        assert _timeout_for_command("ir tx") == 5

    def test_per_command_beats_verb_bucket(self):
        # `subghz rx raw` streams longer than a plain `subghz rx` capture.
        assert _timeout_for_command("subghz rx raw 433920000") == 60
        assert _timeout_for_command("subghz rx 433920000") == 30
        assert _timeout_for_command("ir universal tv power") == 15
        assert _timeout_for_command("ir universal list tv") == 10
        assert _timeout_for_command("rfid raw read ask dump") == 60

    def test_longest_prefix_wins(self):
        assert _timeout_for_command("storage md5 /ext/a") == 30
        assert _timeout_for_command("storage read chunks /ext/a 32") == 30
        assert _timeout_for_command("storage extract /ext/a.tar /ext/x") == 60
        assert _timeout_for_command("storage list /ext") == 10

    def test_token_boundary_no_substring_match(self):
        # A longer verb must not inherit a shorter prefix's timeout; only the
        # `storage` container fallback applies.
        assert _timeout_for_command("storage reading /ext/a") == 10

    def test_case_and_whitespace_insensitive(self):
        assert _timeout_for_command("  SUBGHZ   RX RAW 433920000 ") == 60

    def test_unknown_prefix(self):
        assert _timeout_for_command("foobar baz") == 5

    def test_empty_command(self):
        assert _timeout_for_command("") == 5


class TestConnect:
    def test_connect_success_starts_reader(self, audit):
        dev = RecordingDevice()
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            assert m.is_connected() is False
            assert m.connect() is True
            assert m.is_connected() is True
            assert m._reader_thread is not None and m._reader_thread.is_alive()
            m.disconnect()
            assert m.is_connected() is False

    def test_connect_no_device(self, audit):
        with patch("flipper_manager.os.path.exists", return_value=False):
            m = make_manager(audit, port="/dev/nonexistent")
            assert m.connect() is False
        assert m.is_connected() is False

    def test_disconnect_joins_reader(self, audit):
        dev = RecordingDevice()
        m = make_manager(audit, dev)
        with patch("flipper_manager.os.path.exists", return_value=True):
            m.connect()
        thread = m._reader_thread
        m.disconnect()
        assert not thread.is_alive()
        assert dev.is_open() is False


class TestSendCommand:
    def test_send_success(self, manager):
        result = manager.send_command("led bl 255")
        assert result["success"] is True
        assert result["response"] == "OK"
        assert result["sent"] is True
        assert result["transport_ok"] is True
        assert result["command_ok"] is None
        assert manager._device.written[-1] == b"led bl 255\r"

    def test_not_connected_envelope(self, audit):
        m = make_manager(audit)
        result = m.send_command("led bl 255")
        assert result["success"] is False
        assert result["code"] == "not_connected"
        assert result["status"] == "not_connected"
        assert m._device.written == []

    def test_multiline_response(self, audit):
        dev = RecordingDevice(response="line1\r\nline2\r\n>:")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                result = m.send_command("device_info info")
            finally:
                m.disconnect()
        assert result["response"] == "line1\r\nline2"

    def test_timeout_returns_partial(self, audit):
        dev = RecordingDevice(response="no-prompt-here")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                with patch("flipper_manager._timeout_for_command", return_value=0.1):
                    result = m.send_command("led bl 255")
            finally:
                m.disconnect()
        assert result["success"] is False
        assert result["code"] == "timeout"


class TestExecuteCommands:
    def test_batch_success(self, manager):
        results = manager.execute_commands(["led bl 255", "led bl 0"])
        assert len(results) == 2
        assert results[0]["command"] == "led bl 255"
        assert results[0]["success"] is True
        assert results[1]["command"] == "led bl 0"

    def test_batch_skips_empty(self, manager):
        results = manager.execute_commands(["led bl 255", "", "led bl 0"])
        assert len(results) == 2

    def test_batch_stops_on_not_connected(self, audit):
        m = make_manager(audit)
        results = m.execute_commands(["led bl 255", "led bl 0"])
        assert len(results) == 1
        assert results[0]["code"] == "not_connected"


class TestDeviceInfo:
    def _device(self) -> RecordingDevice:
        return RecordingDevice(
            replies={
                "info device": raw_fixture("device_info__captured.txt"),
                "info power": raw_fixture("power_info__captured.txt"),
                "storage info /ext": raw_fixture("storage_info__captured.txt"),
            }
        )

    def test_parses_captured_transcripts_end_to_end(self, audit):
        dev = self._device()
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                info = m.device_info()
            finally:
                m.disconnect()
        assert info["name"] == "TestDevice"
        assert info["firmware_version"] == "1.3.4"
        assert info["radio_stack_version"] == "1.20.0"
        assert info["battery_level_pct"] == 3
        assert info["battery_charging"] is True
        assert info["storage_total_bytes"] == 15556096 * 1024
        assert info["storage_free_bytes"] == 15501312 * 1024

    def test_missing_fields_degrade_without_crashing(self, audit):
        # Prompt-only replies: commands succeed, parsers find no fields.
        dev = RecordingDevice(response="\r\n>:")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                info = m.device_info()
            finally:
                m.disconnect()
        assert info["firmware_version"] == "unknown"
        assert info["radio_stack_version"] == "unknown"
        assert info["battery_level_pct"] == 0
        assert info["battery_charging"] is False
        assert info["storage_total_bytes"] == 0

    def test_not_connected(self, audit):
        m = make_manager(audit)
        assert m.device_info()["code"] == "not_connected"

    def test_ttl_cache_avoids_second_read(self, audit):
        dev = self._device()
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                info = m.device_info()
                assert info["battery_level_pct"] == 3
                writes = len(dev.written)
                assert writes == 3
                m.device_info()
                assert len(dev.written) == writes
                m.device_info(refresh=True)
                assert len(dev.written) == writes + 3
            finally:
                m.disconnect()

    def test_refused_during_scan(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        try:
            info = manager.device_info(refresh=True)
        finally:
            manager.stop_task(task_id)
        assert info["code"] == "task_already_running"
        assert info["task_id"] == task_id
        assert "scan_stop" in info["message"]


class TestCommandDuringScan:
    def test_send_command_refused_with_active_task(self, manager):
        task_id = manager.start_task("subghz rx 433920000 0")["task_id"]
        try:
            result = manager.send_command("led bl 255")
        finally:
            manager.stop_task(task_id)
        assert result["success"] is False
        assert result["code"] == "task_already_running"
        assert result["task_id"] == task_id
        assert "scan_stop" in result["message"]
        assert result["retry_after_ms"] == 500
        # The refused command must never touch the wire.
        assert b"led bl 255\r" not in manager._device.written


class TestHealthProbe:
    def test_cached_flag_is_cheap(self, manager):
        manager._device.written.clear()
        assert manager.is_connected() is True
        # Cached reads do no wire I/O.
        assert manager._device.written == []

    def test_probe_failure_flips_flag(self, audit):
        dev = RecordingDevice()
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            m.connect()
            try:
                dev._response = ""
                assert m.is_connected(probe=True) is False
                assert m.is_connected() is False
            finally:
                m.disconnect()

    def test_probe_success_keeps_flag(self, manager):
        assert manager.is_connected(probe=True) is True
        assert manager.is_connected() is True


class TestAudit:
    def test_allowed_gated_writes_allowed_line(self, audit):
        config = make_config(region="EU")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.send_command(
                    "subghz tx 11AA22BB 433920000 100 1 0",
                    allow_transmit=True,
                    confirm="TRANSMIT",
                )
            finally:
                m.disconnect()
        assert result["success"] is True
        entries = read_audit(audit)
        assert entries[-1]["decision"] == "allowed"
        assert entries[-1]["tier"] == "transmit"
        assert entries[-1]["result"] == "ok"
        assert entries[-1]["grant"] == "ism_default"
        assert entries[-1]["approval"] == "one_time"

    def test_ism_default_grant_names_band(self, audit):
        config = make_config(region="US")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                m.send_command("subghz tx 11AA22BB 315000000 100 1 0", allow_transmit=True, confirm="TRANSMIT")
            finally:
                m.disconnect()
        assert read_audit(audit)[-1]["grant"] == "ism_default"

    def test_blocked_override_audit_names_reason_authorizer_band(self, audit):
        config = make_config(
            blocked_band_overrides=[
                {
                    "band": "399.9-410 MHz",
                    "range_hz": [399_900_000, 410_000_000],
                    "reason": "shielded RF test enclosure",
                    "acknowledged": True,
                    "authorized_by": "jdoe",
                }
            ]
        )
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.send_command(
                    "subghz tx 11AA22BB 406000000 100 1 0",
                    allow_transmit=True,
                    confirm="TRANSMIT",
                )
            finally:
                m.disconnect()
        assert result["success"] is True
        entry = read_audit(audit)[-1]
        assert entry["grant"] == "blocked_override"
        assert entry["override_reason"] == "shielded RF test enclosure"
        assert entry["authorized_by"] == "jdoe"
        assert "EPIRB" in entry["band"]
        assert entry["frequency_hz"] == 406_000_000

    def test_non_override_grant_has_no_override_fields(self, audit):
        config = make_config(region="US")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                m.send_command("subghz tx 11 315000000 100 1 0", allow_transmit=True, confirm="TRANSMIT")
            finally:
                m.disconnect()
        entry = read_audit(audit)[-1]
        assert "override_reason" not in entry
        assert "authorized_by" not in entry

    def test_refused_writes_refused_line(self, manager):
        result = manager.send_command("storage format /ext")
        assert result["success"] is False
        entries = read_audit(manager.audit)
        assert entries[-1]["decision"] == "refused"
        assert entries[-1]["result"] == "refused"
        assert entries[-1]["tier"] == "destroy"
        assert manager._device.written == []

    def test_refusal_envelope_is_check_command_shape(self, manager):
        result = manager.send_command("subghz tx 11AA22BB 433920000 100 1 0")
        assert result["success"] is False
        assert result["status"] == "approval_required"
        assert result["code"] == "safety_approval_required"
        assert "how_to_approve" in result

    def test_audit_unhealthy_refuses_gated(self, tmp_path):
        audit = AuditLog(str(tmp_path / "missing-dir" / "audit.log"))
        config = make_config(read_only=False)
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.send_command("storage format /ext", allow_transmit=True, confirm="TRANSMIT")
            finally:
                m.disconnect()
        assert result["success"] is False
        assert result["code"] == "internal_error"
        assert "audit log unavailable" in result["message"]
        assert m._device.written == []

    def test_audit_unhealthy_allows_reads(self, tmp_path):
        audit = AuditLog(str(tmp_path / "missing-dir" / "audit.log"))
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit)
            m.connect()
            try:
                assert m.send_command("led bl 255")["success"] is True
            finally:
                m.disconnect()


class TestSafetyGate:
    def test_transmit_refused_never_touches_wire(self, manager):
        result = manager.send_command("subghz tx 11AA22BB 433920000 100 1 0")
        assert result["success"] is False
        assert result["code"] == "safety_approval_required"
        assert manager._device.written == []

    def test_transmit_allowed_with_flag_reaches_wire(self, audit):
        # 315 MHz is the US default ISM allowlist, so one-time approval is
        # the only remaining gate.
        config = make_config(region="US")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.send_command(
                    "subghz tx 11AA22BB 315000000 100 1 0",
                    allow_transmit=True,
                    confirm="TRANSMIT",
                )
            finally:
                m.disconnect()
        assert result["success"] is True
        assert result["sent"] is True
        assert m._device.written[-1] == b"subghz tx 11AA22BB 315000000 100 1 0\r"

    def test_human_authorized_band_permits(self, audit):
        config = make_config(
            human_authorized=[
                {"range_hz": [460_000_000, 470_000_000], "authorized_by": "test"}
            ]
        )
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.send_command(
                    "subghz tx 11AA22BB 465000000 100 1 0",
                    allow_transmit=True,
                    confirm="TRANSMIT",
                )
            finally:
                m.disconnect()
        assert result["success"] is True
        assert read_audit(audit)[-1]["grant"] == "human_authorized"

    def test_blocked_band_refused_even_with_flag(self, manager):
        result = manager.send_command(
            "subghz tx 11AA22BB 330000000 100 1 0",
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert result["success"] is False
        assert result["code"] == "safety_blocked_band"
        assert manager._device.written == []

    def test_injection_refused_in_batch(self, manager):
        results = manager.execute_commands(["led bl 255", "power off; rm -rf /"])
        assert results[0]["success"] is True
        assert results[1]["success"] is False
        assert results[1]["code"] == "safety_refused_input"

    def test_safety_inactive_refuses_gated(self, manager):
        with patch("flipper_manager.is_safety_active", return_value=False):
            result = manager.send_command("storage format /ext", confirm="TRANSMIT")
            assert result["success"] is False
            assert result["code"] == "internal_error"
            allowed = manager.send_command("led bl 255")
        assert allowed["success"] is True
        assert manager._device.written[-1] == b"led bl 255\r"


class TestReboot:
    def test_invalid_mode(self, manager):
        result = manager.reboot(mode="bogus")
        assert result["success"] is False
        assert result["code"] == "invalid_mode"

    def test_requires_confirm(self, manager):
        result = manager.reboot(mode="normal")
        assert result["success"] is False
        assert result["code"] == "safety_approval_required"
        assert b"power reboot\r" not in manager._device.written

    def test_reboot_normal(self, audit):
        dev = RecordingDevice()
        with patch("flipper_manager.os.path.exists", return_value=True), patch(
            "flipper_manager.time.sleep", return_value=None
        ):
            m = make_manager(audit, dev)
            m.connect()
            result = m.reboot(mode="normal", allow_transmit=True, confirm="TRANSMIT")
        assert result["success"] is True
        assert b"power reboot\r" in dev.written
        assert read_audit(audit)[-1]["decision"] == "allowed"

    def test_reboot_not_connected(self, audit):
        m = make_manager(audit)
        result = m.reboot(mode="normal", allow_transmit=True, confirm="TRANSMIT")
        assert result["success"] is False
        assert result["code"] == "not_connected"


class TestRebootReadOnly:
    def test_read_only_refuses_reboot(self, audit):
        config = make_config(read_only=True)
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                result = m.reboot(mode="normal", allow_transmit=True, confirm="TRANSMIT")
            finally:
                m.disconnect()
        assert result["success"] is False
        assert result["code"] == "safety_read_only"
        assert result["status"] == "read_only_mode"
        assert b"power reboot\r" not in m._device.written


class TestReconnect:
    def test_reconnect_from_disconnected(self, audit):
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit)
            assert m.reconnect() == {"success": True}
            assert m.is_connected() is True
            m.disconnect()

    def test_reconnect_from_connected(self, manager):
        assert manager.reconnect() == {"success": True}
        assert manager.is_connected() is True


class TestDiscovery:
    def _port(self, device, vid, pid):
        port = type("Port", (), {})()
        port.device = device
        port.vid = vid
        port.pid = pid
        return port

    def test_single_match_used(self, audit):
        ports = [self._port("/dev/ttyACM1", 0x0483, 0x5740)]
        with patch("flipper_manager.serial.tools.list_ports.comports", return_value=ports), patch(
            "flipper_manager.os.path.exists", return_value=True
        ), patch("flipper_manager.PyFlipperDevice") as fake:
            fake.return_value.connect.return_value = True
            m = FlipperZeroManager(port="auto", config=make_config(), audit=audit)
        assert m.port == "/dev/ttyACM1"
        assert m._device is fake.return_value
        assert fake.call_args_list[-1].args == ("/dev/ttyACM1",)

    def test_zero_matches_stays_disconnected(self, audit):
        with patch("flipper_manager.serial.tools.list_ports.comports", return_value=[]):
            m = FlipperZeroManager(port="auto", config=make_config(), audit=audit)
        assert m.port == "auto"
        assert m.is_connected() is False

    def test_two_matches_raises_naming_candidates(self, audit):
        ports = [
            self._port("/dev/ttyACM1", 0x0483, 0x5740),
            self._port("/dev/ttyACM2", 0x0483, 0x5740),
        ]
        with patch("flipper_manager.serial.tools.list_ports.comports", return_value=ports):
            with pytest.raises(ValueError) as exc:
                FlipperZeroManager(port="auto", config=make_config(), audit=audit)
        assert "/dev/ttyACM1" in str(exc.value)
        assert "/dev/ttyACM2" in str(exc.value)


class TestBatchGate:
    def test_two_gated_in_manual_refused_without_writes(self, audit):
        config = make_config(
            region="US",
            approval={"mode": "manual", "one_time_allowed": True, "require_confirm_phrase": True},
        )
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, config=config)
            m.connect()
            try:
                results = m.execute_commands(
                    [
                        "subghz tx 11AA22BB 315000000 100 1 0",
                        "storage format /ext",
                    ],
                    allow_transmit=True,
                    confirm="TRANSMIT",
                )
            finally:
                m.disconnect()
        assert len(results) == 1
        assert results[0]["success"] is False
        assert results[0]["code"] == "safety_approval_required"
        assert results[0]["status"] == "approval_required"
        assert m._device.written == []
        assert read_audit(audit)[-1]["reason"] == "batch_gate"


class TestFirmwareUsage:
    def test_usage_response_sets_command_ok_false(self, audit):
        dev = RecordingDevice(response="Usage: subghz <cmd>\r\nCmd list:\r\n>:")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            assert m.connect() is True
            try:
                result = m.send_command("subghz rx_carrier 318000000")
            finally:
                m.disconnect()
        assert result["success"] is False
        assert result["transport_ok"] is True
        assert result["command_ok"] is False
        assert "Usage:" in result["firmware_error"]


class TestDeviceInfoFailures:
    def test_disconnected_info_does_not_return_placeholders(self, audit):
        m = make_manager(audit)
        info = m.device_info()
        assert info["success"] is False
        assert info["code"] == "not_connected"

    def test_info_cli_failure_is_propagated(self, audit):
        m = make_manager(audit)
        m._connected = True
        m.send_command = lambda command: {
            "success": False,
            "code": "device_unresponsive",
            "message": "no reply",
        }
        info = m.device_info()
        assert info["success"] is False
        assert info["code"] == "device_unresponsive"


class TestExecuteCommandsUsage:
    def test_inner_and_outer_results_are_failures(self, audit):
        dev = RecordingDevice(response="Usage: nfc <cmd>\r\nCmd list:\r\n>:")
        with patch("flipper_manager.os.path.exists", return_value=True):
            m = make_manager(audit, dev)
            assert m.connect() is True
            try:
                entries = m.execute_commands(["nfc"])
            finally:
                m.disconnect()
        assert entries[0]["success"] is False
        assert entries[0]["command_ok"] is False
        assert entries[0]["firmware_error"].startswith("Usage:")
