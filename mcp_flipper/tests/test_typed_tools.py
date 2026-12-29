"""Typed tools (D7-34): field validation, command shape, and tier routing.

C6: every tool's built command classifies to the tier the tool is filed under.
The fake manager records the built string, so these tests never touch hardware.
"""

import json
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from safety import classify  # noqa: E402
from tools.typed import build_tools  # noqa: E402


class FakeManager:
    def __init__(self):
        self.connected = True
        self.calls = []
        self.storage = None
        self.active_task = None
        self.device_info_result = {"system_debug": 1}
        self.authorize_result = None
        self.info_calls = 0
        self.gpio_prompt = False

    def is_connected(self, probe=False):
        return self.connected

    def active_task_id(self):
        return self.active_task

    def authorize(self, command, allow_transmit=False, confirm=None):
        self.calls.append(("authorize", command, allow_transmit, confirm))
        if self.authorize_result is not None:
            return self.authorize_result
        return {"allowed": True, "tier": "read", "effect": "observe", "refusal": None}

    def device_info(self, refresh=False):
        self.info_calls += 1
        return dict(self.device_info_result)

    def execute_commands(self, commands, allow_transmit=False, confirm=None):
        command = commands[0]
        self.calls.append(("bounded", command, allow_transmit, confirm))
        if self.gpio_prompt and command.startswith("gpio"):
            return [
                {
                    "command": command,
                    "success": True,
                    "response": "Pin is debug. Override? (y/n)",
                }
            ]
        return [{"command": command, "success": True, "response": "OK"}]

    def start_task(
        self, command, *, allow_transmit=False, confirm=None, max_duration_s=None
    ):
        self.calls.append(
            ("stream", command, allow_transmit, confirm, max_duration_s)
        )
        return {
            "task_id": "task_test0001",
            "status": "running",
            "max_duration_s": max_duration_s,
        }

    def task_status(self, task_id):
        self.calls.append(("task_status", task_id))
        return {
            "success": True,
            "task_id": task_id,
            "status": "complete",
            "ended_by": "prompt",
            "data": ["RSSI: -86.5dbm", "RSSI: -82.0dbm", "Freq: 433919830"],
            "tuned_hz": 433919830,
            "rssi_samples_db": [-86.5, -82.0],
            "rssi_min_db": -86.5,
            "rssi_max_db": -82.0,
            "rssi_mean_db": -84.25,
            "command_ok": True,
        }

    def stop_task(self, task_id):
        self.calls.append(("stop_task", task_id))
        return {"success": True, "task_id": task_id, "status": "cancelled"}

    def storage_write(self, path, content):
        self.calls.append(("storage_write", path, content))
        self.storage = (path, content)
        return {"success": True, "path": path, "bytes_written": len(content)}

    def power_off(self, allow_transmit=False, confirm=None):
        self.calls.append(("power_off", "power off", allow_transmit, confirm))
        return {"success": True, "powered_off": True}


@pytest.fixture
def deps():
    manager = FakeManager()
    return SimpleNamespace(manager=manager, config={}), manager


def tools(deps):
    return {name: fn for fn, name, _ in build_tools(deps)}


def payload(result):
    return json.loads(result.content[0].text)


def built_command(manager):
    assert manager.calls, "no command reached the manager"
    return manager.calls[-1][1]


class TestBuiltCommandTiers:
    @pytest.mark.parametrize(
        "name, kwargs, tier",
        [
            ("subghz_tx", {"key": "00", "frequency": 433920000}, "transmit"),
            ("subghz_tx_from_file", {"path": "/ext/x.sub"}, "transmit"),
            ("subghz_rx", {"frequency": 433920000}, "read"),
            ("subghz_rx_raw", {"frequency": 433920000}, "read"),
            ("subghz_decode_raw", {"path": "/ext/x.raw"}, "read"),
            ("subghz_rx_carrier", {"frequency": 433920000}, "read"),
            ("subghz_tx_carrier", {"frequency": 433920000}, "transmit"),
            ("ir_tx", {"protocol": "nec", "address": "0x01", "command": "0x02"}, "transmit"),
            ("ir_rx", {}, "read"),
            ("ir_decode", {"input_path": "/ext/a", "output_path": "/ext/b"}, "mutate"),
            ("ir_universal_list", {"remote": "tv"}, "read"),
            ("ir_universal_send", {"remote": "tv", "button": "power"}, "transmit"),
            ("rfid_read", {}, "read"),
            ("rfid_emulate", {"key_type": "em4100", "key_data": "1122334455"}, "spoof"),
            ("rfid_write", {"key_type": "em4100", "key_data": "1122334455"}, "mutate"),
            ("ikey_read", {}, "read"),
            ("ikey_emulate", {"key_type": "dallas", "key_data": "11"}, "spoof"),
            ("ikey_write", {"key_type": "dallas", "key_data": "11"}, "spoof"),
            ("rfid_raw_analyze", {"path": "/ext/x"}, "read"),
            ("rfid_raw_read", {"key_type": "ask", "path": "/ext/x"}, "mutate"),
            ("rfid_raw_emulate", {"path": "/ext/x"}, "spoof"),
            ("nfc_field", {}, "transmit"),
            ("storage_list", {"path": "/ext"}, "read"),
            ("storage_read", {"path": "/ext/f.txt"}, "read"),
            ("storage_stat", {"path": "/ext/f.txt"}, "read"),
            ("storage_md5", {"path": "/ext/f.txt"}, "read"),
            ("storage_mkdir", {"path": "/ext/d"}, "mutate"),
            ("storage_remove", {"path": "/ext/f.txt"}, "destroy"),
            ("storage_rename", {"source": "/ext/a", "destination": "/ext/b"}, "mutate"),
            ("storage_copy", {"source": "/ext/a", "destination": "/ext/b"}, "mutate"),
            ("storage_write", {"path": "/ext/f.txt", "content": "hi"}, "mutate"),
            ("led", {"channel": "bl", "value": 255}, "mutate"),
            ("vibro", {"on": True}, "mutate"),
            ("power_5v", {"on": True}, "mutate"),
            ("power_3v3", {"on": False}, "mutate"),
            ("gpio_mode", {"pin": "PA7", "output": True}, "mutate"),
            ("gpio_set", {"pin": "PA7", "value": True}, "mutate"),
            ("gpio_read", {"pin": "PA7"}, "read"),
            ("input_send", {"key": "ok", "event": "short"}, "mutate"),
            ("sysctl_debug", {"on": True}, "mutate"),
            ("power_off", {}, "destroy"),
            ("log", {"level": "info"}, "read"),
            ("input_dump", {}, "read"),
            ("top", {}, "read"),
            ("top", {"snapshot": True}, "read"),
            ("onewire_search", {}, "read"),
            ("i2c", {}, "mutate"),
            ("loader_info", {}, "mutate"),
            ("loader_list", {}, "mutate"),
            ("loader_open", {"app": "Clock"}, "mutate"),
            ("loader_close", {}, "mutate"),
        ],
    )
    def test_tool_builds_its_declared_tier(self, deps, name, kwargs, tier):
        deps_obj, manager = deps
        result = tools(deps_obj)[name](**kwargs)
        assert result.is_error is not True, payload(result)
        if name == "storage_write":
            # Interactive: the payload is written mid-session, not in the
            # command string, so reconstruct the command for classification.
            kind, path, _content = manager.calls[-1]
            assert kind == "storage_write"
            assert classify(f"storage write {path}") == tier
            return
        assert classify(built_command(manager)) == tier


class TestValidation:
    def test_bad_hex_key_refused_without_wire_traffic(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["subghz_tx"](key="zz", frequency=433920000)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []

    def test_bad_frequency_refused(self, deps):
        deps_obj, manager = deps
        for value in (0, -1, 1_000_000_001):
            result = tools(deps_obj)["subghz_rx"](frequency=value)
            assert result.is_error is True
            assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []

    @pytest.mark.parametrize("path", ["ext/x", "/ext/a\nb", "/ext/a\x00", "/int\\x"])
    def test_bad_path_refused(self, deps, path):
        deps_obj, manager = deps
        result = tools(deps_obj)["storage_read"](path=path)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []

    @pytest.mark.parametrize("content", ["a\x00b", "a\x03b", "a\x08b"])
    def test_control_content_refused(self, deps, content):
        deps_obj, manager = deps
        result = tools(deps_obj)["storage_write"](path="/ext/f.txt", content=content)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []

    def test_newlines_and_tabs_allowed(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["storage_write"](
            path="/ext/f.txt", content="line1\nline2\tend"
        )
        assert result.is_error is not True
        assert manager.storage == ("/ext/f.txt", "line1\nline2\tend")

    def test_led_range(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["led"](channel="r", value=256)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []


class TestStreamingParams:
    def test_approval_and_duration_forwarded(self, deps):
        deps_obj, manager = deps
        tools(deps_obj)["rfid_emulate"](
            key_type="em4100",
            key_data="1122334455",
            allow_transmit=True,
            confirm="TRANSMIT",
            max_duration_s=600,
        )
        kind, command, allow, confirm, duration = manager.calls[-1]
        assert kind == "stream"
        assert command == "rfid emulate EM4100 1122334455"
        assert allow is True
        assert confirm == "TRANSMIT"
        assert duration == 600

    def test_stream_returns_task_id(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["subghz_rx"](frequency=433920000)
        assert payload(result)["task_id"] == "task_test0001"


class TestNotConnected:
    def test_bounded_tool_reports_not_connected(self, deps):
        deps_obj, manager = deps
        manager.connected = False
        result = tools(deps_obj)["led"](channel="r", value=1)
        assert result.is_error is True
        assert payload(result)["code"] == "not_connected"
        assert manager.calls == []

    def test_streaming_tool_reports_not_connected(self, deps):
        deps_obj, manager = deps
        manager.connected = False
        result = tools(deps_obj)["rfid_read"]()
        assert result.is_error is True
        assert payload(result)["code"] == "not_connected"
        assert manager.calls == []


class TestGatedTypedToolsForwardApproval:
    @pytest.mark.parametrize(
        "name, kwargs, command",
        [
            ("storage_remove", {"path": "/ext/x"}, "storage remove /ext/x"),
            ("loader_open", {"app": "Bad-USB"}, "loader open Bad-USB"),
        ],
    )
    def test_forwards_allow_and_confirm(self, deps, name, kwargs, command):
        deps_obj, manager = deps
        tools(deps_obj)[name](
            **kwargs, allow_transmit=True, confirm="TRANSMIT"
        )
        kind, built, allow, confirm = manager.calls[-1]
        assert kind == "bounded"
        assert built == command
        assert allow is True
        assert confirm == "TRANSMIT"


class TestInjectionGuards:
    @pytest.mark.parametrize(
        "name, kwargs",
        [
            ("subghz_tx", {"key": "00", "frequency": 433920000, "te": 1.5}),
            ("ir_tx", {"protocol": "nec extra", "address": "1", "command": "2"}),
            ("ir_tx", {"protocol": "raw", "address": "1", "command": "2"}),
            ("rfid_emulate", {"key_type": "em4100", "key_data": "11 22"}),
            ("loader_open", {"app": "Clock\x03"}),
            ("storage_write", {"path": "/ext/../int/x", "content": "hi"}),
            ("storage_write", {"path": "//int/x", "content": "hi"}),
        ],
    )
    def test_malicious_fields_refused(self, deps, name, kwargs):
        deps_obj, manager = deps
        result = tools(deps_obj)[name](**kwargs)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []


class TestLogNames:
    def test_builds_named_level(self, deps):
        deps_obj, manager = deps
        tools(deps_obj)["log"](level="debug")
        assert manager.calls[-1][1] == "log debug"


class TestStorageWriteSize:
    def test_oversized_content_refused(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["storage_write"](
            path="/ext/big.txt", content="x" * (1024 * 1024 + 1)
        )
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []


class TestNfcFieldPreflight:
    @pytest.mark.parametrize(
        "info",
        [
            {"system_debug": 0},
            {"system_debug": None},
            {},
        ],
    )
    def test_debug_off_or_missing_refused(self, deps, info):
        deps_obj, manager = deps
        manager.device_info_result = info
        result = tools(deps_obj)["nfc_field"]()
        assert result.is_error is True
        assert "sysctl_debug" in payload(result)["message"]
        assert all(call[0] != "stream" for call in manager.calls)

    def test_debug_on_allows_stream(self, deps):
        deps_obj, manager = deps
        manager.device_info_result = {"system_debug": 1}
        result = tools(deps_obj)["nfc_field"]()
        assert result.is_error is not True
        assert manager.calls[-1][0] == "stream"

    def test_active_task_checked_first_and_names_nfc_field(self, deps):
        deps_obj, manager = deps
        manager.active_task = "task_abc12345"
        manager.device_info_result = {"system_debug": 1}
        result = tools(deps_obj)["nfc_field"]()
        assert result.is_error is True
        assert "nfc field" in payload(result)["message"]
        assert manager.info_calls == 0


class TestSysctlDebug:
    def test_successful_call_invalidates_info_cache(self, deps):
        deps_obj, manager = deps
        manager._info_cache = {"system_debug": 0}
        result = tools(deps_obj)["sysctl_debug"](on=True)
        assert result.is_error is not True
        assert manager._info_cache is None

    def test_failed_call_does_not_invalidate(self, deps):
        deps_obj, manager = deps
        manager._info_cache = {"system_debug": 0}
        manager.connected = False
        result = tools(deps_obj)["sysctl_debug"](on=True)
        assert result.is_error is True
        assert manager._info_cache == {"system_debug": 0}


class TestGpioPins:
    @pytest.mark.parametrize(
        "name, kwargs, expected",
        [
            ("gpio_mode", {"pin": "pa7", "output": True}, "gpio mode PA7 1"),
            ("gpio_set", {"pin": "pb2", "value": False}, "gpio set PB2 0"),
            ("gpio_read", {"pin": "pc3"}, "gpio read PC3"),
        ],
    )
    def test_uppercases_pin(self, deps, name, kwargs, expected):
        deps_obj, manager = deps
        result = tools(deps_obj)[name](**kwargs)
        assert result.is_error is not True
        assert built_command(manager) == expected

    @pytest.mark.parametrize("pin", ["P7", "PA007", "7A", "P1", "PAA", "PA-1"])
    def test_bad_shape_refused(self, deps, pin):
        deps_obj, manager = deps
        result = tools(deps_obj)["gpio_mode"](pin=pin, output=True)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert manager.calls == []


class TestGpioPrompt:
    def test_y_n_prompt_answered_n_and_drained(self, deps):
        deps_obj, manager = deps
        manager.gpio_prompt = True
        result = tools(deps_obj)["gpio_set"](pin="pa7", value=True)
        body = payload(result)
        assert result.is_error is True
        assert "(y/n)" in body["message"]
        assert [call[1] for call in manager.calls] == ["gpio set PA7 1", "n"]



class TestHardwareVerifiedSpelling:
    """1.3.4 accepts underscore forms for these verbs; the built command must
    match (the classifier canonicalizes both, so tier tests alone miss this)."""

    @pytest.mark.parametrize(
        "name, kwargs, expected",
        [
            ("subghz_tx_from_file", {"path": "/ext/x.sub"}, "subghz tx_from_file /ext/x.sub 1 0"),
            ("subghz_decode_raw", {"path": "/ext/x.raw"}, "subghz decode_raw /ext/x.raw"),
            ("subghz_rx_raw", {"frequency": 433920000}, "subghz rx_raw 433920000"),
            ("rfid_raw_read", {"key_type": "ask", "path": "/ext/x"}, "rfid raw_read ask /ext/x"),
            ("rfid_raw_emulate", {"path": "/ext/x"}, "rfid raw_emulate /ext/x"),
            ("rfid_raw_analyze", {"path": "/ext/x"}, "rfid raw_analyze /ext/x"),
            ("rfid_emulate", {"key_type": "em4100", "key_data": "1122334455"}, "rfid emulate EM4100 1122334455"),
            ("ir_tx", {"protocol": "nec", "address": "0x01", "command": "0x02"}, "ir tx NEC 01 02"),
        ],
    )
    def test_built_command_matches_firmware(self, deps, name, kwargs, expected):
        deps_obj, manager = deps
        result = tools(deps_obj)[name](**kwargs)
        assert result.is_error is not True, payload(result)
        assert manager.calls[-1][1] == expected


class TestCarrierAndSweep:
    def test_rx_carrier_is_observe_stream(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["subghz_rx_carrier"](frequency=318000000)
        assert result.is_error is not True
        kind, command, allow, confirm, duration = manager.calls[-1]
        assert kind == "stream"
        assert command == "subghz rx_carrier 318000000"
        assert allow is False
        assert confirm is None

    def test_rx_carrier_requires_debug(self, deps):
        deps_obj, manager = deps
        manager.device_info_result = {"system_debug": 0}
        result = tools(deps_obj)["subghz_rx_carrier"](frequency=318000000)
        assert result.is_error is True
        assert "sysctl_debug" in payload(result)["message"]
        assert payload(result)["frequency_hz"] == 318000000
        assert manager.calls == []

    def test_listen_returns_rssi_stats(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["subghz_listen"](frequency=318000000, duration_s=1)
        body = payload(result)
        assert body["status"] == "complete"
        assert body["rssi_min_db"] == -86.5
        assert body["tuned_hz"] == 433919830

    def test_sweep_collects_each_frequency(self, deps):
        deps_obj, manager = deps
        result = tools(deps_obj)["subghz_sweep"](
            frequencies=[318000000, 345000000], dwell_s=2
        )
        body = payload(result)
        assert len(body["results"]) == 2
        assert [row["requested_hz"] for row in body["results"]] == [318000000, 345000000]
        streams = [call for call in manager.calls if call[0] == "stream"]
        assert len(streams) == 2


class TestSweepPolicyAndStats:
    def test_dwell_below_two_is_refused(self, deps):
        deps_obj, _manager = deps
        result = tools(deps_obj)["subghz_sweep"](frequencies=[318000000], dwell_s=1)
        assert result.is_error is True
        assert "2 <=" in payload(result)["message"]

    def test_repeat_and_p95_are_reported(self, deps):
        deps_obj, _manager = deps
        result = tools(deps_obj)["subghz_sweep"](
            frequencies=[318000000], dwell_s=2, repeat=2
        )
        row = payload(result)["results"][0]
        assert row["requested_hz"] == 318000000
        assert row["samples_count"] == 4
        assert row["rssi_median_db"] == -84.25
        assert row["rssi_p95_db"] == -82.0

    def test_restricted_frequency_refuses_whole_sweep_before_start(self, deps):
        deps_obj, manager = deps
        manager.authorize_result = {
            "allowed": False,
            "tier": "read",
            "effect": "observe",
            "refusal": {
                "success": False,
                "status": "refused_input",
                "code": "observe_restricted",
                "message": "restricted",
            },
        }
        result = tools(deps_obj)["subghz_sweep"](
            frequencies=[318000000, 869000000], dwell_s=2
        )
        assert result.is_error is True
        assert payload(result)["code"] == "observe_restricted"
        assert not [call for call in manager.calls if call[0] == "stream"]

    def test_listen_adds_p95_and_median(self, deps):
        deps_obj, _manager = deps
        result = tools(deps_obj)["subghz_listen"](frequency=318000000, duration_s=2)
        body = payload(result)
        assert body["rssi_median_db"] == -84.25
        assert body["rssi_p95_db"] == -82.0
