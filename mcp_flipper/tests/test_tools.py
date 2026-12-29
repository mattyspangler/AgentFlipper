import sys
import os
import json
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


@pytest.fixture(autouse=True)
def mock_manager():
    """`is_connected` is a method on the manager; every tool gates on a call.

    A MagicMock would make `manager.is_connected` truthy even when the device
    is down, so the return value is pinned explicitly.
    """
    with patch("server.manager") as mgr:
        mgr.is_connected.return_value = True
        mgr.active_task_id.return_value = None
        yield mgr


from server import (
    capabilities,
    capture,
    raw_command,
    device_info,
    reboot,
    reconnect,
    scan_start,
    scan_status,
    scan_stop,
    validate,
    status,
    flipper_safety_policy,
    flipper_cli_docs,
    server,
    CONFIG,
)


def payload(result):
    return json.loads(result.content[0].text)


class TestFlipperCommand:
    def test_empty_commands(self):
        result = raw_command(commands=[])
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"

    def test_not_connected_uses_envelope_and_method(self, mock_manager):
        mock_manager.is_connected.return_value = False
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is True
        assert mock_manager.is_connected.called
        body = payload(result)
        assert body["status"] == "not_connected"
        assert body["code"] == "not_connected"
        assert "reconnect" in body["message"].lower()
        mock_manager.execute_commands.assert_not_called()

    def test_single_command(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True}
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is not True
        parsed = payload(result)
        assert parsed["success"] is True
        assert len(parsed["results"]) == 1

    def test_batch_commands(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True},
            {"command": "led bl 0", "response": "OK", "success": True},
        ]
        result = raw_command(commands=["led bl 255", "led bl 0"])
        assert len(payload(result)["results"]) == 2

    def test_empty_results_is_error(self, mock_manager):
        mock_manager.execute_commands.return_value = []
        result = raw_command(commands=["   "])
        assert result.is_error is True


class TestAllowTransmitAndConfirmPassthrough:
    def test_defaults_passed_to_manager(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "subghz tx 1 433920000", "response": "OK", "success": True}
        ]
        raw_command(commands=["subghz tx 1 433920000"])
        mock_manager.execute_commands.assert_called_once_with(
            ["subghz tx 1 433920000"], allow_transmit=False, confirm=None
        )

    def test_allow_transmit_true_passed(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "subghz tx 1 433920000", "response": "OK", "success": True}
        ]
        raw_command(commands=["subghz tx 1 433920000"], allow_transmit=True)
        mock_manager.execute_commands.assert_called_once_with(
            ["subghz tx 1 433920000"], allow_transmit=True, confirm=None
        )

    def test_confirm_passed(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "subghz tx 1 433920000", "response": "OK", "success": True}
        ]
        raw_command(
            commands=["subghz tx 1 433920000"],
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        mock_manager.execute_commands.assert_called_once_with(
            ["subghz tx 1 433920000"], allow_transmit=True, confirm="TRANSMIT"
        )


class TestDeviceInfo:
    def test_returns_device_info(self, mock_manager):
        mock_manager.device_info.return_value = {
            "name": "Flipper Zero",
            "battery_level_pct": 85,
        }
        result = device_info()
        parsed = payload(result)
        assert result.is_error is not True
        assert parsed["success"] is True
        assert parsed["device"]["battery_level_pct"] == 85

    def test_refresh_passthrough(self, mock_manager):
        mock_manager.device_info.return_value = {"name": "Flipper Zero"}
        device_info(refresh=True)
        mock_manager.device_info.assert_called_once_with(refresh=True)
        mock_manager.device_info.reset_mock()
        device_info()
        mock_manager.device_info.assert_called_once_with(refresh=False)

    def test_manager_reports_not_connected(self, mock_manager):
        # device_info asks the manager (which owns the connection flag)
        # rather than re-reading is_connected() a second time; the manager's
        # envelope is the authority here.
        mock_manager.device_info.return_value = {
            "success": False,
            "status": "not_connected",
            "code": "not_connected",
            "message": "Device not connected. Use reconnect.",
        }
        result = device_info()
        assert result.is_error is True
        assert payload(result)["status"] == "not_connected"

    def test_manager_not_connected_envelope(self, mock_manager):
        mock_manager.device_info.return_value = {
            "success": False,
            "status": "not_connected",
            "code": "not_connected",
            "message": "Device not connected.",
        }
        result = device_info()
        assert result.is_error is True
        assert payload(result)["code"] == "not_connected"


class TestReboot:
    def test_default_mode(self, mock_manager):
        mock_manager.reboot.return_value = {"success": True, "boot_time_ms": 4200}
        result = reboot()
        assert payload(result)["success"] is True
        mock_manager.reboot.assert_called_once_with(
            mode="normal", allow_transmit=False, confirm=None
        )

    def test_dfu_mode(self, mock_manager):
        mock_manager.reboot.return_value = {"success": True, "boot_time_ms": 25000}
        result = reboot(mode="dfu")
        assert payload(result)["success"] is True
        mock_manager.reboot.assert_called_once_with(
            mode="dfu", allow_transmit=False, confirm=None
        )

    def test_confirm_passthrough(self, mock_manager):
        mock_manager.reboot.return_value = {"success": True}
        reboot(confirm="TRANSMIT")
        mock_manager.reboot.assert_called_once_with(
            mode="normal", allow_transmit=False, confirm="TRANSMIT"
        )

    def test_not_connected(self, mock_manager):
        mock_manager.is_connected.return_value = False
        result = reboot()
        assert result.is_error is True
        mock_manager.reboot.assert_not_called()

    def test_failure_sets_is_error(self, mock_manager):
        mock_manager.reboot.return_value = {"success": False, "error": "did not reappear"}
        result = reboot()
        assert result.is_error is True


class TestReconnect:
    def test_reconnect_success(self, mock_manager):
        mock_manager.reconnect.return_value = {"success": True}
        result = reconnect()
        assert payload(result)["success"] is True
        assert result.is_error is not True

    def test_reconnect_failure(self, mock_manager):
        mock_manager.reconnect.return_value = {"success": False, "error": "denied"}
        result = reconnect()
        assert result.is_error is True

    def test_reconnect_ignores_connection_gate(self, mock_manager):
        mock_manager.is_connected.return_value = False
        mock_manager.reconnect.return_value = {"success": True}
        result = reconnect()
        assert payload(result)["success"] is True
        mock_manager.is_connected.assert_not_called()


class TestValidateCommand:
    def test_no_device_calls(self, mock_manager):
        result = validate(commands=["led bl 255"])
        assert result.is_error is not True
        mock_manager.is_connected.assert_not_called()
        mock_manager.execute_commands.assert_not_called()
        mock_manager.send_command.assert_not_called()

    def test_tiers_and_allowed(self):
        result = validate(
            commands=[
                "storage list /ext",
                "led bl 255",
                "subghz tx 00 433920000 100 1 0",
                "storage format /ext",
                "subghz tx 00 405000000 100 1 0",
            ]
        )
        rows = payload(result)["results"]
        assert [r["tier"] for r in rows] == [
            "read",
            "mutate",
            "transmit",
            "destroy",
            "transmit",
        ]
        assert rows[0]["allowed"] is True
        assert rows[0]["refusal"] is None
        # transmit/destroy refuse without approval, as an envelope dict.
        assert rows[2]["allowed"] is False
        assert rows[2]["refusal"]["status"] == "approval_required"
        assert rows[3]["allowed"] is False
        assert rows[4]["refusal"]["status"] == "blocked_band"

    def test_empty_is_error(self):
        result = validate(commands=[])
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"

    def test_approved_transmit_is_allowed(self):
        result = validate(
            commands=["subghz tx 00 433920000 100 1 0"],
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        row = payload(result)["results"][0]
        assert row["allowed"] is True
        assert row["refusal"] is None

    def test_transmit_refused_without_approval(self):
        result = validate(commands=["subghz tx 00 433920000 100 1 0"])
        row = payload(result)["results"][0]
        assert row["allowed"] is False
        assert row["refusal"]["status"] == "approval_required"

    def test_reports_manual_mode_batch_refusal(self):
        result = validate(
            commands=["subghz tx 00 433920000 100 1 0", "storage format /ext"],
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        body = payload(result)
        assert all(r["allowed"] for r in body["results"])
        assert body["batch_would_refuse"]["code"] == "safety_approval_required"


class TestStatus:
    def test_shape(self, mock_manager):
        mock_manager.active_task_id.return_value = None
        result = status()
        body = payload(result)
        assert body["connected"] is True
        assert body["probe"] is False
        assert "active_task" in body

    def test_probe_passthrough(self, mock_manager):
        mock_manager.active_task_id.return_value = None
        status(probe=True)
        mock_manager.is_connected.assert_called_once_with(probe=True)

    def test_disconnected(self, mock_manager):
        mock_manager.is_connected.return_value = False
        mock_manager.active_task_id.return_value = None
        body = payload(status())
        assert body["connected"] is False
        assert body["active_task"] is None

    def test_active_task_id_reported(self, mock_manager):
        mock_manager.active_task_id.return_value = "task_abc12345"
        body = payload(status())
        assert body["active_task"] == "task_abc12345"


class TestScanTools:
    def test_start_running(self, mock_manager):
        mock_manager.start_task.return_value = {
            "task_id": "task_abc12345",
            "status": "running",
            "started_at": "2026-01-01T00:00:00Z",
        }
        result = scan_start(command="subghz rx 433920000")
        assert result.is_error is not True
        assert payload(result)["task_id"] == "task_abc12345"
        mock_manager.start_task.assert_called_once_with(
            "subghz rx 433920000",
            allow_transmit=False,
            confirm=None,
            max_duration_s=None,
        )

    def test_start_failure(self, mock_manager):
        mock_manager.start_task.return_value = {
            "success": False,
            "status": "refused_input",
            "code": "task_already_running",
            "message": "busy",
        }
        result = scan_start(command="subghz rx 433920000")
        assert result.is_error is True
        assert payload(result)["code"] == "task_already_running"

    def test_start_not_connected(self, mock_manager):
        mock_manager.is_connected.return_value = False
        result = scan_start(command="subghz rx 433920000")
        assert result.is_error is True
        assert payload(result)["code"] == "not_connected"
        mock_manager.start_task.assert_not_called()

    def test_status_running(self, mock_manager):
        mock_manager.task_status.return_value = {
            "task_id": "task_abc12345",
            "command": "subghz rx 433920000",
            "status": "running",
            "data": ["a"],
            "bytes_lost": 0,
            "elapsed_s": 1.0,
            "error": None,
        }
        result = scan_status(task_id="task_abc12345")
        assert result.is_error is not True
        assert payload(result)["data"] == ["a"]
        mock_manager.task_status.assert_called_once_with("task_abc12345")

    def test_status_unknown_task_is_error(self, mock_manager):
        mock_manager.task_status.return_value = {
            "success": False,
            "status": "refused_input",
            "code": "invalid_parameter",
            "message": "Unknown task_id",
        }
        result = scan_status(task_id="task_nope")
        assert result.is_error is True

    def test_stop(self, mock_manager):
        mock_manager.active_task_id.return_value = None
        mock_manager.stop_task.return_value = {"task_id": "task_abc12345", "status": "cancelled"}
        result = scan_stop(task_id="task_abc12345")
        assert result.is_error is not True
        assert payload(result)["status"] == "cancelled"
        mock_manager.stop_task.assert_called_once_with("task_abc12345")

    def test_stop_unknown_task_is_error(self, mock_manager):
        mock_manager.stop_task.return_value = {
            "success": False,
            "status": "refused_input",
            "code": "invalid_parameter",
            "message": "Unknown task_id",
        }
        result = scan_stop(task_id="task_nope")
        assert result.is_error is True


class TestSafetyPolicyResource:
    def test_valid_json(self):
        body = json.loads(flipper_safety_policy())
        assert set(body["tiers"]) == {"read", "mutate", "destroy", "spoof", "transmit"}
        assert "subghz tx" in body["tiers"]["transmit"]
        assert "storage list" in body["tiers"]["read"]

    def test_blocked_bands(self):
        body = json.loads(flipper_safety_policy())
        bands = body["blocked_bands"]
        assert len(bands) == 8
        for band in bands:
            assert band["range_hz"][0] < band["range_hz"][1]
            assert band["label"].endswith("MHz")
            assert band["reason"]
        assert any("ILS" in b["reason"] for b in bands)

    def test_regional_ism(self):
        body = json.loads(flipper_safety_policy())
        ism = body["regional_ism"]
        assert set(ism) == {"US", "EU"}
        assert ism["EU"][0]["range_hz"] == [433_050_000, 434_790_000]

    def test_active_mirrors_loaded_config(self):
        body = json.loads(flipper_safety_policy())
        assert body["active"]["region"] == CONFIG["safety"]["region"]
        assert body["active"]["read_only"] == CONFIG["safety"]["read_only"]
        assert body["gated_tiers"] == ["destroy", "spoof", "transmit"]

    def test_active_includes_full_grants(self, monkeypatch):
        # D4-17: the gate consults these two lists, so the mirror must show
        # exactly what is granted, including the audit trail fields.
        import copy

        from config import DEFAULT_CONFIG

        config = copy.deepcopy(DEFAULT_CONFIG)
        config["safety"]["human_authorized"] = [
            {
                "range_hz": [450_000_000, 450_500_000],
                "authorized_by": "jdoe",
                "note": "70cm",
            }
        ]
        config["safety"]["blocked_band_overrides"] = [
            {
                "range_hz": [399_900_000, 410_000_000],
                "reason": "lab test",
                "authorized_by": "jdoe",
                "acknowledged": True,
            }
        ]
        monkeypatch.setattr("server.CONFIG", config)
        body = json.loads(flipper_safety_policy())
        assert body["active"]["human_authorized"] == [
            {
                "range_hz": [450_000_000, 450_500_000],
                "authorized_by": "jdoe",
                "note": "70cm",
            }
        ]
        assert body["active"]["blocked_band_overrides"][0]["authorized_by"] == "jdoe"
        assert body["active"]["blocked_band_overrides"][0]["acknowledged"] is True

    def test_active_grants_default_empty(self):
        body = json.loads(flipper_safety_policy())
        assert body["active"]["human_authorized"] == []
        assert body["active"]["blocked_band_overrides"] == []

    def test_active_reports_approval_flags(self):
        body = json.loads(flipper_safety_policy())
        assert body["active"]["approval"] == CONFIG["safety"]["approval"]
        assert "require_confirm_phrase" in body["active"]["approval"]

    def test_active_reports_approval_mode(self):
        body = json.loads(flipper_safety_policy())
        approval = body["active"]["approval"]
        assert approval["mode"] == CONFIG["safety"]["approval"]["mode"]
        assert "one_time_allowed" in approval
        assert "require_confirm_phrase" in approval

    def test_scan_start_description_matches_gate(self):
        import asyncio

        tools = {t.name: t for t in asyncio.run(server.list_tools())}
        description = tools["scan_start"].description
        assert "classified" in description
        assert "audited" in description
        assert "when it runs" not in description

    def test_cli_docs_still_available(self):
        assert "subghz" in flipper_cli_docs().lower()


class TestToolsRegistered:
    def test_full_tool_surface(self):
        import asyncio

        tools = asyncio.run(server.list_tools())
        names = {t.name for t in tools}
        expected = {
            "raw_command",
            "device_info",
            "reboot",
            "reconnect",
            "validate",
            "scan_start",
            "scan_status",
            "scan_stop",
            "status",
        }
        assert expected <= names

    def test_annotations(self):
        import asyncio

        tools = {t.name: t for t in asyncio.run(server.list_tools())}
        for name in ("device_info", "status", "validate"):
            assert tools[name].annotations.read_only_hint is True
        for name in ("raw_command", "reboot"):
            assert tools[name].annotations.destructive_hint is True
        # Scan tools start/cancel work, so they are explicitly not read-only.
        for name in ("scan_start", "scan_stop"):
            assert tools[name].annotations.read_only_hint is False
        assert tools["scan_status"].annotations.read_only_hint is True

    def test_resources_registered(self):
        import asyncio

        uris = [str(r.uri) for r in asyncio.run(server.list_resources())]
        assert "flipper://cli-docs" in uris
        assert "flipper://safety-policy" in uris

    def test_instructions_set(self):
        import server as server_module

        assert "flipper://cli-docs" in server_module.INSTRUCTIONS
        assert "flipper://safety-policy" in server_module.INSTRUCTIONS
        assert server_module.server.instructions == server_module.INSTRUCTIONS

    def test_registration_happens_after_construction(self):
        # S5 regression shape: registration is a function of an already-built
        # server, so no module-scope block can mutate the registry first.
        import server as server_module

        assert callable(server_module.register_tools)
        assert server_module.register_tools.__code__.co_varnames[0] == "server"
        assert not hasattr(server_module.server, "remove_tool_used_at_import")

    def test_read_only_import_does_not_crash(self):
        """S5: importing under `read_only: true` used to raise NameError."""
        import copy
        import importlib
        import pathlib
        import sys as _sys

        server_path = pathlib.Path(server_module_path()).parent / "server.py"
        module_names = [
            "config",
            "envelope",
            "tiers",
            "safety",
            "flipper_manager",
            "instructions",
            "server_ro",
        ]
        # The previously imported `server` and its siblings are removed only
        # so the reload sees the patched loader; they are restored afterwards
        # so unrelated tests keep the same module objects.
        saved = {name: _sys.modules.pop(name) for name in module_names if name in _sys.modules}
        try:
            config_mod = importlib.import_module("config")
            real_config = config_mod.load_config()

            def _read_only(*args, **kwargs):
                cfg = copy.deepcopy(real_config)
                cfg["safety"]["read_only"] = True
                return cfg

            config_mod.load_config = _read_only
            spec = importlib.util.spec_from_file_location("server_ro", server_path)
            module = importlib.util.module_from_spec(spec)
            _sys.modules["server_ro"] = module
            spec.loader.exec_module(module)

            import asyncio

            names = {t.name for t in asyncio.run(module.server.list_tools())}
            assert "reboot" in names  # listed, not hidden
            assert "Read-only mode is ON" in module.INSTRUCTIONS
        finally:
            for name in module_names:
                _sys.modules.pop(name, None)
            _sys.modules.update(saved)


def server_module_path():
    import server as server_module

    return server_module.__file__


class TestReadOnlyMode:
    """Read-only is enforced by the manager's gate, not by hiding tools."""

    def test_validate_reports_read_only_refusal(self):
        import copy

        from config import DEFAULT_CONFIG
        from safety import check_command

        config = copy.deepcopy(DEFAULT_CONFIG)
        config["safety"]["read_only"] = True
        refusal = check_command("led bl 255", config=config)
        assert refusal["status"] == "read_only_mode"

    def test_tools_do_not_crash_with_manager_refusal(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {
                "command": "led bl 255",
                "success": False,
                "status": "read_only_mode",
                "code": "safety_read_only",
                "tier": "mutate",
                "frequency_hz": None,
                "message": "Read-only mode is enabled; mutate actions are refused.",
            }
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is True
        assert payload(result)["results"][0]["code"] == "safety_read_only"


class TestIsErrorSemantics:
    def test_partial_failure_sets_is_error(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True},
            {"command": "subghz tx 1 1", "response": "refused", "success": False},
        ]
        result = raw_command(commands=["led bl 255", "subghz tx 1 1"])
        assert result.is_error is True
        assert payload(result)["success"] is False

    def test_stale_refused_key_does_not_decide_success(self, mock_manager):
        # The manager reports `status`/`code`; a leftover `refused` flag must
        # not flip an otherwise successful batch.
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True, "refused": True},
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is not True

    def test_all_success_no_is_error(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True},
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is not True


class TestCapture:
    def test_terminal_command_refused_without_start(self, mock_manager):
        result = capture("power off", 1)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        mock_manager.start_task.assert_not_called()

    def test_bad_duration_refused(self, mock_manager):
        result = capture("led bl 1", 0)
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"

    def test_bounded_command_reports_model(self, mock_manager):
        mock_manager.start_task.return_value = {
            "task_id": "task_x",
            "status": "running",
            "max_duration_s": 2.0,
        }
        mock_manager.task_status.return_value = {
            "success": True,
            "status": "complete",
            "data": ["done"],
        }
        result = capture("led bl 1", 2.0)
        body = payload(result)
        assert result.is_error is not True
        assert body["capture_model"] == "bounded"
        assert body["data"] == ["done"]
        mock_manager.start_task.assert_called_once_with(
            "led bl 1", allow_transmit=False, confirm=None, max_duration_s=2.0
        )

    def test_streaming_command_reports_model(self, mock_manager):
        mock_manager.start_task.return_value = {
            "task_id": "task_x",
            "status": "running",
            "max_duration_s": 0.1,
        }
        mock_manager.task_status.return_value = {
            "success": True,
            "status": "cancelled",
            "ended_by": "timeout",
            "data": [],
        }
        result = capture("subghz rx 433920000", 0.1)
        assert payload(result)["capture_model"] == "streaming"


class TestValidateCaptureModel:
    def test_reports_each_commands_model(self):
        result = validate(
            ["subghz rx 433920000", "led bl 1", "storage write /ext/f.txt"]
        )
        models = [r["capture_model"] for r in payload(result)["results"]]
        assert models == ["streaming", "bounded", "interactive"]


class TestScanStartModel:
    def test_bounded_command_refused(self, mock_manager):
        result = scan_start("led bl 1")
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        mock_manager.start_task.assert_not_called()

    def test_streaming_command_allowed(self, mock_manager):
        mock_manager.start_task.return_value = {
            "task_id": "task_x",
            "status": "running",
            "max_duration_s": None,
        }
        result = scan_start("rfid emulate em4100 1122334455")
        assert result.is_error is not True
        mock_manager.start_task.assert_called_once_with(
            "rfid emulate em4100 1122334455",
            allow_transmit=False,
            confirm=None,
            max_duration_s=None,
        )


class TestPassthroughRoutingGuard:
    def test_streaming_command_refused_with_pointer(self, mock_manager):
        result = raw_command(commands=["subghz rx 433920000"])
        assert result.is_error is True
        body = payload(result)
        assert body["code"] == "invalid_parameter"
        assert "scan_start" in body["message"]
        mock_manager.execute_commands.assert_not_called()

    def test_interactive_command_refused_with_pointer(self, mock_manager):
        result = raw_command(commands=["storage write /ext/f.txt"])
        assert result.is_error is True
        assert "storage_write" in payload(result)["message"]
        mock_manager.execute_commands.assert_not_called()

    def test_batch_with_one_streaming_command_refused_whole(self, mock_manager):
        result = raw_command(commands=["led bl 1", "subghz rx 433920000"])
        assert result.is_error is True
        mock_manager.execute_commands.assert_not_called()

    def test_bounded_command_still_runs(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "response": "OK", "success": True}
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is not True
        mock_manager.execute_commands.assert_called_once()


class TestSessionTerminalGuard:
    @pytest.mark.parametrize(
        "command", ["exit", "start_rpc_session", "subshell_demo"]
    )
    def test_session_changing_verb_refused(self, mock_manager, command):
        result = raw_command(commands=[command])
        assert result.is_error is True
        assert payload(result)["code"] == "invalid_parameter"
        assert "session" in payload(result)["message"]
        mock_manager.execute_commands.assert_not_called()


class TestFailurePredicate:
    @pytest.mark.parametrize(
        "entry",
        [
            {"success": True, "command_ok": False},
            {"success": True, "transport_ok": False},
        ],
    )
    def test_explicit_false_is_failure(self, entry):
        from server import _manager_failed
        from tools.common import manager_failed

        assert _manager_failed(entry) is True
        assert manager_failed(entry) is True

    def test_unproven_command_ok_is_not_failure(self):
        from server import _manager_failed
        from tools.common import manager_failed

        entry = {"success": True, "command_ok": None, "transport_ok": True}
        assert _manager_failed(entry) is False
        assert manager_failed(entry) is False

    def test_raw_batch_overall_uses_predicate(self, mock_manager):
        mock_manager.execute_commands.return_value = [
            {"command": "led bl 255", "success": True, "command_ok": False}
        ]
        result = raw_command(commands=["led bl 255"])
        assert result.is_error is True
        assert payload(result)["success"] is False


class TestValidateAuthorization:
    def test_rows_include_approval_and_grant(self, monkeypatch):
        def fake_resolver(command, config, allow_transmit, confirm):
            return {
                "tier": "transmit",
                "frequency_hz": 433_920_000,
                "frequency_known": True,
                "blocked_band": None,
                "override": False,
                "grant": "one_time",
                "approval": "one_time",
                "allowed": True,
                "refusal": None,
            }

        monkeypatch.setattr("server.resolve_authorization", fake_resolver)
        result = validate(
            ["subghz tx 00 433920000 100 1 0"],
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        row = payload(result)["results"][0]
        assert row["approval"] == "one_time"
        assert row["grant"] == "one_time"
        assert row["allowed"] is True
        assert row["refusal"] is None

    def test_rows_keep_existing_keys_without_resolver(self):
        result = validate(["led bl 255"])
        row = payload(result)["results"][0]
        assert {"command", "tier", "capture_model", "allowed", "refusal"} <= set(row)
        assert "approval" in row
        assert "grant" in row


class TestCaptureAmendments:
    def test_interactive_command_refused_with_storage_write_pointer(
        self, mock_manager
    ):
        result = capture("storage write /ext/f.txt", 1)
        assert result.is_error is True
        assert "storage_write" in payload(result)["message"]
        mock_manager.start_task.assert_not_called()

    def test_duration_above_capture_cap_refused(self, monkeypatch, mock_manager):
        import copy

        from config import DEFAULT_CONFIG

        cfg = copy.deepcopy(DEFAULT_CONFIG)
        cfg["capture"] = {"max_duration_s": 5}
        monkeypatch.setattr("server.CONFIG", cfg)
        result = capture("led bl 1", 6)
        assert result.is_error is True
        body = payload(result)
        assert body["code"] == "invalid_parameter"
        assert "capture.max_duration_s" in body["message"]
        mock_manager.start_task.assert_not_called()

    def test_stop_failure_reports_task_still_running(
        self, monkeypatch, mock_manager
    ):
        mock_manager.start_task.return_value = {
            "task_id": "task_x",
            "status": "running",
            "max_duration_s": 0.1,
        }
        mock_manager.task_status.return_value = {
            "success": True,
            "status": "running",
        }
        mock_manager.stop_task.return_value = {
            "success": False,
            "task_id": "task_x",
            "status": "error",
            "code": "internal_error",
            "message": "Task thread did not exit before the deadline.",
        }
        clock = {"t": 0.0}

        def monotonic():
            clock["t"] += 1.0
            return clock["t"]

        monkeypatch.setattr("server.time.monotonic", monotonic)
        monkeypatch.setattr("server.time.sleep", lambda _seconds: None)

        result = capture("subghz rx 433920000", 0.1)
        body = payload(result)
        assert result.is_error is True
        assert body["code"] in ("stop_failed", "task_still_running")
        assert "stop" in body["message"].lower()

    def test_capture_model_present_on_success(self, mock_manager):
        mock_manager.start_task.return_value = {
            "task_id": "task_x",
            "status": "running",
            "max_duration_s": 0.1,
        }
        mock_manager.task_status.return_value = {
            "success": True,
            "status": "complete",
            "data": ["done"],
        }
        body = payload(capture("led bl 1", 0.1))
        assert body["capture_model"] == "bounded"



class TestValidateSyntax:
    def test_missing_device_is_not_allowed(self):
        row = payload(validate(commands=["subghz rx 433920000"]))["results"][0]
        assert row["known_command"] is True
        assert row["syntax_valid"] is False
        assert "device" in row["missing_args"]
        assert row["allowed"] is False
        assert row["refusal"]["code"] == "syntax_invalid"

    def test_observe_typo_spelling_is_rejected(self):
        row = payload(validate(commands=["subghz rx carrier 318000000"]))["results"][0]
        assert row["syntax_valid"] is False
        assert row["expected_spelling"] == "subghz rx_carrier"
        assert row["allowed"] is False

    def test_valid_observe_shape_reports_effect(self):
        row = payload(validate(commands=["subghz rx_carrier 318000000"]))["results"][0]
        assert row["syntax_valid"] is True
        assert row["known_command"] is True
        assert row["effect"] == "observe"
        assert row["band_status"] == "allowed"
        assert row["allowed"] is True
        assert row["requires_debug"] is True

    def test_bare_namespace_is_syntax_invalid(self):
        row = payload(validate(commands=["nfc"]))["results"][0]
        assert row["syntax_valid"] is False
        assert row["missing_args"] == ["subcommand"]

    def test_bt_space_spelling_is_rejected(self):
        row = payload(validate(commands=["bt hci info"]))["results"][0]
        assert row["syntax_valid"] is False
        assert row["expected_spelling"] == "bt hci_info"

    def test_pure_validate_does_not_batch_refuse(self):
        body = payload(
            validate(
                commands=[
                    "subghz tx 00 433920000 100 1 0",
                    "storage format /ext",
                ],
                allow_transmit=True,
                confirm="TRANSMIT",
            )
        )
        assert body["batch_would_refuse"]["code"] == "safety_approval_required"


class TestCapabilities:
    def test_lazy_debug_off_usage(self, mock_manager):
        mock_manager.active_task_id.return_value = None
        mock_manager.device_info.return_value = {
            "firmware_version": "1.3.4",
            "system_debug": 0,
        }
        mock_manager.execute_commands.return_value = [
            {"command": "help", "response": "Commands:", "command_ok": True},
            {"command": "subghz", "response": "Usage: subghz <cmd>", "command_ok": False},
        ]
        result = capabilities()
        body = payload(result)
        assert body["source"] == "runtime_usage_debug_off"
        assert body["debug"] == 0
        assert "debug-gated" in body["note"].lower()
        mock_manager.execute_commands.assert_called_once()
        sent = mock_manager.execute_commands.call_args.args[0]
        assert "sysctl debug 1" not in sent
        assert "help" in sent and "subghz" in sent

    def test_refuses_while_task_running(self, mock_manager):
        mock_manager.active_task_id.return_value = "task_live"
        body = payload(capabilities())
        assert body["success"] is False
        assert body["code"] == "task_already_running"
        mock_manager.execute_commands.assert_not_called()


class TestStructuredContent:
    def test_validate_has_structured_content(self):
        result = validate(commands=["subghz rx_carrier 318000000"])
        assert isinstance(result.structured_content, dict)
        assert result.structured_content["results"][0]["effect"] == "observe"

    def test_error_result_has_structured_content(self, mock_manager):
        result = raw_command(commands=[])
        assert result.is_error is True
        assert isinstance(result.structured_content, dict)
        assert result.structured_content["code"] == "invalid_parameter"


class TestOutputSchema:
    def test_all_tools_publish_object_output_schema(self):
        tools = server._tool_manager.list_tools()
        assert tools
        for tool in tools:
            assert tool.output_schema == {"type": "object", "additionalProperties": True}


class TestServerStartupLock:
    def test_main_refuses_direct_mode(self, monkeypatch):
        import server

        monkeypatch.setattr(server, "SHIM_MODE", False)
        with pytest.raises(SystemExit):
            server.main()
