import copy
import itertools

import pytest

from config import REGIONAL_ISM
from audit import AuditLog
from device import FakeFlipperDevice
from types import SimpleNamespace
from unittest.mock import patch
from envelope import (
    CODE_TO_STATUS,
    CONFIRM_PHRASE,
    confirm_phrase_ok,
    refusal,
    refusal_for_code,
)

ENVELOPE_KEYS = {
    "success",
    "status",
    "code",
    "tier",
    "command",
    "frequency_hz",
    "message",
}
CONFIRM_VALUES = ["TRANSMIT", "transmit", "Transmit", "true", "yes", "", None]


class TestRefusalShape:
    def test_exact_key_set_without_how_to_approve(self):
        env = refusal("led bl 255", "refused_input", "safety_refused_input")
        assert set(env) == ENVELOPE_KEYS
        assert env["success"] is False
        assert env["status"] == "refused_input"
        assert env["code"] == "safety_refused_input"
        assert env["tier"] is None
        assert env["command"] == "led bl 255"
        assert env["frequency_hz"] is None
        assert env["message"] == ""

    def test_how_to_approve_present_when_given(self):
        env = refusal(
            "subghz tx 00 450000000 100 1 0",
            "approval_required",
            "safety_approval_required",
            tier="transmit",
            frequency_hz=450_000_000,
            message="transmit action requires human approval.",
            how_to_approve="re-call with allow_transmit=true",
        )
        assert set(env) == ENVELOPE_KEYS | {"how_to_approve"}
        assert env["tier"] == "transmit"
        assert env["frequency_hz"] == 450_000_000
        assert env["how_to_approve"] == "re-call with allow_transmit=true"


class TestRefusalForCode:
    @pytest.mark.parametrize("code,status", sorted(CODE_TO_STATUS.items()))
    def test_status_derived_from_code(self, code, status):
        env = refusal_for_code("cmd", code)
        assert env["status"] == status
        assert env["code"] == code

    def test_table_matches_spec_14_6(self):
        assert CODE_TO_STATUS == {
            "safety_approval_required": "approval_required",
            "safety_blocked_band": "blocked_band",
            "safety_refused_input": "refused_input",
            "safety_read_only": "read_only_mode",
            "not_connected": "not_connected",
            "device_unresponsive": "not_connected",
            "timeout": "timeout",
            "invalid_parameter": "refused_input",
            "invalid_mode": "refused_input",
            "task_already_running": "refused_input",
            "internal_error": "refused_input",
            "daemon_unavailable": "daemon_unavailable",
            "daemon_protocol_mismatch": "daemon_protocol_mismatch",
            "daemon_disconnected": "daemon_disconnected",
            "device_busy": "device_busy",
            "device_unavailable": "device_unavailable",
            "task_busy": "device_busy",
        }


class TestConfirmPhrase:
    def test_literal_matches(self):
        assert CONFIRM_PHRASE == "TRANSMIT"
        assert confirm_phrase_ok("TRANSMIT") is True

    @pytest.mark.parametrize("value", ["transmit", "Transmit", "true", "yes", "", None])
    def test_everything_else_rejected(self, value):
        assert confirm_phrase_ok(value) is False

    def test_required_phrase_is_parameterisable(self):
        assert confirm_phrase_ok("GO", required="GO") is True
        assert confirm_phrase_ok("TRANSMIT", required="GO") is False


def _manager(config, tmp_path):
    from flipper_manager import FlipperZeroManager

    manager = FlipperZeroManager(
        port="/dev/ttyTEST",
        config=config,
        device=FakeFlipperDevice(),
        audit=AuditLog(str(tmp_path / "audit.log")),
    )
    # Reboot's approval check runs before any wire access, so a connected flag
    # without a reader thread is enough to reach the refusal.
    manager._connected = True
    return manager


def _safety_cfg(**safety_overrides):
    from config import DEFAULT_CONFIG

    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"].update(safety_overrides)
    return config


@pytest.mark.parametrize("confirm", CONFIRM_VALUES)
def test_safety_and_manager_agree_on_confirm_grammar(confirm, tmp_path):
    """Regression: `true`/`yes` passed the reboot gate but not `check_command`.

    The one-time chat path is two layers: `check_command` gates a command and
    `reboot` gates the dedicated tool. `reboot` is exercised end-to-end; the
    command layer is asserted on `_approval_satisfied`, which is exactly the
    knob `check_command` consults (the batch gate is a separate §14.9 rule).
    """
    from safety import _approval_satisfied, _safety_section

    approval = {
        "mode": "manual",
        "one_time_allowed": True,
        "require_confirm_phrase": True,
    }
    # Pinned to EU ISM bands exactly as test_manager does.
    config = _safety_cfg(region="EU", approval=approval)
    config["safety"]["allowed_tx_bands"] = [dict(b) for b in REGIONAL_ISM["EU"]]

    safety_refused = not _approval_satisfied(
        _safety_section(config), True, confirm
    )

    manager = _manager(config, tmp_path)
    manager._device.read = lambda size, timeout: b""  # never reappears

    # The approved path waits on a 10 s post-reboot poll. A monotonic clock
    # that advances 11 s per read makes that poll observe its own deadline
    # immediately, without sleeping and without weakening the refusal check.
    tick = itertools.count()
    fake_time = SimpleNamespace(
        sleep=lambda _s: None,
        monotonic=lambda: next(tick) * 11.0,
    )

    # Isolate the approval grammar: skip the self-test so only the confirm
    # verdict can decide the result.
    with patch("flipper_manager.is_safety_active", return_value=True), patch(
        "flipper_manager.time", fake_time
    ):
        reboot = manager.reboot(mode="normal", allow_transmit=True, confirm=confirm)
    manager_refused = reboot.get("code") == "safety_approval_required"

    assert safety_refused is manager_refused, confirm
    assert manager_refused is (confirm != "TRANSMIT")


def test_manager_reboot_refusal_is_full_envelope(tmp_path):
    from flipper_manager import REBOOT_COMMANDS

    config = _safety_cfg(approval={"mode": "manual", "one_time_allowed": True, "require_confirm_phrase": True})
    manager = _manager(config, tmp_path)
    result = manager.reboot(mode="normal", confirm="true")
    assert set(result) == ENVELOPE_KEYS | {"how_to_approve"}
    assert result["code"] == "safety_approval_required"
    assert result["status"] == "approval_required"
    assert REBOOT_COMMANDS["normal"] in result["command"]
