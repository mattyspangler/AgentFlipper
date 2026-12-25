"""Observe/emit split and decision-D blocklist behavior."""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import DEFAULT_CONFIG  # noqa: E402
from safety import (  # noqa: E402
    band_status,
    batch_gate,
    check_command,
    classify,
    effect_for,
    frequency_hz,
    resolve_authorization,
)


def cfg(**safety_overrides):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"].update(safety_overrides)
    return config


def override(low, high, **overrides):
    entry = {
        "range_hz": [low, high],
        "reason": "bench test",
        "acknowledged": True,
        "authorized_by": "operator",
    }
    entry.update(overrides)
    return entry


@pytest.mark.parametrize(
    "command",
    [
        "subghz rx 318000000 0",
        "subghz rx 345000000 0",
        "subghz rx 390000000 0",
        "subghz rx 418000000 0",
        "subghz rx_raw 318000000",
        "subghz rx_carrier 345000000",
    ],
)
def test_observe_is_not_transmit(command):
    assert classify(command) == "read"
    assert effect_for(command) == "observe"
    result = resolve_authorization(command, DEFAULT_CONFIG)
    assert result["allowed"] is True
    assert result["effect"] == "observe"
    assert result["approval"] == "n/a"
    assert result["grant"] == "n/a"
    assert result["band_status"] == "allowed"


def test_observe_ism_and_non_ism_are_both_allowed():
    for freq in (315_000_000, 318_000_000, 345_000_000, 433_920_000, 915_000_000):
        assert check_command(f"subghz rx_carrier {freq}", DEFAULT_CONFIG) is None


def test_restricted_observe_is_refused_without_transmit_language():
    result = resolve_authorization("subghz rx_carrier 869000000", DEFAULT_CONFIG)
    assert result["allowed"] is False
    assert result["band_status"] == "restricted_observe"
    assert result["refusal"]["code"] == "observe_restricted"
    assert result["tier"] == "read"
    assert "transmit" not in result["refusal"]["message"].lower()


def test_sensitive_observe_is_allowed_and_flagged():
    result = resolve_authorization("subghz rx_carrier 399900000", DEFAULT_CONFIG)
    assert result["allowed"] is True
    assert result["band_status"] == "sensitive_observe"
    assert result["approval"] == "n/a"


def test_observe_out_of_range_is_refused():
    result = resolve_authorization("subghz rx_carrier 999999999", DEFAULT_CONFIG)
    assert result["allowed"] is False
    assert result["band_status"] == "out_of_range"
    assert result["refusal"]["code"] == "observe_out_of_range"


def test_observe_unparseable_is_refused():
    result = resolve_authorization("subghz rx_carrier 318000000.0", DEFAULT_CONFIG)
    assert result["allowed"] is False
    assert result["band_status"] == "unknown"
    assert result["refusal"]["code"] == "observe_frequency_unknown"


def test_observe_with_allow_transmit_is_still_unapproved():
    result = resolve_authorization(
        "subghz rx_carrier 318000000",
        DEFAULT_CONFIG,
        allow_transmit=True,
        confirm="TRANSMIT",
    )
    assert result["allowed"] is True
    assert result["approval"] == "n/a"
    assert result["grant"] == "n/a"


def test_emit_grants_are_ignored_by_observe():
    config = cfg(
        standing_tx=True,
        allowed_tx_bands=[{"range_hz": [318_000_000, 318_000_000], "standing": True}],
        human_authorized=[
            {
                "range_hz": [318_000_000, 318_000_000],
                "authorized_by": "operator",
                "standing": True,
            }
        ],
    )
    result = resolve_authorization("subghz rx_carrier 318000000", config)
    assert result["allowed"] is True
    assert result["approval"] == "n/a"
    assert result["grant"] == "n/a"


def test_blocked_band_overrides_are_ignored_by_observe():
    config = cfg(
        blocked_band_overrides=[override(869_000_000, 894_000_000)]
    )
    result = resolve_authorization("subghz rx_carrier 869000000", config)
    assert result["allowed"] is False
    assert result["refusal"]["code"] == "observe_restricted"


def test_read_only_allows_observe_and_refuses_emit():
    config = cfg(read_only=True)
    assert check_command("subghz rx_carrier 318000000", config) is None
    env = check_command("subghz tx 00 915000000 100 1 0", config)
    assert env is not None
    assert env["code"] == "safety_read_only"


def test_emit_still_requires_approval_and_band_grant():
    env = check_command("subghz tx 00 318000000 100 1 0", DEFAULT_CONFIG)
    assert env is not None
    assert env["tier"] == "transmit"
    assert env["status"] == "refused_input"


def test_emit_blocked_band_remains_blocked():
    env = check_command(
        "subghz tx 00 399900000 100 1 0",
        DEFAULT_CONFIG,
        allow_transmit=True,
        confirm="TRANSMIT",
    )
    assert env is not None
    assert env["status"] == "blocked_band"


def test_batch_rule_counts_only_gated_effects():
    assert (
        batch_gate(
            ["subghz rx_carrier 318000000", "subghz tx 00 915000000 100 1 0"],
            DEFAULT_CONFIG,
        )
        is None
    )
    refused = batch_gate(
        [
            "subghz tx 00 915000000 100 1 0",
            "subghz tx 00 915400000 100 1 0",
        ],
        DEFAULT_CONFIG,
    )
    assert refused is not None
    assert refused["code"] == "safety_approval_required"


def test_effects_cover_non_radio_read_and_emit():
    assert effect_for("storage read /ext/x") == "observe"
    assert effect_for("subghz tx 00 915000000 100 1 0") == "emit"
    assert effect_for("nfc field") == "emit"
    assert effect_for("storage format /ext") == "destroy"
    assert effect_for("rfid emulate EM4100 1122334455") == "spoof"


def test_frequency_reports_requested_value_for_observe():
    assert frequency_hz("subghz rx_carrier 318000000") == 318_000_000
    assert band_status(318_000_000, "observe") == "allowed"
    assert band_status(869_000_000, "observe") == "restricted_observe"
    assert band_status(399_900_000, "observe") == "sensitive_observe"
    assert band_status(869_000_000, "emit") == "blocked_emit"
