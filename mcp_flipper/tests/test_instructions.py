"""`instructions_for` is a pure function of config (D4-19 / D5-28).

The text must only claim modes that are true for the deployment: a read-only
server that promises "transmit needs approval" tells the model a ghost.
"""

import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import DEFAULT_CONFIG  # noqa: E402
from instructions import instructions_for  # noqa: E402
from safety import GATED_TIERS  # noqa: E402


def cfg(**safety):
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"].update(safety)
    return config


class TestStaticRules:
    def test_points_at_both_resources(self):
        text = instructions_for(cfg())
        assert "flipper://cli-docs" in text
        assert "flipper://safety-policy" in text

    def test_names_gated_and_ungated_tiers(self):
        text = instructions_for(cfg())
        for tier in GATED_TIERS:
            assert tier in text
        assert "read" in text and "mutate" in text

    def test_probe_protocol_is_present(self):
        text = instructions_for(cfg())
        assert "Debug-off usage is incomplete" in text
        assert "command_ok:false" in text
        assert "sysctl_debug(on=True)" in text
        assert "One device call at a time" in text
        assert "Observe commands" in text

    def test_preamble_identical_across_modes(self):
        preamble = instructions_for(cfg()).splitlines()[0]
        for config in (
            cfg(read_only=True),
            cfg(approval={"mode": "auto"}),
            cfg(approval={"mode": "manual"}),
        ):
            assert instructions_for(config).startswith(preamble)


class TestReadOnly:
    def test_read_only_on_is_stated(self):
        assert "Read-only mode is ON" in instructions_for(cfg(read_only=True))

    def test_read_only_off_is_stated(self):
        text = instructions_for(cfg(read_only=False))
        assert "Read-only mode is OFF" in text
        assert "Read-only mode is ON" not in text


class TestApprovalMode:
    def test_auto_allows_batching(self):
        text = instructions_for(cfg(approval={"mode": "auto"}))
        assert "Approval mode: auto" in text
        assert "any number of gated commands" in text
        assert "at most one gated" not in text

    def test_manual_is_one_gated_command(self):
        text = instructions_for(cfg(approval={"mode": "manual"}))
        assert "Approval mode: manual" in text
        assert "at most one gated command" in text

    def test_confirm_phrase_stated_when_required(self):
        approval = {"mode": "manual", "require_confirm_phrase": True}
        assert "confirm='TRANSMIT'" in instructions_for(cfg(approval=approval))

    def test_confirm_phrase_omitted_when_not_required(self):
        approval = {"mode": "manual", "require_confirm_phrase": False}
        text = instructions_for(cfg(approval=approval))
        assert "confirm='TRANSMIT'" not in text
        assert "only allow_transmit=true" in text

    def test_one_time_disabled_is_stated(self):
        approval = {"mode": "manual", "one_time_allowed": False}
        text = instructions_for(cfg(approval=approval))
        assert "One-time approval is disabled" in text


class TestDefaultConfigHasNoFalseClaims:
    def test_default_is_writable_manual_with_confirm(self):
        text = instructions_for(cfg())
        assert "Read-only mode is OFF" in text
        assert "Approval mode: manual" in text
        assert "confirm='TRANSMIT'" in text
        assert "One-time approval is disabled" not in text
        assert "any number of gated commands" not in text

    def test_read_only_default_does_not_promise_one_time_approval(self):
        # A read-only deployment refuses gated tiers before approval is
        # consulted; offering the confirm phrase would point at a dead path.
        text = instructions_for(cfg(read_only=True))
        assert "can be approved" not in text


@pytest.mark.parametrize("mode", ["manual", "auto"])
@pytest.mark.parametrize("read_only", [True, False])
def test_every_combination_is_deterministic(mode, read_only):
    config = cfg(read_only=read_only, approval={"mode": mode})
    assert instructions_for(config) == instructions_for(config)
