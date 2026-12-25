import logging
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import config
from config import (
    BLOCKED_BANDS,
    DEFAULT_AUDIT_LOG_PATH,
    DEFAULT_CONFIG,
    DEFAULT_CONFIG_PATH,
    DEFAULT_PORT,
    REGIONAL_ISM,
    ConfigError,
    _as_range,
    _require_bool,
    load_config,
)

MODULE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write(tmp_path, data, name="config.yaml"):
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(path)


class TestDefaults:
    def test_missing_safety_block_applies_defaults(self, tmp_path):
        path = _write(tmp_path, {"flipper": {"port": DEFAULT_PORT}})
        cfg = load_config(path)
        safety = cfg["safety"]
        assert safety["region"] == "US"
        assert safety["read_only"] is False
        assert safety["standing_tx"] is False
        assert safety["allowed_tx_bands"] == REGIONAL_ISM["US"]
        assert safety["human_authorized"] == []
        assert safety["blocked_band_overrides"] == []
        assert safety["approval"] == {
            "mode": "manual",
            "one_time_allowed": True,
            "require_confirm_phrase": True,
        }
        assert safety["audit_log_path"] == DEFAULT_AUDIT_LOG_PATH
        assert cfg["capture"]["max_duration_s"] == 60.0

    def test_default_config_constant_is_consistent(self):
        assert DEFAULT_CONFIG["safety"]["region"] == "US"
        assert DEFAULT_CONFIG["safety"]["allowed_tx_bands"] == REGIONAL_ISM["US"]

    def test_missing_file_uses_defaults(self, tmp_path):
        cfg = load_config(str(tmp_path / "nope.yaml"))
        assert cfg["safety"]["allowed_tx_bands"] == REGIONAL_ISM["US"]


class TestRegion:
    def test_eu_region_gets_eu_bands(self, tmp_path):
        path = _write(tmp_path, {"safety": {"region": "EU"}})
        bands = load_config(path)["safety"]["allowed_tx_bands"]
        ranges = [b["range_hz"] for b in bands]
        assert [433_050_000, 434_790_000] in ranges
        assert [863_000_000, 870_000_000] in ranges
        assert [314_000_000, 316_000_000] not in ranges
        assert [902_000_000, 928_000_000] not in ranges

    def test_invalid_region_raises(self, tmp_path):
        path = _write(tmp_path, {"safety": {"region": "XX"}})
        with pytest.raises(ConfigError) as exc:
            load_config(path)
        assert "XX" in str(exc.value)


class TestBlockedOverrides:
    def test_missing_acknowledged_dropped_and_warned(self, tmp_path, caplog):
        entry = {
            "band": "399.9-410 MHz",
            "reason": "shielded enclosure",
            "authorized_by": "jdoe",
        }
        path = _write(
            tmp_path, {"safety": {"blocked_band_overrides": [entry]}}
        )
        with caplog.at_level(logging.WARNING):
            cfg = load_config(path)
        assert cfg["safety"]["blocked_band_overrides"] == []
        assert any(
            "blocked_band_overrides" in rec.message and "dropped" in rec.message
            for rec in caplog.records
        )

    def test_complete_override_retained(self, tmp_path):
        entry = {
            "band": "399.9-410 MHz",
            "range_hz": [399_900_000, 410_000_000],
            "reason": "shielded enclosure",
            "acknowledged": True,
            "authorized_by": "jdoe",
            "authorized_at": "2026-11-12",
        }
        path = _write(
            tmp_path, {"safety": {"blocked_band_overrides": [entry]}}
        )
        cfg = load_config(path)
        assert cfg["safety"]["blocked_band_overrides"] == [entry]

    def test_override_without_range_dropped(self, tmp_path):
        entry = {
            "band": "399.9-410 MHz",
            "reason": "label only",
            "acknowledged": True,
            "authorized_by": "jdoe",
        }
        path = _write(
            tmp_path, {"safety": {"blocked_band_overrides": [entry]}}
        )
        cfg = load_config(path)
        assert cfg["safety"]["blocked_band_overrides"] == []


class TestHumanAuthorized:
    def test_missing_authorized_by_dropped(self, tmp_path, caplog):
        entry = {"range_hz": [450_000_000, 450_500_000], "note": "no owner"}
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        with caplog.at_level(logging.WARNING):
            cfg = load_config(path)
        assert cfg["safety"]["human_authorized"] == []
        assert any("authorized_by" in rec.message for rec in caplog.records)

    def test_valid_entry_retained(self, tmp_path):
        entry = {"range_hz": [450_000_000, 450_500_000], "authorized_by": "jdoe"}
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        cfg = load_config(path)
        assert cfg["safety"]["human_authorized"] == [
            {**entry, "standing": False}
        ]


class TestExplicitBands:
    def test_explicit_bands_override_regional_wholesale(self, tmp_path):
        explicit = [
            {"range_hz": [450_000_000, 450_500_000], "label": "amateur 70cm"}
        ]
        path = _write(
            tmp_path,
            {"safety": {"region": "US", "allowed_tx_bands": explicit}},
        )
        bands = load_config(path)["safety"]["allowed_tx_bands"]
        assert bands == [{**explicit[0], "standing": False}]
        assert bands != REGIONAL_ISM["US"]


class TestBlockedBands:
    def test_blocked_bands_span_expected_ranges(self):
        spans = {(low, high) for low, high, _ in BLOCKED_BANDS}
        assert (322_000_000, 335_400_000) in spans
        assert (399_900_000, 410_000_000) in spans
        assert (869_000_000, 894_000_000) in spans
        assert all(reason for _, _, reason in BLOCKED_BANDS)


class TestApprovalFlags:
    """C2: a non-bool approval flag must stop startup, never be coerced."""

    @pytest.mark.parametrize("flag", ["require_confirm_phrase", "one_time_allowed"])
    @pytest.mark.parametrize("value", ["false", "true", 0, 1, None, [True]])
    def test_non_bool_rejected(self, tmp_path, flag, value):
        path = _write(tmp_path, {"safety": {"approval": {flag: value}}})
        with pytest.raises(ConfigError):
            load_config(path)

    def test_string_false_does_not_become_true(self, tmp_path):
        path = _write(
            tmp_path,
            {"safety": {"approval": {"require_confirm_phrase": "false"}}},
        )
        with pytest.raises(ConfigError):
            load_config(path)

    def test_explicit_false_accepted_with_warning(self, tmp_path, caplog):
        path = _write(
            tmp_path,
            {
                "safety": {
                    "approval": {
                        "one_time_allowed": True,
                        "require_confirm_phrase": False,
                    }
                }
            },
        )
        with caplog.at_level(logging.WARNING):
            cfg = load_config(path)
        assert cfg["safety"]["approval"]["require_confirm_phrase"] is False
        assert any(
            "require_confirm_phrase" in rec.message for rec in caplog.records
        )

    def test_approval_not_a_mapping_raises(self, tmp_path):
        path = _write(tmp_path, {"safety": {"approval": "nope"}})
        with pytest.raises(ConfigError):
            load_config(path)

    def test_true_bools_accepted(self, tmp_path):
        path = _write(
            tmp_path,
            {"safety": {"approval": {"one_time_allowed": True, "require_confirm_phrase": True}}},
        )
        assert load_config(path)["safety"]["approval"] == {
            "mode": "manual",
            "one_time_allowed": True,
            "require_confirm_phrase": True,
        }


class TestApprovalMode:
    def test_missing_mode_defaults_to_manual(self, tmp_path):
        path = _write(tmp_path, {"safety": {"approval": {"one_time_allowed": True}}})
        assert load_config(path)["safety"]["approval"]["mode"] == "manual"

    def test_bogus_mode_raises_with_bad_value(self, tmp_path):
        path = _write(tmp_path, {"safety": {"approval": {"mode": "bogus"}}})
        with pytest.raises(ConfigError, match="bogus"):
            load_config(path)

    def test_auto_mode_accepted(self, tmp_path):
        path = _write(tmp_path, {"safety": {"approval": {"mode": "auto"}}})
        assert load_config(path)["safety"]["approval"]["mode"] == "auto"


class TestRequireBool:
    """D2-6: one strict bool convention for read_only and approval flags."""

    @pytest.mark.parametrize("value", ["false", "true", 0, 1, 0.0, [], None, {}])
    def test_non_bool_rejected(self, value):
        with pytest.raises(ConfigError, match="read_only"):
            _require_bool(value, "safety.read_only")

    def test_error_names_type_and_value(self):
        with pytest.raises(ConfigError) as exc:
            _require_bool("false", "safety.approval.one_time_allowed")
        msg = str(exc.value)
        assert "safety.approval.one_time_allowed" in msg
        assert "str" in msg
        assert "'false'" in msg

    @pytest.mark.parametrize("value", [True, False])
    def test_real_bools_accepted(self, value):
        assert _require_bool(value, "safety.read_only") is value

    @pytest.mark.parametrize(
        "text,expected",
        [("read_only: true", True), ("read_only: false", False),
         ("read_only: yes", True), ("read_only: no", False),
         ("read_only: on", True), ("read_only: off", False)],
    )
    def test_yaml_spellings_accepted_via_load(self, tmp_path, text, expected):
        path = tmp_path / "config.yaml"
        path.write_text(f"safety:\n  {text}\n", encoding="utf-8")
        assert load_config(str(path))["safety"]["read_only"] is expected

    def test_quoted_read_only_rejected(self, tmp_path):
        path = tmp_path / "config.yaml"
        path.write_text('safety:\n  read_only: "false"\n', encoding="utf-8")
        with pytest.raises(ConfigError, match="safety.read_only"):
            load_config(str(path))


class TestAsRange:
    """D2-7: strict shape, ordering, and the wildcard opt-in only."""

    @pytest.mark.parametrize(
        "entry,needle",
        [
            (None, "mapping"),
            ("[1, 2]", "mapping"),
            ([1, 2], "mapping"),
            ({}, "range_hz"),
            ({"range_hz": [1]}, "range_hz"),
            ({"range_hz": [1, 2, 3]}, "range_hz"),
            ({"range_hz": ["433000000", "434000000"]}, "ints"),
            ({"range_hz": [True, 2]}, "bools"),
            ({"range_hz": [1, False]}, "bools"),
            ({"range_hz": [928_000_000, 902_000_000]}, "reversed"),
            ({"range_hz": [433_000_000, 433_000_000]}, "zero-width"),
            ({"range_hz": [1_000_000, 2_000_000_000]}, "wildcard"),
        ],
    )
    def test_rejected_with_reason(self, entry, needle):
        rng, reason = _as_range(entry)
        assert rng is None
        assert needle in reason

    def test_wildcard_span_accepted_with_flag(self):
        entry = {"range_hz": [1_000_000, 2_000_000_000], "wildcard": True}
        assert _as_range(entry) == ([1_000_000, 2_000_000_000], None)

    def test_wildcard_false_does_not_opt_in(self):
        entry = {"range_hz": [1_000_000, 2_000_000_000], "wildcard": False}
        rng, reason = _as_range(entry)
        assert rng is None
        assert "wildcard" in reason

    def test_ordinary_range_accepted(self):
        assert _as_range({"range_hz": [450_000_000, 450_500_000]}) == (
            [450_000_000, 450_500_000],
            None,
        )

    def test_int_subclass_rejected_as_bool(self):
        rng, reason = _as_range({"range_hz": [433_000_000, True]})
        assert rng is None and "bools" in reason

    @pytest.mark.parametrize(
        "field", ["human_authorized", "blocked_band_overrides"]
    )
    def test_reversed_entry_dropped_with_warning(self, tmp_path, caplog, field):
        entry = {
            "range_hz": [928_000_000, 902_000_000],
            "authorized_by": "jdoe",
            "acknowledged": True,
            "reason": "typo",
        }
        path = _write(tmp_path, {"safety": {field: [entry]}})
        with caplog.at_level(logging.WARNING):
            cfg = load_config(path)
        assert cfg["safety"][field] == []
        assert any("reversed" in rec.message for rec in caplog.records)

    def test_reversed_explicit_band_raises(self, tmp_path):
        path = _write(
            tmp_path,
            {"safety": {"allowed_tx_bands": [{"range_hz": [928_000_000, 902_000_000]}]}},
        )
        with pytest.raises(ConfigError, match="allowed_tx_bands\\[0\\]"):
            load_config(path)

    def test_wildcard_entry_retained(self, tmp_path):
        entry = {
            "range_hz": [1_000_000, 2_000_000_000],
            "wildcard": True,
            "authorized_by": "jdoe",
        }
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        cfg = load_config(path)
        assert cfg["safety"]["human_authorized"][0]["range_hz"] == [
            1_000_000,
            2_000_000_000,
        ]


class TestNoAliasing:
    """D2-8: mutating a returned config must not leak into the next load."""

    def test_mutating_returned_bands_does_not_affect_next_load(self):
        first = load_config()
        bands = first["safety"]["allowed_tx_bands"]
        bands[0]["range_hz"][0] = 1
        bands.append({"range_hz": [1, 2], "label": "bogus"})
        first["safety"]["approval"]["mode"] = "auto"

        second = load_config()
        assert second["safety"]["allowed_tx_bands"] == list(REGIONAL_ISM["US"])
        assert second["safety"]["allowed_tx_bands"][0]["range_hz"] == [
            314_000_000,
            316_000_000,
        ]
        assert second["safety"]["approval"]["mode"] == "manual"

    def test_regional_ism_view_is_immutable(self):
        with pytest.raises(TypeError):
            REGIONAL_ISM["US"] = []

    def test_default_config_bands_do_not_alias_regional_ism(self):
        assert (
            DEFAULT_CONFIG["safety"]["allowed_tx_bands"][0]
            is not REGIONAL_ISM["US"][0]
        )


class TestPathResolution:
    """D4b-2: one resolver; relative paths anchor at the module directory."""

    def test_default_config_path_is_module_relative(self):
        # conftest repoints `DEFAULT_CONFIG_PATH` so tests never read the
        # developer's real config; assert the resolution rule directly.
        assert config._module_relative("config.yaml") == os.path.join(
            MODULE_DIR, "config.yaml"
        )
        assert config._module_relative("/abs/config.yaml") == "/abs/config.yaml"

    def test_default_audit_path_is_module_relative(self):
        assert DEFAULT_AUDIT_LOG_PATH == os.path.join(
            MODULE_DIR, "flipper_audit.log"
        )

    def test_relative_audit_path_resolves_against_module_dir(self, tmp_path):
        path = _write(tmp_path, {"safety": {"audit_log_path": "my_audit.log"}})
        cfg = load_config(path)
        assert cfg["safety"]["audit_log_path"] == os.path.join(
            MODULE_DIR, "my_audit.log"
        )

    def test_absolute_audit_path_stays_absolute(self, tmp_path):
        absolute = str(tmp_path / "elsewhere.log")
        path = _write(tmp_path, {"safety": {"audit_log_path": absolute}})
        assert load_config(path)["safety"]["audit_log_path"] == absolute


class TestMissingFile:
    """D5-23: a clean clone has no config.yaml; defaults must still apply."""

    def test_nonexistent_path_returns_defaults(self, tmp_path):
        cfg = load_config(str(tmp_path / "does-not-exist.yaml"))
        assert cfg["safety"]["region"] == "US"
        assert cfg["safety"]["read_only"] is False
        assert cfg["safety"]["allowed_tx_bands"] == list(REGIONAL_ISM["US"])
        assert cfg["safety"]["approval"] == {
            "mode": "manual",
            "one_time_allowed": True,
            "require_confirm_phrase": True,
        }


class TestDefaultPort:
    """D4b-5: `/dev/ttyACM0` has one source."""

    def test_default_flipper_port_uses_constant(self):
        assert DEFAULT_CONFIG["flipper"]["port"] == DEFAULT_PORT

    def test_literal_not_duplicated_outside_config(self):
        offenders = []
        for name in os.listdir(MODULE_DIR):
            if not name.endswith(".py") or name == "config.py":
                continue
            with open(os.path.join(MODULE_DIR, name), encoding="utf-8") as fh:
                if DEFAULT_PORT in fh.read():
                    offenders.append(name)
        assert offenders == []


class TestGatedStreamCaps:
    def test_defaults(self):
        config = load_config(str(tmp_path / "missing.yaml")) if False else None
        from config import _normalize

        safety = _normalize({})["safety"]
        assert safety["gated_stream_standing_max_s"] == 300.0
        assert safety["gated_stream_max_s"] is None

    def test_null_ceiling_and_custom_standing(self):
        from config import _normalize

        safety = _normalize(
            {"safety": {"gated_stream_standing_max_s": 60, "gated_stream_max_s": None}}
        )["safety"]
        assert safety["gated_stream_standing_max_s"] == 60.0
        assert safety["gated_stream_max_s"] is None

    @pytest.mark.parametrize("value", [0, -1, "300", True])
    def test_invalid_values_raise(self, value):
        from config import ConfigError, _normalize

        with pytest.raises(ConfigError):
            _normalize({"safety": {"gated_stream_standing_max_s": value}})


class TestStandingTx:
    def test_default_is_false(self):
        from config import _normalize

        assert _normalize({})["safety"]["standing_tx"] is False

    def test_true_accepted(self):
        from config import _normalize

        assert _normalize({"safety": {"standing_tx": True}})["safety"][
            "standing_tx"
        ] is True

    @pytest.mark.parametrize("value", ["false", "true", 0, 1, None, []])
    def test_non_bool_rejected(self, value):
        from config import _normalize

        with pytest.raises(ConfigError, match="safety.standing_tx"):
            _normalize({"safety": {"standing_tx": value}})


class TestPerBandStanding:
    def test_regional_defaults_are_tagged_and_not_standing(self):
        for bands in REGIONAL_ISM.values():
            for entry in bands:
                assert entry["source"] == "regional_default"
                assert entry["standing"] is False

    def test_explicit_band_defaults_missing_standing_to_false(self, tmp_path):
        entry = {"range_hz": [450_000_000, 450_500_000]}
        path = _write(tmp_path, {"safety": {"allowed_tx_bands": [entry]}})
        band = load_config(path)["safety"]["allowed_tx_bands"][0]
        assert band["standing"] is False
        assert "source" not in band

    def test_explicit_band_standing_true_preserved(self, tmp_path):
        entry = {"range_hz": [450_000_000, 450_500_000], "standing": True}
        path = _write(tmp_path, {"safety": {"allowed_tx_bands": [entry]}})
        assert load_config(path)["safety"]["allowed_tx_bands"][0]["standing"] is True

    @pytest.mark.parametrize("value", ["true", 1, None, []])
    def test_explicit_band_non_bool_standing_rejected(self, tmp_path, value):
        entry = {"range_hz": [450_000_000, 450_500_000], "standing": value}
        path = _write(tmp_path, {"safety": {"allowed_tx_bands": [entry]}})
        with pytest.raises(ConfigError, match="allowed_tx_bands\\[0\\].standing"):
            load_config(path)

    def test_human_authorized_standing_defaults_false(self, tmp_path):
        entry = {"range_hz": [450_000_000, 450_500_000], "authorized_by": "jdoe"}
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        assert load_config(path)["safety"]["human_authorized"][0]["standing"] is False

    def test_human_authorized_standing_true_preserved(self, tmp_path):
        entry = {
            "range_hz": [450_000_000, 450_500_000],
            "authorized_by": "jdoe",
            "standing": True,
        }
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        assert load_config(path)["safety"]["human_authorized"][0]["standing"] is True

    @pytest.mark.parametrize("value", ["true", 1, None, []])
    def test_human_authorized_non_bool_standing_rejected(self, tmp_path, value):
        entry = {
            "range_hz": [450_000_000, 450_500_000],
            "authorized_by": "jdoe",
            "standing": value,
        }
        path = _write(tmp_path, {"safety": {"human_authorized": [entry]}})
        with pytest.raises(ConfigError, match="human_authorized\\[0\\].standing"):
            load_config(path)


class TestCaptureConfig:
    def test_default_is_sixty(self):
        from config import _normalize

        assert _normalize({})["capture"]["max_duration_s"] == 60.0

    def test_null_means_no_cap(self):
        from config import _normalize

        assert _normalize({"capture": {"max_duration_s": None}})["capture"][
            "max_duration_s"
        ] is None

    def test_custom_positive_number(self):
        from config import _normalize

        assert _normalize({"capture": {"max_duration_s": 12.5}})["capture"][
            "max_duration_s"
        ] == 12.5

    @pytest.mark.parametrize("value", [0, -1, "60", True, []])
    def test_invalid_values_raise(self, value):
        from config import _normalize

        with pytest.raises(ConfigError, match="capture.max_duration_s"):
            _normalize({"capture": {"max_duration_s": value}})

    def test_capture_must_be_a_mapping(self):
        from config import _normalize

        with pytest.raises(ConfigError, match="'capture' must be a mapping"):
            _normalize({"capture": []})


class TestOverrideCoverageWarnings:
    def test_narrow_override_warns(self, caplog):
        entry = {
            "range_hz": [405_900_000, 406_100_000],
            "reason": "test",
            "acknowledged": True,
            "authorized_by": "jdoe",
        }
        with caplog.at_level("WARNING"):
            config._normalize({"safety": {"blocked_band_overrides": [entry]}})
        assert "covers only" in caplog.text

    def test_non_intersecting_override_warns(self, caplog):
        entry = {
            "range_hz": [100_000_000, 200_000_000],
            "reason": "test",
            "acknowledged": True,
            "authorized_by": "jdoe",
        }
        with caplog.at_level("WARNING"):
            config._normalize({"safety": {"blocked_band_overrides": [entry]}})
        assert "does not intersect" in caplog.text

    def test_whole_band_override_does_not_warn(self, caplog):
        entry = {
            "range_hz": [399_900_000, 410_000_000],
            "reason": "test",
            "acknowledged": True,
            "authorized_by": "jdoe",
        }
        with caplog.at_level("WARNING"):
            config._normalize({"safety": {"blocked_band_overrides": [entry]}})
        assert "covers only" not in caplog.text
        assert "does not intersect" not in caplog.text
