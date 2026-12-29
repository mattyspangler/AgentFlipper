"""Pure spectrum policy, config, CSV, and peak tests."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import RESTRICTED_OBSERVE, SENSITIVE_OBSERVE  # noqa: E402
from spectrum import (  # noqa: E402
    SpectrumParseError,
    SpectrumPolicy,
    SpectrumValidationError,
    build_request,
    compute_peaks,
    expected_points,
    format_config,
    new_run_id,
    parse_error_csv,
    parse_scan_csv,
)

TEST_POLICY = SpectrumPolicy(tuple(RESTRICTED_OBSERVE), tuple(SENSITIVE_OBSERVE))


def request(**overrides):
    values = dict(
        start_hz=387_000_000,
        end_hz=399_899_999,
        step_hz=250_000,
        dwell_ms=2,
        preset="ook650",
        sensitive_supported=True,
        policy=TEST_POLICY,
    )
    values.update(overrides)
    return build_request(**values)


class TestRequestPolicy:
    def test_valid_range_inside_one_segment(self):
        req = request()
        assert req.points == expected_points(387_000_000, 399_899_999, 250_000)
        assert req.points == 52
        assert req.sensitive is False
        assert req.dwell_ms == 2

    def test_policy_argument_is_required(self):
        with pytest.raises(TypeError):
            build_request(387_000_000, 399_899_999, 250_000, 2, "ook650")

    def test_sensitive_range_is_flagged(self):
        req = request(start_hz=399_900_000, end_hz=410_000_000)
        assert req.sensitive is True

    def test_v100_sensitive_refused(self):
        with pytest.raises(SpectrumValidationError) as exc:
            request(start_hz=399_900_000, end_hz=410_000_000, sensitive_supported=False)
        assert exc.value.code == "sensitive_not_supported_by_fap"

    def test_restricted_range_refused(self):
        with pytest.raises(SpectrumValidationError) as exc:
            request(start_hz=869_000_000, end_hz=894_000_000)
        assert exc.value.code == "restricted_range"

    def test_range_crossing_cc1101_gap_refused(self):
        with pytest.raises(SpectrumValidationError) as exc:
            request(start_hz=348_000_000, end_hz=387_000_000)
        assert exc.value.code == "range_spans_gap"

    def test_duration_cap_is_enforced(self, monkeypatch):
        import spectrum
        monkeypatch.setattr(spectrum, "MAX_DURATION_S", 1)
        with pytest.raises(SpectrumValidationError) as exc:
            request(dwell_ms=50)
        assert exc.value.code == "duration_too_long"

    def test_point_cap_is_enforced(self, monkeypatch):
        import spectrum
        monkeypatch.setattr(spectrum, "MAX_POINTS", 10)
        with pytest.raises(SpectrumValidationError) as exc:
            request()
        assert exc.value.code == "too_many_points"

    def test_dwell_and_step_bounds(self):
        for code, kwargs in (
            ("invalid_parameter", {"dwell_ms": 0}),
            ("invalid_parameter", {"dwell_ms": 51}),
            ("invalid_parameter", {"step_hz": 49_999}),
            ("invalid_parameter", {"step_hz": 5_000_001}),
            ("invalid_parameter", {"preset": "gfsk"}),
            ("invalid_parameter", {"start_hz": 400_000_000, "end_hz": 399_000_000}),
        ):
            with pytest.raises(SpectrumValidationError) as exc:
                request(**kwargs)
            assert exc.value.code == code

    def test_config_contains_exact_keys(self):
        assert format_config(request()).splitlines() == [
            "start_hz=387000000",
            "end_hz=399899999",
            "step_hz=250000",
            "dwell_ms=2",
            "preset=ook650",
        ]

    def test_run_id_is_path_safe_and_bounded(self):
        run_id = new_run_id(now=0, token="abcdef123456")
        assert run_id == "19700101T000000Z-abcdef123456"
        assert len(run_id) <= 32
        assert all(c.isalnum() or c in "-_." for c in run_id)

    def test_run_id_defaults_to_current_time(self):
        run_id = new_run_id(token="abcdef123456")
        assert not run_id.startswith("1970")
        assert run_id.endswith("-abcdef123456")


class TestCsv:
    def header(self, req, run_id="20261226-abc123", fap="1.0.0"):
        return (
            f"# agentflipper-spectrum fap={fap} runid={run_id} "
            f"start_hz={req.start_hz} end_hz={req.end_hz} step_hz={req.step_hz} "
            f"dwell_ms={req.dwell_ms} preset={req.preset}\n"
            "freq_hz,rssi_dbm\n"
        )

    def complete(self, req, run_id="20261226-abc123"):
        rows = "\n".join(f"{f},-{90 + (i % 3)}.0" for i, f in enumerate(req.frequencies))
        return (
            self.header(req, run_id)
            + rows
            + f"\n# done points={req.points} skipped=0 elapsed_ms=1234\n"
        )

    def test_complete_csv(self):
        req = request()
        parsed = parse_scan_csv(self.complete(req), req, "app_absent")
        assert parsed["status"] == "complete"
        assert parsed["points"] == 52
        assert parsed["run_id"] == "20261226-abc123"
        assert len(parsed["rows"]) == 52
        assert parsed["skipped"] == 0

    def test_missing_done_with_absent_app_is_partial(self):
        req = request()
        text = self.header(req) + f"{req.start_hz},-90.0\n"
        parsed = parse_scan_csv(text, req, "app_absent")
        assert parsed["status"] == "partial"

    def test_missing_done_with_running_app_is_running(self):
        req = request()
        text = self.header(req) + f"{req.start_hz},-90.0\n"
        parsed = parse_scan_csv(text, req, "app_running")
        assert parsed["status"] == "running"

    def test_missing_done_with_unknown_app_is_cleanup_required(self):
        req = request()
        text = self.header(req) + f"{req.start_hz},-90.0\n"
        parsed = parse_scan_csv(text, req, "app_unknown")
        assert parsed["status"] == "cleanup_required"

    def test_header_mismatch_refused(self):
        req = request()
        text = self.complete(req).replace("start_hz=387000000", "start_hz=388000000")
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(text, req, "app_absent")
        assert exc.value.code == "header_mismatch"

    def test_nonfinite_rssi_refused(self):
        req = request()
        text = self.header(req) + "387000000,nan\n"
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(text, req, "app_absent")
        assert exc.value.code == "unexpected_row"

    def test_wrong_run_id_refused(self):
        req = request()
        text = self.complete(req)
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(
                text,
                req,
                "app_absent",
                expected_run_id="wrong-run",
                expected_fap="1.0.0",
            )
        assert exc.value.code == "header_mismatch"

    def test_wrong_fap_version_refused(self):
        req = request()
        text = self.complete(req)
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(
                text,
                req,
                "app_absent",
                expected_run_id="20261226-abc123",
                expected_fap="9.9.9",
            )
        assert exc.value.code == "header_mismatch"

    def test_row_outside_range_refused(self):
        req = request()
        text = self.complete(req).replace("387000000,-90.0", "300000000,-90.0", 1)
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(text, req, "app_absent")
        assert exc.value.code == "unexpected_row"

    def test_zero_points_refused(self):
        req = request()
        text = self.header(req) + "# done points=0 skipped=0 elapsed_ms=1\n"
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(text, req, "app_absent")
        assert exc.value.code == "unexpected_points"

    def test_done_count_mismatch_refused(self):
        req = request()
        text = self.complete(req).replace("points=52", "points=51")
        with pytest.raises(SpectrumParseError) as exc:
            parse_scan_csv(text, req, "app_absent")
        assert exc.value.code == "unexpected_points"

    def test_inline_error_is_failed(self):
        req = request()
        text = self.header(req) + "# error=subghz_device_unavailable\n"
        parsed = parse_scan_csv(text, req, "app_absent")
        assert parsed["status"] == "failed"
        assert parsed["error"] == "subghz_device_unavailable"

    def test_run_error_csv_requires_runid(self):
        req = request()
        text = (
            "# agentflipper-spectrum-error fap=1.0.1 runid=20261226-abc123\n"
            "# error=missing_config\n"
        )
        assert parse_error_csv(text, "20261226-abc123")["error"] == "missing_config"
        with pytest.raises(SpectrumParseError) as exc:
            parse_error_csv(text, "20261226-other")
        assert exc.value.code == "header_mismatch"


class TestPeaks:
    def test_baseline_and_merge(self):
        req = request(
            start_hz=387_000_000,
            end_hz=389_000_000,
            step_hz=250_000,
        )
        rows = [
            (387_000_000, -98.0),
            (387_250_000, -99.0),
            (387_500_000, -97.0),
            (387_750_000, -96.0),
            (388_000_000, -70.0),
            (388_250_000, -69.0),
            (388_500_000, -95.0),
            (388_750_000, -94.0),
            (389_000_000, -93.0),
        ]
        peaks = compute_peaks(rows, req)
        assert len(peaks) == 1
        assert peaks[0]["peak_hz"] == 388_250_000
        assert peaks[0]["peak_rssi_dbm"] == -69.0
        assert peaks[0]["above_baseline_db"] > 6

    def test_p95_is_nearest_rank_for_100(self):
        req = request()
        rows = [(387_000_000, float(i)) for i in range(100)]
        peaks = compute_peaks(rows, req)
        assert peaks[0]["p95_dbm"] == 94.0

    def test_p95_is_nearest_rank_for_52(self):
        req = request()
        rows = [(387_000_000, float(i)) for i in range(52)]
        peaks = compute_peaks(rows, req)
        assert peaks[0]["p95_dbm"] == 49.0

    def test_window_stats_include_baseline_without_peaks(self):
        from spectrum import compute_window_stats
        req = request()
        rows = [(f, -90.0) for f in req.frequencies]
        stats = compute_window_stats(rows, req)
        assert stats[0]["baseline_dbm"] == -90.0
        assert stats[0]["p95_dbm"] == -90.0
        assert stats[0]["peaks"] == 0
