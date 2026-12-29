"""Spectrum executor lifecycle tests with an in-memory backend."""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import RESTRICTED_OBSERVE, SENSITIVE_OBSERVE  # noqa: E402
from spectrum import (  # noqa: E402
    FAP_DATA_DIR,
    FAP_DISPLAY_NAME,
    FAP_MD5_V100,
    FAP_PATH,
    FAP_POINTER,
    SpectrumExecutor,
    SpectrumPolicy,
    build_request,
    format_config,
)

TEST_POLICY = SpectrumPolicy(tuple(RESTRICTED_OBSERVE), tuple(SENSITIVE_OBSERVE))


class FakeBackend:
    def __init__(self):
        self.connected = True
        self.files = {FAP_PATH: "fap-bytes"}
        self.dirs = {"/ext/apps_data"}
        self.fap_md5 = FAP_MD5_V100
        self.firmware = "1.3.4"
        self.active_task = None
        self.app_id = None
        self.calls = []
        self.stat_unknown = set()

    def is_connected(self):
        return self.connected

    def active_task_id(self):
        return self.active_task

    def device_info(self, refresh=False):
        return {"success": True, "firmware_version": self.firmware}

    def stat(self, path):
        if path in self.stat_unknown:
            return {}
        if path in self.files:
            return {"exists": True, "kind": "file", "size": len(self.files[path])}
        if path in self.dirs:
            return {"exists": True, "kind": "directory"}
        return {"exists": False}

    def read(self, path):
        return self.files[path]

    def md5(self, path):
        return self.fap_md5

    def mkdir(self, path):
        self.calls.append(("mkdir", path))
        self.dirs.add(path)
        return {"success": True}

    def write(self, path, content):
        self.calls.append(("write", path, content))
        self.files[path] = content
        return {"success": True}

    def remove(self, path):
        self.calls.append(("remove", path))
        self.files.pop(path, None)
        return {"success": True}

    def launch(self, app_id):
        self.calls.append(("launch", app_id))
        self.app_id = app_id
        return {"success": True}

    def close(self, app_id):
        self.calls.append(("close", app_id))
        if self.app_id != app_id:
            return {"success": False, "status": "app_identity_unknown"}
        self.app_id = None
        return {"success": True}

    def current_app(self):
        if self.app_id is None:
            return {"state": "app_absent"}
        return {"state": "app", "app_id": self.app_id}


@pytest.fixture
def backend():
    return FakeBackend()


@pytest.fixture
def executor(backend):
    return SpectrumExecutor(
        backend,
        run_id_factory=lambda: "20261226-abc123",
        clock=lambda: 100.0,
        policy=TEST_POLICY,
        allow_development=True,
    )


def start(executor, **overrides):
    values = dict(
        start_hz=387_000_000,
        end_hz=399_899_999,
        step_hz=250_000,
        dwell_ms=2,
        preset="ook650",
    )
    values.update(overrides)
    return executor.start(**values)


def scan_text(run_id="20261226-abc123", done=True, points=52):
    req = build_request(387_000_000, 399_899_999, 250_000, 2, "ook650", policy=TEST_POLICY)
    rows = "\n".join(f"{f},-90.0" for f in req.frequencies)
    footer = f"\n# done points={points} skipped=0 elapsed_ms=1200\n" if done else "\n"
    return (
        f"# agentflipper-spectrum fap=1.0.0 runid={run_id} "
        f"start_hz=387000000 end_hz=399899999 step_hz=250000 dwell_ms=2 "
        f"preset=ook650\n"
        "freq_hz,rssi_dbm\n"
        f"{rows}{footer}"
    )


class TestStart:
    def test_start_creates_directory_config_pointer_and_launch(self, executor, backend):
        result = start(executor)
        assert result["success"] is True
        assert result["status"] == "running"
        assert result["run_id"] == "20261226-abc123"
        assert backend.files[FAP_POINTER] == "20261226-abc123"
        config = backend.files[f"{FAP_DATA_DIR}/config-20261226-abc123.txt"]
        assert config == format_config(build_request(387_000_000, 399_899_999, policy=TEST_POLICY))
        assert backend.app_id == "subghz_spectrum"
        assert backend.calls[0] == ("mkdir", FAP_DATA_DIR)
        assert ("launch", "subghz_spectrum") in backend.calls

    def test_start_missing_app_refused(self, executor, backend):
        del backend.files[FAP_PATH]
        result = start(executor)
        assert result["code"] == "app_missing"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_hash_mismatch_refused(self, executor, backend):
        backend.fap_md5 = "bad"
        result = start(executor)
        assert result["code"] == "integrity_mismatch"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_firmware_mismatch_refused(self, executor, backend):
        backend.firmware = "1.5.1"
        result = start(executor)
        assert result["code"] == "unsupported_firmware"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_active_task_refused(self, executor, backend):
        backend.active_task = "task_1"
        result = start(executor)
        assert result["code"] == "device_busy"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_other_app_refused(self, executor, backend):
        backend.app_id = "Clock"
        result = start(executor)
        assert result["code"] == "app_busy"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_existing_config_refused(self, executor, backend):
        backend.files[f"{FAP_DATA_DIR}/config-20261226-abc123.txt"] = "old"
        result = start(executor)
        assert result["code"] == "config_write_failed"
        assert backend.files[f"{FAP_DATA_DIR}/config-20261226-abc123.txt"] == "old"

    def test_v100_requires_development_opt_in(self, backend):
        executor = SpectrumExecutor(
            backend,
            run_id_factory=lambda: "20261226-abc123",
            clock=lambda: 100.0,
            policy=TEST_POLICY,
        )
        result = start(executor)
        assert result["code"] == "development_artifact"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_start_active_run_refused(self, executor, backend):
        started = start(executor)
        backend.app_id = None
        result = start(executor)
        assert result["code"] == "device_busy"
        assert started["run_id"] == "20261226-abc123"

    def test_unknown_stat_refused(self, executor, backend):
        backend.stat_unknown.add(FAP_DATA_DIR)
        result = start(executor)
        assert result["code"] == "storage_error"
        assert ("launch", "subghz_spectrum") not in backend.calls

    def test_run_id_traversal_refused(self, backend):
        executor = SpectrumExecutor(
            backend,
            run_id_factory=lambda: "../evil",
            clock=lambda: 100.0,
            policy=TEST_POLICY,
            allow_development=True,
        )
        result = start(executor)
        assert result["code"] == "invalid_parameter"
        assert not any(call[0] == "launch" for call in backend.calls)

    def test_start_existing_pointer_is_replaced(self, executor, backend):
        backend.files[FAP_POINTER] = "old-run"
        result = start(executor)
        assert result["success"] is True
        assert ("remove", FAP_POINTER) in backend.calls
        assert backend.files[FAP_POINTER] == "20261226-abc123"

    def test_sensitive_v100_refused_before_writes(self, executor, backend):
        result = start(executor, start_hz=399_900_000, end_hz=410_000_000)
        assert result["code"] == "sensitive_not_supported_by_fap"
        assert not any(call[0] in ("write", "mkdir", "launch") for call in backend.calls)


class TestStatus:
    def test_complete_with_app_absent(self, executor, backend):
        started = start(executor)
        backend.app_id = None
        backend.files[f"{FAP_DATA_DIR}/scan-20261226-abc123.csv"] = scan_text()
        result = executor.status(started["run_id"])
        assert result["status"] == "complete"
        assert result["points"] == 52
        assert result["artifact_path"].endswith("scan-20261226-abc123.csv")

    def test_empty_scan_is_starting_or_partial(self, executor, backend):
        started = start(executor)
        backend.files[f"{FAP_DATA_DIR}/scan-20261226-abc123.csv"] = ""
        running = executor.status(started["run_id"])
        assert running["status"] == "starting"
        backend.app_id = None
        partial = executor.status(started["run_id"])
        assert partial["status"] == "partial"

    def test_short_dwell_scan_is_not_timed_out_at_six_seconds(self, executor, backend):
        now = [100.0]
        executor._clock = lambda: now[0]
        started = start(executor)
        now[0] = 106.0
        result = executor.status(started["run_id"])
        assert result["status"] in ("starting", "partial")

    def test_partial_when_done_missing(self, executor, backend):
        started = start(executor)
        backend.app_id = None
        backend.files[f"{FAP_DATA_DIR}/scan-20261226-abc123.csv"] = scan_text(done=False)
        result = executor.status(started["run_id"])
        assert result["status"] == "partial"

    def test_timeout_does_not_close_app(self, executor, backend):
        starts = []
        now = [100.0]
        executor._clock = lambda: now[0]
        started = start(executor)
        now[0] = 1_000.0
        result = executor.status(started["run_id"])
        assert result["status"] == "timeout_due"
        assert not any(call[0] == "close" for call in backend.calls)

    def test_legacy_fixed_error_file_is_failed(self, executor, backend):
        started = start(executor)
        backend.files[f"{FAP_DATA_DIR}/scan-error.csv"] = "# error=missing_config\n"
        result = executor.status(started["run_id"])
        assert result["status"] == "failed"
        assert result["error"] == "missing_config"


class TestStop:
    def test_stop_closes_fixed_app(self, executor, backend):
        started = start(executor)
        result = executor.stop(started["run_id"])
        assert result["status"] == "stopped"
        assert ("close", "subghz_spectrum") in backend.calls
        assert backend.app_id is None

    def test_stop_accepts_display_name_identity(self, executor, backend):
        start(executor)
        backend.app_id = FAP_DISPLAY_NAME
        result = executor.stop("20261226-abc123")
        assert result["status"] == "stopped"
        assert ("close", FAP_DISPLAY_NAME) in backend.calls

    def test_stop_is_idempotent(self, executor, backend):
        started = start(executor)
        backend.app_id = None
        result = executor.stop(started["run_id"])
        assert result["status"] == "not_running"

    def test_stop_refuses_wrong_app(self, executor, backend):
        started = start(executor)
        backend.app_id = "Clock"
        result = executor.stop(started["run_id"])
        assert result["code"] == "app_identity_unknown"
        assert not any(call[0] == "close" for call in backend.calls)

    def test_stop_without_run_id_cleans_orphan(self, executor, backend):
        backend.app_id = "subghz_spectrum"
        result = executor.stop()
        assert result["status"] == "stopped"
        assert ("close", "subghz_spectrum") in backend.calls

    def test_stop_without_run_id_refuses_other_app(self, executor, backend):
        backend.app_id = "Clock"
        result = executor.stop()
        assert result["code"] == "app_identity_unknown"
        assert not any(call[0] == "close" for call in backend.calls)
