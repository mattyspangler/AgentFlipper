"""Fixed subghz_spectrum FAP contract: policy, config, CSV, peaks.

Pure host-side helpers. Device I/O and privileged launch live elsewhere.
"""

from __future__ import annotations

import math
import re
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Sequence, Tuple


FAP_APP_ID = "subghz_spectrum"
FAP_DISPLAY_NAME = "Spectrum CSV"
FAP_PATH = "/ext/apps/Tools/subghz_spectrum.fap"
FAP_ALIASES = (FAP_APP_ID, FAP_DISPLAY_NAME, FAP_PATH, "subghz_spectrum.fap")
FAP_DATA_DIR = "/ext/apps_data/subghz_spectrum"
FAP_POINTER = f"{FAP_DATA_DIR}/current.txt"
FAP_VERSION = "1.0.0"
FAP_API = 86
FAP_TARGET = 7
FAP_MD5_V100 = "edb029d4457f15a2921de177295ceeda"
FAP_SHA256_V100 = "706d807a754cf52e4cfdbfdba0ad616c0ca14af0e3279b2d75374bcfb6da75ab"

PRESETS = ("ook270", "ook650", "2fsk238", "2fsk476", "msk")
STEP_MIN_HZ = 50_000
STEP_MAX_HZ = 5_000_000
DWELL_MIN_MS = 1
DWELL_MAX_MS = 50
MAX_POINTS = 8_000
MAX_DURATION_S = 120

# FAP windows, not the wider safety probe windows.
CC1101_WINDOWS: Tuple[Tuple[int, int], ...] = (
    (300_000_000, 348_000_000),
    (387_000_000, 464_000_000),
    (779_000_000, 928_000_000),
)

FAP_CAPABILITIES = {
    FAP_MD5_V100: {
        "version": "1.0.0",
        "sha256": FAP_SHA256_V100,
        "sensitive": False,
        "production": False,
        "error_layout": "legacy",
        "api": FAP_API,
        "target": FAP_TARGET,
    },
}

_HEADER = re.compile(
    r"^# agentflipper-spectrum fap=(?P<fap>\S+) runid=(?P<runid>\S+) "
    r"start_hz=(?P<start>\d+) end_hz=(?P<end>\d+) step_hz=(?P<step>\d+) "
    r"dwell_ms=(?P<dwell>\d+) preset=(?P<preset>\S+)$"
)
_DONE = re.compile(r"^# done points=(?P<points>\d+) skipped=(?P<skipped>\d+) elapsed_ms=(?P<elapsed>\d+)$")
_ERROR = re.compile(r"^# error=(?P<error>[A-Za-z0-9_]+)")
_ERROR_HEADER = re.compile(
    r"^# agentflipper-spectrum-error fap=(?P<fap>\S+) runid=(?P<runid>\S+)$"
)


class SpectrumValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class SpectrumParseError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class SpectrumPolicy:
    restricted: Tuple[Tuple[int, int, str], ...] = ()
    sensitive: Tuple[Tuple[int, int, str], ...] = ()


@dataclass(frozen=True)
class SpectrumRequest:
    start_hz: int
    end_hz: int
    step_hz: int
    dwell_ms: int
    preset: str
    points: int
    sensitive: bool
    segment: Tuple[int, int]

    @property
    def frequencies(self) -> List[int]:
        return [self.start_hz + i * self.step_hz for i in range(self.points)]


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def expected_points(start_hz: int, end_hz: int, step_hz: int) -> int:
    if not (_is_int(start_hz) and _is_int(end_hz) and _is_int(step_hz)):
        raise SpectrumValidationError("invalid_parameter", "frequencies and step must be integers")
    if step_hz <= 0 or end_hz < start_hz:
        raise SpectrumValidationError("invalid_parameter", "range/step are invalid")
    return (end_hz - start_hz) // step_hz + 1


def _overlaps(low: int, high: int, band: Tuple[int, int, str]) -> bool:
    return low <= band[1] and high >= band[0]


def _subtract_range(
    segments: Sequence[Tuple[int, int]], low: int, high: int
) -> List[Tuple[int, int]]:
    result: List[Tuple[int, int]] = []
    for seg_low, seg_high in segments:
        if high < seg_low or low > seg_high:
            result.append((seg_low, seg_high))
            continue
        if low > seg_low:
            result.append((seg_low, low - 1))
        if high < seg_high:
            result.append((high + 1, seg_high))
    return result


def allowed_segments(policy: SpectrumPolicy) -> List[Tuple[int, int]]:
    """CC1101 windows minus restricted-observe bands; sensitive stays allowed."""
    segments: List[Tuple[int, int]] = list(CC1101_WINDOWS)
    for low, high, _reason in policy.restricted:
        segments = _subtract_range(segments, low, high)
    return segments


def _contains_window_range(start_hz: int, end_hz: int) -> bool:
    return any(low <= start_hz and end_hz <= high for low, high in CC1101_WINDOWS)


def build_request(
    start_hz: int,
    end_hz: int,
    step_hz: int = 250_000,
    dwell_ms: int = 2,
    preset: str = "ook650",
    *,
    policy: SpectrumPolicy,
    sensitive_supported: bool = True,
) -> SpectrumRequest:
    if not all(_is_int(v) for v in (start_hz, end_hz, step_hz, dwell_ms)):
        raise SpectrumValidationError("invalid_parameter", "frequencies, step, and dwell must be integers")
    if start_hz < 0 or end_hz < start_hz:
        raise SpectrumValidationError("invalid_parameter", "start_hz must be <= end_hz")
    if not (STEP_MIN_HZ <= step_hz <= STEP_MAX_HZ):
        raise SpectrumValidationError("invalid_parameter", "step_hz must be 50 kHz..5 MHz")
    if not (DWELL_MIN_MS <= dwell_ms <= DWELL_MAX_MS):
        raise SpectrumValidationError("invalid_parameter", "dwell_ms must be 1..50")
    if preset not in PRESETS:
        raise SpectrumValidationError("invalid_parameter", "unknown preset")
    if not _contains_window_range(start_hz, end_hz):
        raise SpectrumValidationError("range_spans_gap", "range is outside one CC1101 window")

    for band in policy.restricted:
        if _overlaps(start_hz, end_hz, band):
            raise SpectrumValidationError("restricted_range", f"restricted observe band: {band[2]}")

    segment = next(
        (
            (low, high)
            for low, high in allowed_segments(policy)
            if low <= start_hz and end_hz <= high
        ),
        None,
    )
    if segment is None:
        raise SpectrumValidationError(
            "range_spans_gap", "range crosses a gap or restricted segment"
        )

    sensitive = any(_overlaps(start_hz, end_hz, band) for band in policy.sensitive)
    if sensitive and not sensitive_supported:
        raise SpectrumValidationError(
            "sensitive_not_supported_by_fap",
            "the installed FAP version does not support sensitive-band scans",
        )

    points = expected_points(start_hz, end_hz, step_hz)
    if points > MAX_POINTS:
        raise SpectrumValidationError("too_many_points", f"points exceed {MAX_POINTS}")
    if points * dwell_ms / 1000.0 > MAX_DURATION_S:
        raise SpectrumValidationError(
            "duration_too_long", f"estimated duration exceeds {MAX_DURATION_S}s"
        )

    return SpectrumRequest(
        start_hz=start_hz,
        end_hz=end_hz,
        step_hz=step_hz,
        dwell_ms=dwell_ms,
        preset=preset,
        points=points,
        sensitive=sensitive,
        segment=segment,
    )


def format_config(request: SpectrumRequest) -> str:
    return "\n".join(
        [
            f"start_hz={request.start_hz}",
            f"end_hz={request.end_hz}",
            f"step_hz={request.step_hz}",
            f"dwell_ms={request.dwell_ms}",
            f"preset={request.preset}",
        ]
    )


def new_run_id(now: Optional[float] = None, token: Optional[str] = None) -> str:
    when = datetime.fromtimestamp(time.time() if now is None else now, timezone.utc)
    suffix = "".join(c for c in (token or secrets.token_hex(6)) if c.isalnum())[:12]
    return f"{when.strftime('%Y%m%dT%H%M%SZ')}-{suffix}"


def _parse_header(line: str) -> dict:
    match = _HEADER.match(line)
    if match is None:
        raise SpectrumParseError("header_mismatch", "missing or malformed spectrum header")
    return {
        "fap": match.group("fap"),
        "run_id": match.group("runid"),
        "start_hz": int(match.group("start")),
        "end_hz": int(match.group("end")),
        "step_hz": int(match.group("step")),
        "dwell_ms": int(match.group("dwell")),
        "preset": match.group("preset"),
    }


def _check_header(
    header: dict,
    request: SpectrumRequest,
    expected_run_id: Optional[str] = None,
    expected_fap: Optional[str] = None,
) -> None:
    expected = {
        "start_hz": request.start_hz,
        "end_hz": request.end_hz,
        "step_hz": request.step_hz,
        "dwell_ms": request.dwell_ms,
        "preset": request.preset,
    }
    if expected_run_id is not None:
        expected["run_id"] = expected_run_id
    if expected_fap is not None:
        expected["fap"] = expected_fap
    if any(header[key] != value for key, value in expected.items()):
        raise SpectrumParseError("header_mismatch", "CSV header does not match request")


def parse_error_csv(text: str, run_id: str, *, expected_fap: Optional[str] = None) -> dict:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise SpectrumParseError("header_mismatch", "empty error CSV")
    header = _ERROR_HEADER.match(lines[0])
    if header is None or header.group("runid") != run_id:
        raise SpectrumParseError("header_mismatch", "error CSV run ID mismatch")
    if expected_fap is not None and header.group("fap") != expected_fap:
        raise SpectrumParseError("header_mismatch", "error CSV FAP version mismatch")
    for line in lines[1:]:
        match = _ERROR.match(line)
        if match is not None:
            return {
                "status": "failed",
                "run_id": run_id,
                "fap": header.group("fap"),
                "error": match.group("error"),
            }
    raise SpectrumParseError("header_mismatch", "error CSV has no error line")


def parse_legacy_error_csv(text: str) -> dict:
    """Parse v1.0.0's fixed, headerless error file."""
    for line in text.splitlines():
        match = _ERROR.match(line.strip())
        if match is not None:
            return {"status": "failed", "error": match.group("error")}
    raise SpectrumParseError("header_mismatch", "legacy error CSV has no error line")


def parse_scan_csv(
    text: str,
    request: SpectrumRequest,
    app_state: str,
    *,
    expected_run_id: Optional[str] = None,
    expected_fap: Optional[str] = None,
) -> dict:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        raise SpectrumParseError("header_mismatch", "empty scan CSV")
    header = _parse_header(lines[0])
    _check_header(header, request, expected_run_id, expected_fap)

    rows: List[Tuple[int, float]] = []
    done: Optional[dict] = None
    inline_error: Optional[str] = None
    for line in lines[1:]:
        if line == "freq_hz,rssi_dbm":
            continue
        if line.startswith("# done "):
            match = _DONE.match(line)
            if match is None:
                raise SpectrumParseError("header_mismatch", "malformed done line")
            done = {key: int(value) for key, value in match.groupdict().items()}
            continue
        error = _ERROR.match(line)
        if error is not None:
            inline_error = error.group("error")
            continue
        if line.startswith("#"):
            continue
        try:
            freq_text, rssi_text = line.split(",", 1)
            freq, rssi = int(freq_text), float(rssi_text)
        except (TypeError, ValueError):
            raise SpectrumParseError("unexpected_row", "malformed CSV row")
        if not math.isfinite(rssi):
            raise SpectrumParseError("unexpected_row", "non-finite RSSI")
        rows.append((freq, rssi))
        if len(rows) > request.points:
            raise SpectrumParseError("unexpected_points", "more rows than requested")

    if inline_error is not None:
        return {
            "status": "failed",
            "error": inline_error,
            "run_id": header["run_id"],
            "fap": header["fap"],
            "rows": rows,
        }

    if done is not None:
        if done["points"] != request.points or len(rows) != done["points"]:
            raise SpectrumParseError("unexpected_points", "point count does not match request")
        if done["points"] == 0:
            raise SpectrumParseError("unexpected_points", "zero-point scan")
        if done["skipped"] != 0:
            raise SpectrumParseError("unexpected_skipped", "skipped points in a fully allowed run")
        for index, (freq, _rssi) in enumerate(rows):
            if freq != request.start_hz + index * request.step_hz:
                raise SpectrumParseError("unexpected_row", "CSV row is out of requested range")
        if app_state == "app_absent":
            status = "complete"
        elif app_state == "app_running":
            status = "running"
        else:
            status = "cleanup_required"
        return {
            "status": status,
            "run_id": header["run_id"],
            "fap": header["fap"],
            "rows": rows,
            "points": done["points"],
            "skipped": done["skipped"],
            "elapsed_ms": done["elapsed"],
        }

    if app_state == "app_running":
        status = "starting" if not rows else "running"
    elif app_state == "app_absent":
        status = "partial"
    else:
        status = "cleanup_required"
    return {
        "status": status,
        "run_id": header["run_id"],
        "fap": header["fap"],
        "rows": rows,
        "points": len(rows),
        "skipped": 0,
        "elapsed_ms": 0,
    }


def _window_for(freq: int) -> Optional[Tuple[int, int]]:
    for low, high in CC1101_WINDOWS:
        if low <= freq <= high:
            return (low, high)
    return None


def _percentile(values: Sequence[float], fraction: float) -> float:
    if not values:
        raise ValueError("no values")
    index = max(0, min(len(values) - 1, math.ceil(fraction * len(values)) - 1))
    return float(sorted(values)[index])


def _group_by_window(rows: Sequence[Tuple[int, float]]) -> dict:
    grouped: dict = {}
    for freq, rssi in rows:
        window = _window_for(freq)
        if window is not None:
            grouped.setdefault(window, []).append((freq, float(rssi)))
    return grouped


def _window_stats(
    window: Tuple[int, int], samples: Sequence[Tuple[int, float]], step_hz: int
) -> dict:
    values = [rssi for _freq, rssi in samples]
    baseline = min(values) if len(values) < 5 else _percentile(values, 0.20)
    p95 = _percentile(values, 0.95)
    threshold = baseline + 6.0
    candidates = [item for item in samples if item[1] >= threshold]
    clusters = 0
    last_freq = None
    for freq, _rssi in sorted(candidates):
        if last_freq is None or freq - last_freq > 2 * step_hz:
            clusters += 1
        last_freq = freq
    return {
        "window_hz": list(window),
        "points": len(samples),
        "baseline_dbm": round(baseline, 1),
        "p95_dbm": round(p95, 1),
        "peaks": clusters,
    }


def compute_window_stats(
    rows: Sequence[Tuple[int, float]], request: SpectrumRequest
) -> List[dict]:
    grouped = _group_by_window(rows)
    return [
        _window_stats(window, samples, request.step_hz)
        for window, samples in sorted(grouped.items())
    ]


def compute_peaks(
    rows: Sequence[Tuple[int, float]], request: SpectrumRequest
) -> List[dict]:
    by_window: dict = {}
    for freq, rssi in rows:
        window = _window_for(freq)
        if window is not None:
            by_window.setdefault(window, []).append((freq, float(rssi)))

    peaks: List[dict] = []
    for window, samples in by_window.items():
        values = [rssi for _freq, rssi in samples]
        baseline = min(values) if len(values) < 5 else _percentile(values, 0.20)
        p95 = _percentile(values, 0.95)
        threshold = baseline + 6.0
        candidates = sorted(
            (freq, rssi) for freq, rssi in samples if rssi >= threshold
        )
        cluster: List[Tuple[int, float]] = []
        clusters: List[List[Tuple[int, float]]] = []
        for item in candidates:
            if cluster and item[0] - cluster[-1][0] > 2 * request.step_hz:
                clusters.append(cluster)
                cluster = []
            cluster.append(item)
        if cluster:
            clusters.append(cluster)
        for group in clusters:
            peak = max(group, key=lambda item: item[1])
            peaks.append(
                {
                    "peak_hz": peak[0],
                    "peak_rssi_dbm": round(peak[1], 1),
                    "baseline_dbm": round(baseline, 1),
                    "above_baseline_db": round(peak[1] - baseline, 1),
                    "p95_dbm": round(p95, 1),
                    "window_hz": list(window),
                }
            )
    peaks.sort(key=lambda item: item["peak_rssi_dbm"], reverse=True)
    return peaks[:50]


__all__ = [
    "CC1101_WINDOWS",
    "FAP_API",
    "FAP_ALIASES",
    "FAP_APP_ID",
    "FAP_CAPABILITIES",
    "FAP_DATA_DIR",
    "FAP_DISPLAY_NAME",
    "FAP_MD5_V100",
    "FAP_PATH",
    "FAP_POINTER",
    "FAP_SHA256_V100",
    "FAP_TARGET",
    "FAP_VERSION",
    "PRESETS",
    "SpectrumExecutor",
    "SpectrumPolicy",
    "SpectrumRun",
    "compute_window_stats",
    "parse_legacy_error_csv",
    "SpectrumParseError",
    "SpectrumRequest",
    "SpectrumValidationError",
    "allowed_segments",
    "build_request",
    "compute_peaks",
    "expected_points",
    "format_config",
    "new_run_id",
    "parse_error_csv",
    "parse_scan_csv",
]


@dataclass
class SpectrumRun:
    run_id: str
    request: SpectrumRequest
    started_at: float
    deadline: float
    config_path: str
    scan_path: str
    error_path: str
    fap_version: str
    error_layout: str
    status: str = "running"

    @property
    def artifact_path(self) -> str:
        return self.scan_path


def _failure(code: str, message: str, status: str = "refused_input") -> dict:
    return {
        "success": False,
        "status": status,
        "code": code,
        "message": message,
    }


class SpectrumExecutor:
    """Mechanical lifecycle owner for the fixed FAP.

    The backend is injected so tests never need a device. Privileged launch and
    file replacement must be implemented by the production adapter, not by a
    public MCP tool.
    """

    def __init__(
        self,
        backend,
        *,
        run_id_factory=None,
        clock=None,
        max_duration_s: float = MAX_DURATION_S,
        policy: SpectrumPolicy,
        allow_development: bool = False,
    ):
        self._backend = backend
        self._policy = policy
        self._clock = clock or time.monotonic
        self._run_id_factory = run_id_factory or new_run_id
        self._max_duration_s = max_duration_s
        self._allow_development = allow_development
        self._runs: dict = {}
        self._lock = threading.Lock()

    def _app_state(self) -> str:
        current = self._backend.current_app()
        if current.get("state") == "app_absent":
            return "app_absent"
        app_id = current.get("app_id")
        return "app_running" if app_id in FAP_ALIASES else "app_unknown"

    def _current_app_id(self):
        return self._backend.current_app().get("app_id")

    def _stat(self, path: str):
        result = self._backend.stat(path)
        if not isinstance(result, dict) or "exists" not in result:
            return None
        return result

    def _run_paths(self, run_id: str) -> tuple[str, str, str]:
        return (
            f"{FAP_DATA_DIR}/config-{run_id}.txt",
            f"{FAP_DATA_DIR}/scan-{run_id}.csv",
            f"{FAP_DATA_DIR}/scan-error-{run_id}.csv",
        )

    def start(self, *args, **kwargs) -> dict:
        if not self._lock.acquire(blocking=False):
            return _failure("device_busy", "Another spectrum operation is in progress")
        try:
            return self._start_locked(*args, **kwargs)
        finally:
            self._lock.release()

    def _start_locked(
        self,
        start_hz: int,
        end_hz: int,
        step_hz: int = 250_000,
        dwell_ms: int = 2,
        preset: str = "ook650",
    ) -> dict:
        if not self._backend.is_connected():
            return _failure("not_connected", "Device not connected. Use reconnect.", "not_connected")
        if any(run.status == "running" for run in self._runs.values()):
            return _failure("device_busy", "A spectrum run is already active")
        if self._backend.active_task_id() is not None:
            return _failure("device_busy", "A device task is already running")
        if self._app_state() != "app_absent":
            return _failure("app_busy", "Another app is already running")

        app_stat = self._stat(FAP_PATH)
        if app_stat is None:
            return _failure("storage_error", "Could not stat the FAP")
        if not app_stat.get("exists") or app_stat.get("kind") != "file":
            return _failure("app_missing", f"{FAP_PATH} is not installed")

        md5 = self._backend.md5(FAP_PATH)
        pin = FAP_CAPABILITIES.get(md5)
        if pin is None:
            return _failure("integrity_mismatch", "Installed FAP hash is not the pinned artifact")
        if not pin.get("production", True) and not self._allow_development:
            return _failure("development_artifact", "v1.0.0 is not approved for production")

        info = self._backend.device_info(refresh=True)
        firmware = str(info.get("firmware_version") or "")
        if not re.fullmatch(r"1\.3\.4(?:[-+].*)?", firmware):
            return _failure("unsupported_firmware", "This FAP requires firmware 1.3.4 / API 86")

        try:
            request = build_request(
                start_hz,
                end_hz,
                step_hz,
                dwell_ms,
                preset,
                policy=self._policy,
                sensitive_supported=bool(pin.get("sensitive")),
            )
        except SpectrumValidationError as exc:
            return _failure(exc.code, exc.message)

        run_id = self._run_id_factory()
        if (
            not isinstance(run_id, str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", run_id)
            or ".." in run_id
        ):
            return _failure("invalid_parameter", "Generated run ID is not path-safe")

        dir_stat = self._stat(FAP_DATA_DIR)
        if dir_stat is None:
            return _failure("storage_error", "Could not stat the spectrum app-data directory")
        if not dir_stat.get("exists"):
            made = self._backend.mkdir(FAP_DATA_DIR)
            if not made.get("success"):
                return _failure("storage_error", "Could not create the spectrum app-data directory")
        elif dir_stat.get("kind") != "directory":
            return _failure("storage_error", "Spectrum app-data path is not a directory")

        config_path, scan_path, error_path = self._run_paths(run_id)
        if pin.get("error_layout") == "legacy":
            error_path = f"{FAP_DATA_DIR}/scan-error.csv"
        config_stat = self._stat(config_path)
        scan_stat = self._stat(scan_path)
        if config_stat is None or scan_stat is None:
            return _failure("storage_error", "Could not check the run paths")
        if config_stat.get("exists") or scan_stat.get("exists"):
            return _failure("config_write_failed", "Generated run ID already exists")

        written = self._backend.write(config_path, format_config(request))
        if not written.get("success"):
            return _failure("config_write_failed", "Could not write the spectrum config")
        try:
            readback = self._backend.read(config_path)
        except Exception:
            readback = None
        if readback != format_config(request):
            self._backend.remove(config_path)
            return _failure("config_write_failed", "Spectrum config verification failed")

        pointer_stat = self._stat(FAP_POINTER)
        if pointer_stat is None:
            self._backend.remove(config_path)
            return _failure("storage_error", "Could not stat the spectrum pointer")
        if pointer_stat.get("exists"):
            removed = self._backend.remove(FAP_POINTER)
            if not removed.get("success"):
                self._backend.remove(config_path)
                return _failure("pointer_write_failed", "Could not replace the spectrum pointer")
        pointer = self._backend.write(FAP_POINTER, run_id)
        try:
            pointer_readback = self._backend.read(FAP_POINTER)
        except Exception:
            pointer_readback = None
        if not pointer.get("success") or pointer_readback != run_id:
            self._backend.remove(FAP_POINTER)
            self._backend.remove(config_path)
            return _failure("pointer_write_failed", "Spectrum pointer verification failed")

        launched = self._backend.launch(FAP_APP_ID)
        if not launched.get("success"):
            self._backend.remove(FAP_POINTER)
            self._backend.remove(config_path)
            return _failure("launch_failed", "Could not launch the spectrum FAP")

        now = self._clock()
        deadline = now + max(
            30.0,
            min(
                self._max_duration_s + 30.0,
                request.points * (request.dwell_ms + 50) / 1000.0 + 10.0,
            ),
        )
        run = SpectrumRun(
            run_id=run_id,
            request=request,
            started_at=now,
            deadline=deadline,
            config_path=config_path,
            scan_path=scan_path,
            error_path=error_path,
            fap_version=pin["version"],
            error_layout=pin.get("error_layout", "run"),
        )
        self._runs[run_id] = run
        return {
            "success": True,
            "status": "running",
            "run_id": run_id,
            "artifact_path": scan_path,
            "config_path": config_path,
            "fap_version": pin["version"],
            "fap_md5": md5,
            "request": {
                "start_hz": request.start_hz,
                "end_hz": request.end_hz,
                "step_hz": request.step_hz,
                "dwell_ms": request.dwell_ms,
                "preset": request.preset,
                "points": request.points,
                "sensitive": request.sensitive,
                "segment_hz": list(request.segment),
            },
        }

    def status(self, run_id: str) -> dict:
        run = self._runs.get(run_id)
        if run is None:
            return _failure("unknown_run", "No such spectrum run in this server process")

        error_stat = self._stat(run.error_path)
        if error_stat is None:
            return _failure("storage_error", "Could not stat the spectrum error file", "error")
        if error_stat.get("exists"):
            try:
                error_text = self._backend.read(run.error_path)
                if run.error_layout == "legacy":
                    error = parse_legacy_error_csv(error_text)
                else:
                    error = parse_error_csv(
                        error_text, run_id, expected_fap=run.fap_version
                    )
            except (SpectrumParseError, OSError, AttributeError) as exc:
                code = getattr(exc, "code", "storage_error")
                return _failure(code, str(exc), "error")
            return {
                "success": False,
                "status": "failed",
                "code": "fap_error",
                "error": error["error"],
                "run_id": run_id,
                "artifact_path": run.artifact_path,
            }

        state = self._app_state()
        scan_stat = self._stat(run.scan_path)
        if scan_stat is None:
            return _failure("storage_error", "Could not stat the spectrum scan", "error")
        if not scan_stat.get("exists"):
            if self._clock() > run.deadline:
                return {
                    "success": False,
                    "status": "timeout_due",
                    "code": "timeout",
                    "run_id": run_id,
                    "artifact_path": run.artifact_path,
                }
            status = "starting" if state == "app_running" else (
                "partial" if state == "app_absent" else "cleanup_required"
            )
            return {
                "success": False,
                "status": status,
                "code": "partial_scan" if status == "partial" else status,
                "run_id": run_id,
                "artifact_path": run.artifact_path,
            }

        try:
            scan_text = self._backend.read(run.scan_path)
        except (OSError, AttributeError):
            return _failure("storage_error", "Could not read the spectrum scan", "error")
        if not scan_text.strip():
            status = "starting" if state == "app_running" else (
                "partial" if state == "app_absent" else "cleanup_required"
            )
            return {
                "success": False,
                "status": status,
                "code": "partial_scan" if status == "partial" else status,
                "run_id": run_id,
                "artifact_path": run.artifact_path,
            }

        try:
            parsed = parse_scan_csv(
                scan_text,
                run.request,
                state,
                expected_run_id=run_id,
                expected_fap=run.fap_version,
            )
        except SpectrumParseError as exc:
            return _failure(exc.code, exc.message, "error")

        if parsed["status"] == "complete":
            run.status = "complete"
            peaks = compute_peaks(parsed["rows"], run.request)
            return {
                "success": True,
                "status": "complete",
                "run_id": run_id,
                "fap": parsed["fap"],
                "points": parsed["points"],
                "skipped": parsed["skipped"],
                "elapsed_ms": parsed["elapsed_ms"],
                "peaks": peaks,
                "baselines": compute_window_stats(parsed["rows"], run.request),
                "sensitive": run.request.sensitive,
                "artifact_path": run.artifact_path,
            }

        if parsed["status"] == "timeout_due" or self._clock() > run.deadline:
            return {
                "success": False,
                "status": "timeout_due",
                "code": "timeout",
                "run_id": run_id,
                "artifact_path": run.artifact_path,
            }

        run.status = parsed["status"]
        return {
            "success": False,
            "status": parsed["status"],
            "run_id": run_id,
            "points": parsed.get("points", 0),
            "sensitive": run.request.sensitive,
            "artifact_path": run.artifact_path,
        }

    def stop(self, run_id: Optional[str] = None) -> dict:
        if run_id is not None:
            run = self._runs.get(run_id)
            if run is None:
                return _failure("unknown_run", "No such spectrum run in this server process")
            state = self._app_state()
            if state == "app_absent":
                run.status = "stopped"
                return {"success": True, "status": "not_running", "run_id": run_id}
            if state != "app_running":
                return _failure("app_identity_unknown", "Cannot verify the running app")
            app_id = self._current_app_id()
            closed = self._backend.close(app_id)
            if not closed.get("success"):
                return _failure("cleanup_failed", "The FAP did not close")
            run.status = "stopped"
            return {"success": True, "status": "stopped", "run_id": run_id}

        state = self._app_state()
        if state == "app_absent":
            return {"success": True, "status": "not_running"}
        if state != "app_running":
            return _failure("app_identity_unknown", "Cannot verify the running app")
        app_id = self._current_app_id()
        closed = self._backend.close(app_id)
        if not closed.get("success"):
            return _failure("cleanup_failed", "The FAP did not close")
        return {"success": True, "status": "stopped"}
