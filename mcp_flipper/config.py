"""Config loading and validation for the Flipper MCP server (spec §14.4).

`config.yaml` is the human's approval surface. This module validates it,
applies regional ISM defaults, drops malformed authorization entries with a
warning, and returns a normalized dict. It is deterministic and never consults
an LLM. `BLOCKED_EMIT` is code-owned (spec §14.10) so it cannot be disabled
casually by editing YAML.
"""

import logging
import os
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

import yaml

logger = logging.getLogger(__name__)

DEFAULT_PORT = "/dev/ttyACM0"

# Relative paths resolve against the module directory, never CWD: a
# host-launched server would otherwise read/write its config and audit log in
# the host's working directory, and an unwritable audit path refuses every
# gated action.
_MODULE_DIR = os.path.dirname(os.path.abspath(__file__))


def _module_relative(path: str) -> str:
    """Absolute paths stay; relative paths anchor at the module directory."""
    if os.path.isabs(path):
        return path
    return os.path.join(_MODULE_DIR, path)


# `mcp_flipper/config.yaml` is git-ignored and may be missing on a fresh clone;
# a missing file is not an error -- built-in defaults apply.
DEFAULT_CONFIG_PATH = _module_relative("config.yaml")

VALID_REGIONS = ("US", "EU")

# Per-region ISM defaults (spec §14.4). Tuples so no caller can alias or mutate
# the template; every return builds fresh dicts from these.
_REGIONAL_ISM_TEMPLATE: Mapping[str, Tuple[Tuple[int, int, str], ...]] = (
    MappingProxyType(
        {
            "US": (
                (314_000_000, 316_000_000, "315 MHz (US 15.231)"),
                # 433.92 MHz is ISM in both regions and is the most common
                # Flipper target; the US mechanism (15.240, 433.5-434.5)
                # differs but covers it.
                (433_050_000, 434_790_000, "433 ISM (also US 433.5-434.5)"),
                (902_000_000, 928_000_000, "915 ISM (Region 2)"),
            ),
            "EU": (
                (433_050_000, 434_790_000, "433 ISM (Region 1)"),
                (863_000_000, 870_000_000, "868 SRD (EU)"),
            ),
        }
    )
)


def _ism_bands(region: str) -> List[Dict[str, Any]]:
    """Fresh mutable copies of a region's ISM defaults.

    Tagged as regional defaults so the safety resolver can distinguish them
    from an operator's explicit band (regional defaults authorize one-time
    transmit but are never eligible for standing transmit).
    """
    return [
        {
            "range_hz": [low, high],
            "label": label,
            "standing": False,
            "source": "regional_default",
        }
        for low, high, label in _REGIONAL_ISM_TEMPLATE[region]
    ]


# Immutable view for readers (safety.py, server.py) that only iterate it.
REGIONAL_ISM: Mapping[str, List[Dict[str, Any]]] = MappingProxyType(
    {region: _ism_bands(region) for region in _REGIONAL_ISM_TEMPLATE}
)

# Safety-of-life/legal bands (spec §14.10 and 2026-12-25 observe/emit), in Hz
# for direct use by safety.py. Kept in code, not config, so they cannot be
# edited away casually.
#
# BLOCKED_EMIT is the emission list and retains the existing override policy.
# Receive is split by policy: restricted receive is denied by default, sensitive
# receive is allowed and flagged. Do not label receive as transmit.
BLOCKED_EMIT: List[Tuple[int, int, str]] = [
    (322_000_000, 335_400_000, "Aeronautical radionavigation (ILS glideslope)"),
    (399_900_000, 410_000_000, "Space research + EPIRB/Cospas-Sarsat + radio astronomy"),
    (729_000_000, 746_000_000, "LTE 700 downlink"),
    (746_000_000, 756_000_000, "LTE 700 downlink (upper)"),
    (758_000_000, 769_000_000, "Public-safety 700 (FirstNet)"),
    (788_000_000, 799_000_000, "Public-safety 700 (upper)"),
    (851_000_000, 854_000_000, "Public-safety 800 (NPSPAC)"),
    (869_000_000, 894_000_000, "Cellular 850 downlink"),
]

_RESTRICTED_OBSERVE_LABELS = frozenset(
    {
        "LTE 700 downlink",
        "LTE 700 downlink (upper)",
        "Public-safety 700 (FirstNet)",
        "Public-safety 700 (upper)",
        "Public-safety 800 (NPSPAC)",
        "Cellular 850 downlink",
    }
)
_SENSITIVE_OBSERVE_LABELS = frozenset(
    {
        "Aeronautical radionavigation (ILS glideslope)",
        "Space research + EPIRB/Cospas-Sarsat + radio astronomy",
    }
)
RESTRICTED_OBSERVE: List[Tuple[int, int, str]] = [
    band for band in BLOCKED_EMIT if band[2] in _RESTRICTED_OBSERVE_LABELS
]
SENSITIVE_OBSERVE: List[Tuple[int, int, str]] = [
    band for band in BLOCKED_EMIT if band[2] in _SENSITIVE_OBSERVE_LABELS
]

# Compatibility alias: existing callers/tests still refer to the emission list
# by the old name.
BLOCKED_BANDS = BLOCKED_EMIT

DEFAULT_REGION = "US"
VALID_APPROVAL_MODES = ("manual", "auto")
DEFAULT_APPROVAL = {
    "mode": "manual",
    "one_time_allowed": True,
    "require_confirm_phrase": True,
}
DEFAULT_AUDIT_LOG_PATH = _module_relative("flipper_audit.log")


class ConfigError(Exception):
    """Raised when config.yaml is invalid in a way that must stop startup."""


def _default_safety(region: str) -> Dict[str, Any]:
    return {
        "region": region,
        "read_only": False,
        # Master standing-transmit enable. Off by default; a per-band opt-in
        # is still required (D10-1).
        "standing_tx": False,
        "allowed_tx_bands": _ism_bands(region),
        "human_authorized": [],
        "blocked_band_overrides": [],
        "approval": dict(DEFAULT_APPROVAL),
        # D8-39/D10-3 caps: the standing default applies only to unattended
        # (auto) gated streams; the ceiling is an optional operator policy,
        # off by default. A caller-supplied duration may raise the default.
        "gated_stream_standing_max_s": 300,
        "gated_stream_max_s": None,
        "audit_log_path": DEFAULT_AUDIT_LOG_PATH,
    }


DEFAULT_CAPTURE_MAX_DURATION_S = 60.0


def _default_capture() -> Dict[str, Any]:
    return {"max_duration_s": DEFAULT_CAPTURE_MAX_DURATION_S}


DEFAULT_CONFIG: Dict[str, Any] = {
    "flipper": {"port": DEFAULT_PORT},
    "safety": _default_safety(DEFAULT_REGION),
    "capture": _default_capture(),
}


def _require_bool(value: Any, field: str) -> bool:
    """Return a real bool or raise; never coerce.

    PyYAML already yields bools for unquoted true/false/yes/no/on/off/1/0, so
    the only rejected spellings are the mistakes worth a loud error (a quoted
    `"false"`, or 0/1/None). Coercing a security flag silently is worse than
    refusing to start.
    """
    if not isinstance(value, bool):
        raise ConfigError(
            f"{field} must be a boolean (true/false), "
            f"got {type(value).__name__}: {value!r}"
        )
    return value


# Wider than any Flipper-capable band; only used to spot a full-device span
# that must be explicit (`wildcard: true`).
DEVICE_RANGE_HZ: Tuple[int, int] = (280_000_000, 960_000_000)


def _as_range(entry: Any) -> Tuple[Optional[List[int]], Optional[str]]:
    """Return ([low, high], None) or (None, reason) for an unusable entry.

    The reason names why so the caller's warning is diagnosable: a transposed
    or zero-width range silently authorizes a band nobody named.
    """
    if not isinstance(entry, dict):
        return None, "entry is not a mapping"
    rng = entry.get("range_hz")
    if not isinstance(rng, (list, tuple)) or len(rng) != 2:
        return None, "range_hz must be a 2-element [low, high]"
    low, high = rng
    # bool is an int subclass; accepting True as 1 Hz would be a silent typo.
    if isinstance(low, bool) or isinstance(high, bool):
        return None, "range_hz elements must be ints, not bools"
    if not isinstance(low, int) or not isinstance(high, int):
        return None, "range_hz elements must be ints"
    if low >= high:
        return None, "range_hz is reversed or zero-width (low >= high)"
    span = high - low
    device_span = DEVICE_RANGE_HZ[1] - DEVICE_RANGE_HZ[0]
    if span > device_span and entry.get("wildcard") is not True:
        return None, "span exceeds the device range; set wildcard: true to allow"
    return [low, high], None


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _standing_flag(entry: Dict[str, Any], field: str) -> bool:
    """Per-band standing opt-in; absent means false, non-bool is fatal."""
    return _require_bool(entry.get("standing", False), f"{field}.standing")


def _duration(value: Any, field: str) -> Optional[float]:
    """Positive seconds or null; never coerce a bool or a string."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(
            f"{field} must be a positive number of seconds or null, "
            f"got {type(value).__name__}: {value!r}"
        )
    if value <= 0:
        raise ConfigError(f"{field} must be greater than zero")
    return float(value)


def _filter_human_authorized(entries: Any) -> List[Dict[str, Any]]:
    if not isinstance(entries, list):
        if entries is not None:
            logger.warning("human_authorized is not a list; ignoring it")
        return []
    kept: List[Dict[str, Any]] = []
    for i, entry in enumerate(entries):
        rng, reason = _as_range(entry)
        if rng is None:
            logger.warning("human_authorized[%d]: %s; dropped", i, reason)
            continue
        if not _nonempty_str(entry.get("authorized_by")):
            logger.warning("human_authorized[%d] missing authorized_by; dropped", i)
            continue
        item = dict(entry)
        item["range_hz"] = rng
        item["standing"] = _standing_flag(entry, f"human_authorized[{i}]")
        kept.append(item)
    return kept


def _filter_blocked_overrides(entries: Any) -> List[Dict[str, Any]]:
    if not isinstance(entries, list):
        if entries is not None:
            logger.warning("blocked_band_overrides is not a list; ignoring it")
        return []
    kept: List[Dict[str, Any]] = []
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            logger.warning("blocked_band_overrides[%d] is not a mapping; dropped", i)
            continue
        if entry.get("acknowledged") is not True:
            logger.warning(
                "blocked_band_overrides[%d] not acknowledged; dropped", i
            )
            continue
        if not _nonempty_str(entry.get("reason")):
            logger.warning("blocked_band_overrides[%d] missing reason; dropped", i)
            continue
        if not _nonempty_str(entry.get("authorized_by")):
            logger.warning(
                "blocked_band_overrides[%d] missing authorized_by; dropped", i
            )
            continue
        # Coverage is matched by Hz overlap (safety.py); a label-only override
        # could never fire, so dropping it fails loudly instead of silently.
        rng, reason = _as_range(entry)
        if rng is None:
            logger.warning(
                "blocked_band_overrides[%d]: %s; dropped", i, reason
            )
            continue
        item = dict(entry)
        item["range_hz"] = rng
        kept.append(item)
    return kept


def _warn_override_coverage(entries: List[Dict[str, Any]]) -> None:
    """Warn when an override is inert or narrower than the blocked band.

    Exact-frequency matching means a range only covers its own slice; an
    operator used to the old midpoint behavior may be surprised. Warn, never
    reject: a deliberate sub-range is legitimate.
    """
    for i, entry in enumerate(entries):
        rng, _reason = _as_range(entry)
        if rng is None:
            continue
        low, high = rng
        overlaps = [
            band for band in BLOCKED_EMIT
            if not (high < band[0] or low > band[1])
        ]
        if not overlaps:
            logger.warning(
                "blocked_band_overrides[%d] does not intersect a blocked band; "
                "it is inert", i,
            )
            continue
        for band in overlaps:
            if low > band[0] or high < band[1]:
                logger.warning(
                    "blocked_band_overrides[%d] covers only %d-%d Hz of %s; "
                    "only frequencies inside that range are covered",
                    i, low, high, band[2],
                )


def _warn_overlaps(entries: List[Dict[str, Any]], field_name: str) -> None:
    ranges = [_as_range(e)[0] for e in entries]
    for i in range(len(ranges)):
        for j in range(i + 1, len(ranges)):
            a, b = ranges[i], ranges[j]
            if a is None or b is None:
                continue
            # Touching endpoints are not an overlap; a gap of >=1 Hz is disjoint.
            if a[0] <= b[1] and b[0] <= a[1]:
                logger.warning(
                    "%s bands overlap: %s and %s (first match wins)",
                    field_name,
                    a,
                    b,
                )


def _normalize_safety(raw: Any) -> Dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(
            f"'safety' must be a mapping, got {type(raw).__name__}"
        )

    region = raw.get("region", DEFAULT_REGION)
    if region not in VALID_REGIONS:
        raise ConfigError(
            f"Invalid safety.region: {region!r}. Must be one of {list(VALID_REGIONS)}."
        )

    safety: Dict[str, Any] = {}

    # Explicit allowed_tx_bands wins wholesale; region only picks the default.
    if "allowed_tx_bands" in raw and raw["allowed_tx_bands"] is not None:
        bands = raw["allowed_tx_bands"]
        if not isinstance(bands, list):
            raise ConfigError("safety.allowed_tx_bands must be a list")
        normalized = []
        for i, entry in enumerate(bands):
            rng, reason = _as_range(entry)
            if rng is None:
                raise ConfigError(
                    f"safety.allowed_tx_bands[{i}] invalid range_hz: {reason}"
                )
            item = dict(entry)
            item["range_hz"] = rng
            item["standing"] = _standing_flag(entry, f"allowed_tx_bands[{i}]")
            normalized.append(item)
        safety["allowed_tx_bands"] = normalized
    else:
        safety["allowed_tx_bands"] = _ism_bands(region)

    safety["region"] = region

    safety["read_only"] = _require_bool(
        raw.get("read_only", False), "safety.read_only"
    )
    safety["standing_tx"] = _require_bool(
        raw.get("standing_tx", False), "safety.standing_tx"
    )

    safety["human_authorized"] = _filter_human_authorized(
        raw.get("human_authorized")
    )
    safety["blocked_band_overrides"] = _filter_blocked_overrides(
        raw.get("blocked_band_overrides")
    )

    approval = dict(DEFAULT_APPROVAL)
    raw_approval = raw.get("approval")
    if isinstance(raw_approval, dict):
        if "mode" in raw_approval and raw_approval["mode"] is not None:
            mode = raw_approval["mode"]
            # Fail closed on an unrecognized mode: a typo must not silently
            # pick the looser `auto` semantics.
            if mode not in VALID_APPROVAL_MODES:
                raise ConfigError(
                    f"safety.approval.mode must be one of "
                    f"{list(VALID_APPROVAL_MODES)}, got {mode!r}"
                )
            approval["mode"] = mode
        for key in DEFAULT_APPROVAL:
            if key == "mode" or key not in raw_approval:
                continue
            approval[key] = _require_bool(
                raw_approval[key], f"safety.approval.{key}"
            )
    elif raw_approval is not None:
        raise ConfigError(
            f"safety.approval must be a mapping, got {type(raw_approval).__name__}"
        )
    if not approval["require_confirm_phrase"]:
        logger.warning(
            "safety.approval.require_confirm_phrase is false: one-time approval "
            "needs only allow_transmit, with no confirm phrase"
        )
    if not approval["one_time_allowed"]:
        logger.warning(
            "safety.approval.one_time_allowed is false: only config.yaml "
            "pre-authorization can approve gated actions"
        )
    safety["approval"] = approval

    safety["gated_stream_standing_max_s"] = _duration(
        raw.get("gated_stream_standing_max_s", 300),
        "safety.gated_stream_standing_max_s",
    )
    safety["gated_stream_max_s"] = _duration(
        raw.get("gated_stream_max_s"),
        "safety.gated_stream_max_s",
    )

    audit_path = raw.get("audit_log_path", DEFAULT_AUDIT_LOG_PATH)
    if not _nonempty_str(audit_path):
        logger.warning("safety.audit_log_path is empty; using default")
        audit_path = DEFAULT_AUDIT_LOG_PATH
    safety["audit_log_path"] = _module_relative(audit_path)

    _warn_overlaps(safety["allowed_tx_bands"], "allowed_tx_bands")
    _warn_overlaps(safety["human_authorized"], "human_authorized")
    _warn_overlaps(safety["blocked_band_overrides"], "blocked_band_overrides")
    _warn_override_coverage(safety["blocked_band_overrides"])

    if safety["standing_tx"]:
        eligible = any(
            _nonempty_str(entry.get("authorized_by"))
            for entry in safety["human_authorized"]
        ) or any(
            entry.get("standing") is True
            and entry.get("source") != "regional_default"
            for entry in safety["allowed_tx_bands"]
        )
        if not eligible:
            logger.warning(
                "safety.standing_tx is enabled but no band is standing-eligible "
                "(add an authorized human_authorized band or an allowed_tx_bands "
                "entry with standing: true)"
            )

    return safety


def _normalize_capture(raw: Any) -> Dict[str, Any]:
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ConfigError(
            f"'capture' must be a mapping, got {type(raw).__name__}"
        )
    return {
        "max_duration_s": _duration(
            raw.get("max_duration_s", DEFAULT_CAPTURE_MAX_DURATION_S),
            "capture.max_duration_s",
        )
    }


def _normalize(data: Any) -> Dict[str, Any]:
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ConfigError(
            f"Config root must be a mapping, got {type(data).__name__}"
        )

    config: Dict[str, Any] = {}
    flipper = data.get("flipper")
    config["flipper"] = dict(flipper) if isinstance(flipper, dict) else {}
    config["safety"] = _normalize_safety(data.get("safety"))
    config["capture"] = _normalize_capture(data.get("capture"))

    # Preserve any other top-level keys untouched (forward-compat).
    for key, value in data.items():
        if key not in config:
            config[key] = value
    return config


def load_config(path: Optional[str] = None) -> Dict[str, Any]:
    """Load, validate, and normalize config.yaml.

    Defaults to the packaged `config.yaml`. A missing file is not an error:
    the full default config is returned. Invalid regions or malformed band
    lists raise ConfigError; individual authorization entries are dropped with
    a warning rather than failing startup.
    """
    resolved = path if path is not None else DEFAULT_CONFIG_PATH
    if not os.path.exists(resolved):
        logger.warning("Config file not found at %s; using defaults", resolved)
        return _normalize({})

    try:
        with open(resolved, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {resolved}: {exc}") from exc

    return _normalize(data)
