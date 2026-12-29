"""Five-tier command safety for the Flipper MCP server (spec §14).

Deterministic only — never consults an LLM. Every command is classified
before it reaches the wire and a refusal carries a structured envelope
(spec §14.5) that names the exact rule that fired, so the host model can
explain it and offer the human a compliance path.

Tiers (spec §14.2): read | mutate | destroy | spoof | transmit.
Unknown verbs fail closed to `destroy` (rule 3), never `read`. The table
itself lives in `tiers.py`; this module applies the argument-dependent
escalations on top of it.

The operator is the authority: gated actions are refused by default and
can be approved either permanently (config.yaml) or once (allow_transmit +
confirm phrase). Safety-of-life bands need the deliberate, audited
`blocked_band_overrides` path instead.

Band tables live in code (config.py) so they cannot be edited away by
casual YAML changes; `flipper://safety-policy` mirrors them read-only.
"""

import copy
import posixpath
import re
from typing import Any, Dict, List, Literal, Mapping, Optional, Tuple

from config import (
    BLOCKED_BANDS,
    BLOCKED_EMIT,
    DEFAULT_CONFIG,
    REGIONAL_ISM,
    RESTRICTED_OBSERVE,
    SENSITIVE_OBSERVE,
)
from envelope import CONFIRM_PHRASE, confirm_phrase_ok, refusal
from tiers import (
    BARE_VERBS,
    IR_UNIVERSAL_PREFIXES,
    Tier,
    UNDERSCORE_ALIASES,
    canonicalize_tokens,
    match_ir_universal,
    match_tier,
)

MAX_COMMAND_BYTES = 512

Effect = Literal["observe", "emit", "spoof", "destroy", "configure"]

# Code-owned fixed-frequency commands. `nfc field` is band-evaluable at
# 13.56 MHz; IR transmits carry no RF band and are handled separately with a
# known frequency of None (D10-1/D10-14).
FIXED_FREQUENCY_HZ: Mapping[str, int] = {
    "nfc field": 13_560_000,
}

# No legitimate Flipper CLI command needs these; they are shell-injection
# vectors if a command string ever reaches a shell downstream. Backslash is
# not documented on any Flipper command and it aliases the `/int` root
# (`\int`), so it would otherwise skip the destructive-path escalation.
_FORBIDDEN_CHARS = frozenset(";&|`$(){}[]<>!#\\")

GATED_TIERS = frozenset({"destroy", "spoof", "transmit"})
_HIGH_RISK_TIERS = frozenset({"mutate", "destroy", "spoof", "transmit"})

# Rule 4: bare argument words that indicate data destruction regardless of
# verb (e.g. `storage write <file> format`). Paths are data, never keywords.
_DESTRUCTIVE_WORDS = ("factory", "format")

# '/int' is the device's internal flash. Writing there is destructive, while
# `/ext/...` paths are ordinary SD-card data.
_DESTRUCTIVE_PATH_ROOT = "/int"

# Rule 5 (§14.2, S1): `loader open <app>` runs an app, and the app's
# *capability* — not the spelling of its name — decides the tier. Keyed by
# normalized identity (see `_normalize_app`) so `Bad-USB`, `Bad USB`,
# `Bad_USB` and `badusb` all resolve to the same row.
#
# This is a security artifact: a short affirmative list of vetted apps, never
# a denylist. An app absent from this table is UNKNOWN and is gated as
# `destroy` (D1-1). Unknown⇒gated is deliberate — a denylist cannot cover a
# firmware update's new HID injector or a user-installed FAP, so defaulting a
# miss to "allow" would be the fail-open posture §14.1 rejects. Adding a
# benign app is a code change on purpose; do not grow this casually (D1-2).
_LOADER_APPS: Mapping[str, Tier] = {
    # Benign built-ins: no spoofing, no RF emission.
    "clock": "mutate",
    "about": "mutate",
    "storage": "mutate",
    "archive": "mutate",
    "passport": "mutate",
    # Credential presentation or input injection (D1-4: U2F presents a key).
    "nfc": "spoof",
    "nfc emulate": "spoof",
    "bad usb": "spoof",
    "badusb": "spoof",
    "ducky": "spoof",
    "u2f": "spoof",
    "hid": "spoof",
    "ikey": "spoof",
    "ibutton": "spoof",
    # RF-transmitting apps (D1-3): the frequency lives inside the .sub file,
    # so the gate is "frequency unknown, gated until approved".
    "sub ghz": "transmit",
    "subghz": "transmit",
    "sub ghz remote": "transmit",
    "subghz remote": "transmit",
    "frequency analyzer": "transmit",
}


def _normalize_app(name: str) -> str:
    """Lookup key: quotes stripped, casefolded, separators collapsed to spaces.

    A `.fap` path reduces to its basename so an SD path cannot hide behind a
    different spelling than a display name.
    """
    token = name.strip().strip("\"'")
    token = token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if token.casefold().endswith(".fap"):
        token = token[:-4]
    token = re.sub(r"[-_]+", " ", token)
    return " ".join(token.casefold().split())


PRIVILEGED_FAP_APPS = frozenset({"subghz spectrum", "spectrum csv"})


def _is_privileged_fap_launch(command: str) -> bool:
    low = _tokens(command)
    if not _prefix_match(low, "loader open"):
        return False
    return _normalize_app(" ".join(low[2:])) in PRIVILEGED_FAP_APPS


def _loader_app_tier(rest: List[str]) -> Tier:
    """Tier for the whole remainder after `loader open`; unknown ⇒ `destroy`."""
    if not rest:
        # Bare `loader open` is malformed and fails on the device anyway;
        # status quo mutate is kept (S1 §5.6) rather than inventing a gate.
        return "mutate"
    return _LOADER_APPS.get(_normalize_app(" ".join(rest)), "destroy")


def _tokens(command: str) -> List[str]:
    return canonicalize_tokens(command.strip().lower().split())


def _prefix_match(low_tokens: List[str], prefix: str) -> bool:
    parts = prefix.split()
    return low_tokens[: len(parts)] == parts


def _is_observe(low_tokens: List[str]) -> bool:
    """Vetted passive receive shapes (canonicalized tokens)."""
    return low_tokens[:2] == ["subghz", "rx"]


def _is_rf_observe(low_tokens: List[str]) -> bool:
    """Observe shapes that require a frequency and a band check."""
    return _is_observe(low_tokens)


def _normalized_path(token: str) -> str:
    """POSIX-normalize a command token so `..`/`//` cannot hide `/int`."""
    path = posixpath.normpath(token.replace("\\", "/"))
    # normpath keeps a leading `//` (POSIX implementation-defined); collapse it.
    path = "/" + path.lstrip("/")
    return path if path.startswith("/") else "/" + path


def _is_internal_path(token: str) -> bool:
    path = _normalized_path(token)
    return path == _DESTRUCTIVE_PATH_ROOT or path.startswith(_DESTRUCTIVE_PATH_ROOT + "/")


def _frequency_in_band(freq: int, band: Tuple[int, int, str]) -> bool:
    return band[0] <= freq <= band[1]


def _find_blocked_band(freq: int) -> Optional[Tuple[int, int, str]]:
    for band in BLOCKED_BANDS:
        if _frequency_in_band(freq, band):
            return band
    return None


def _find_restricted_observe(freq: int) -> Optional[Tuple[int, int, str]]:
    for band in RESTRICTED_OBSERVE:
        if _frequency_in_band(freq, band):
            return band
    return None


def _find_sensitive_observe(freq: int) -> Optional[Tuple[int, int, str]]:
    for band in SENSITIVE_OBSERVE:
        if _frequency_in_band(freq, band):
            return band
    return None


def band_status(freq: Optional[int], effect: Effect) -> str:
    """Policy status for a requested frequency and effect.

    Config-independent: the resolver applies the live emit grants separately.
    """
    if freq is None:
        return "unknown"
    if not _cc1101_plausible(freq):
        return "out_of_range"
    if effect == "observe":
        if _find_restricted_observe(freq) is not None:
            return "restricted_observe"
        if _find_sensitive_observe(freq) is not None:
            return "sensitive_observe"
        return "allowed"
    if effect == "emit":
        if _find_blocked_band(freq) is not None:
            return "blocked_emit"
        if not _frequency_is_pre_authorized(freq):
            return "outside_emit_allowlist"
        return "allowed"
    return "allowed"


def _band_label(band: Tuple[int, int, str]) -> str:
    return f"{band[0] / 1_000_000:g}-{band[1] / 1_000_000:g} MHz"


# A frequency token is digits plus an optional exact unit; anything else is
# unparseable, never ignorable.
_FREQUENCY_TOKEN = re.compile(r"\A([0-9]+)([A-Za-z]*)\Z")
# Case variants are still the same unit; an unknown suffix (MHzx) fails closed.
_UNIT_LOOKUP = {"hz": 1, "khz": 1_000, "mhz": 1_000_000, "ghz": 1_000_000_000}
_LEADING_DIGITS = re.compile(r"\A([0-9]+)[A-Za-z]*")

# The cc1101 windows, per the CLI docs (299.999755-928 MHz, with a gap). An
# out-of-range frequency is unverifiable, so it escalates to `transmit`.
_CC1101_RANGES: Tuple[Tuple[int, int], ...] = (
    (299_999_755, 348_000_000),
    (386_999_938, 464_000_000),
    (778_999_847, 928_000_000),
)


def _range_contains(entry: Any, freq: int) -> bool:
    if not isinstance(entry, dict):
        return False
    rng = entry.get("range_hz")
    if not isinstance(rng, (list, tuple)) or len(rng) != 2:
        return False
    try:
        low, high = int(rng[0]), int(rng[1])
    except (TypeError, ValueError):
        return False
    return low <= freq <= high


def _cc1101_plausible(freq: int) -> bool:
    return any(low <= freq <= high for low, high in _CC1101_RANGES)


def _parse_frequency(token: str) -> Optional[str]:
    """Atoi-style frequency parse: digits, then an optional exact unit.

    Returns the digit string to multiply (or None when the token is not a
    frequency shape at all): bare digits yield themselves, a known unit yields
    the digits (the caller scales), an unknown suffix or a decimal point yields
    None. Callers choose whether that None fails closed.
    """
    match = _FREQUENCY_TOKEN.match(token)
    if match is None:
        return None
    digits, unit = match.groups()
    if not unit or unit.lower() in _UNIT_LOOKUP:
        return digits
    return None


def _frequency_from_token(token: str, *, strict: bool) -> Optional[int]:
    match = _FREQUENCY_TOKEN.match(token)
    if match is not None:
        digits, unit = match.groups()
        if not unit:
            return int(digits)
        if unit.lower() in _UNIT_LOOKUP:
            return int(digits) * _UNIT_LOOKUP[unit.lower()]
    if strict:
        return None
    leading = _LEADING_DIGITS.match(token)
    return int(leading.group(1)) if leading else None


_RF_VERBS = ("subghz", "ir", "rfid", "nfc", "ikey")
_MIN_FREQUENCY_DIGITS = 7


def _scan_frequency_tokens(command: str) -> Optional[int]:
    """Return the first argument that reads as a frequency, else None.

    Used by the escalation path (rule 4) for read/mutate commands.

    - A unit-suffixed value (`2400MHz`) is always a frequency, even when it
      lands outside the device range: it is unverifiable and must escalate.
    - A bare integer is a frequency only within an RF verb's arguments, from
      7 digits up, and inside the cc1101 windows. Timeouts, repeat counts and
      tag IDs stay ordinary arguments, and an integer a 2.4 GHz value cannot
      reach means the argument simply is not a frequency.
    """
    parts = canonicalize_tokens(command.strip().split())
    if not parts:
        return None
    adjacent = parts[0].lower() in _RF_VERBS
    for tok in parts[1:]:
        if tok.isdigit():
            if not adjacent or len(tok) < _MIN_FREQUENCY_DIGITS:
                continue
            value = int(tok)
            if _cc1101_plausible(value):
                return value
            continue
        digits = _parse_frequency(tok)
        if digits is None:
            continue
        unit = tok[len(digits):]
        return int(digits) * _UNIT_LOOKUP.get(unit.lower(), 1)
    return None


def _has_unparseable_frequency(command: str) -> bool:
    """True when a TX command names a frequency-looking argument we cannot read.

    Fail closed: the device may still accept a value we could not parse, so an
    unreadable frequency must not be treated as "no frequency".
    """
    parts = canonicalize_tokens(command.strip().split())
    low = [p.lower() for p in parts]
    if _is_observe(low):
        if low[:3] == ["subghz", "rx", "raw"] or low[:3] == ["subghz", "rx", "carrier"]:
            index = 3
        elif low[:2] == ["subghz", "rx"]:
            index = 2
        else:
            return False
        if index >= len(parts):
            return False
        return _frequency_from_token(parts[index], strict=True) is None
    if low[:4] == ["subghz", "tx", "from", "file"]:
        return False
    if low[:3] == ["subghz", "tx", "carrier"]:
        index = 3
    elif low[:2] == ["subghz", "tx"]:
        index = 3
    elif low[:2] == ["subghz", "chat"]:
        index = 2
    else:
        return False
    if index >= len(parts):
        return False
    token = parts[index]
    if _frequency_from_token(token, strict=True) is not None:
        return False
    # The device atoi's the leading digits, so an unreadable token such as
    # `406000000A` or `406000000.0` may still tune a blocked band. Fail closed.
    return True


# --- public API -----------------------------------------------------------


def validate_input(command: str) -> Optional[str]:
    """Return a refusal reason, or None if the command is acceptable."""
    if not command or not command.strip():
        return "Empty command."
    if len(command.encode("utf-8")) > MAX_COMMAND_BYTES:
        return f"Command exceeds {MAX_COMMAND_BYTES} bytes."
    if "\n" in command or "\r" in command:
        return "Command must be a single line."
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in command):
        return "Command contains a control character."
    bad = {c for c in command if c in _FORBIDDEN_CHARS}
    # The bare `!` help alias is exact-only: raw shape has already been
    # validated, so only this one spelling is allowed past the character check.
    if command == "!":
        bad.discard("!")
    if bad:
        return f"Command contains forbidden character(s): {' '.join(sorted(bad))}"
    return None


def extract_tx_frequency(command: str) -> Optional[int]:
    """Return the transmit frequency in Hz, or None when unparseable.

    Parse table (COMMAND-SURFACE): `subghz tx <key> <freq>` and
    `subghz tx carrier <freq>` put it at arg 3; `subghz chat <freq>` at arg 2.
    `subghz tx from file` keeps it inside the .sub file, so it is unverifiable
    by design (§14.12) and yields None rather than a guess.
    """
    parts = canonicalize_tokens(command.strip().split())
    low = [p.lower() for p in parts]
    try:
        if low[:3] == ["subghz", "tx", "carrier"]:
            return _frequency_from_token(parts[3], strict=True)
        if low[:4] == ["subghz", "tx", "from", "file"]:
            return None
        if low[:2] == ["subghz", "tx"]:
            return _frequency_from_token(parts[3], strict=True)
        if low[:2] == ["subghz", "chat"]:
            return _frequency_from_token(parts[2], strict=True)
    except IndexError:
        return None
    return None


def _escalation_frequency(command: str) -> Optional[int]:
    """Frequency for any command whose words identify a frequency argument.

    `extract_tx_frequency` knows only the TX verb shapes; escalation needs the
    frequency of read/mutate commands too (a `subghz rx` or `.sub` replay on a
    blocked band emits RF just the same).
    """
    freq = extract_tx_frequency(command)
    if freq is not None:
        return freq
    return _scan_frequency_tokens(command)


_IR_TX_PREFIXES: Tuple[str, ...] = ("ir tx", "infrared tx")


def _is_ir_transmit(low_tokens: List[str]) -> bool:
    """True for IR transmit shapes: no RF band, but a known frequency (None)."""
    if any(_prefix_match(low_tokens, prefix) for prefix in _IR_TX_PREFIXES):
        return True
    return match_ir_universal(low_tokens) == "transmit"


def _is_file_borne_transmit(low_tokens: List[str]) -> bool:
    return low_tokens[:4] == ["subghz", "tx", "from", "file"]


def _is_loader_transmit(low_tokens: List[str]) -> bool:
    return (
        _prefix_match(low_tokens, "loader open")
        and _loader_app_tier(low_tokens[2:]) == "transmit"
    )


def _observe_frequency(low_tokens: List[str]) -> Optional[int]:
    """Strict requested frequency for a passive receive shape."""
    if low_tokens[:3] in (["subghz", "rx", "raw"], ["subghz", "rx", "carrier"]):
        index = 3
    elif low_tokens[:2] == ["subghz", "rx"]:
        index = 2
    else:
        return None
    if index >= len(low_tokens):
        return None
    return _frequency_from_token(low_tokens[index], strict=True)


def frequency_hz(command: str) -> Optional[int]:
    """Frequency in Hz for a command, or None.

    `None` is overloaded by design: an unknown file-borne frequency and an IR
    transmit with no RF band both yield None. `frequency_known` disambiguates.
    """
    low = _tokens(command)
    if not low:
        return None
    if _is_observe(low):
        return _observe_frequency(low)
    key = " ".join(low)
    if key in FIXED_FREQUENCY_HZ:
        return FIXED_FREQUENCY_HZ[key]
    # File-borne and app-borne frequencies live inside their payload, never in
    # a trailing token; scanning would invent a band from a filename (D10-14).
    if _is_file_borne_transmit(low) or _is_loader_transmit(low):
        return None
    if _is_ir_transmit(low):
        return None
    if classify(command) == "transmit":
        return _escalation_frequency(command)
    return _scan_frequency_tokens(command)


def frequency_known(command: str) -> bool:
    """Whether the resolver can prove the command's frequency (D10-14).

    `nfc field` is known at 13.56 MHz; IR transmit is known with no RF band;
    file-borne `subghz tx from file` and transmitting loader apps are unknown;
    a normal TX is known only when its frequency parses.
    """
    low = _tokens(command)
    if not low:
        return False
    if classify(command) != "transmit":
        return True
    key = " ".join(low)
    if key in FIXED_FREQUENCY_HZ:
        return True
    if _is_file_borne_transmit(low) or _is_loader_transmit(low):
        return False
    if _is_ir_transmit(low):
        return True
    return _escalation_frequency(command) is not None


def _matched_prefix(low_tokens: List[str]) -> str:
    match = match_tier(low_tokens)
    if match is not None:
        return match[0]
    for parts in IR_UNIVERSAL_PREFIXES:
        if _prefix_match(low_tokens, parts):
            return parts
    return ""


def _base_classify(low_tokens: List[str]) -> Tier:
    match = match_tier(low_tokens)
    if match is not None:
        return match[1]  # type: ignore[return-value]
    universal = match_ir_universal(low_tokens)
    if universal is not None:
        return universal  # type: ignore[return-value]
    # Fail closed: an unrecognized verb may be anything.
    return "destroy"


def classify(command: str) -> Tier:
    """Classify a command per spec §14.2, including argument escalations."""
    low = _tokens(command)
    if not low:
        return "destroy"

    tier = _base_classify(low)

    # Rule 5: `loader open <app>` takes the app's capability tier; an app not
    # in the vetted table is gated as destroy, never default-allowed.
    if tier == "mutate" and _prefix_match(low, "loader open"):
        app_tier = _loader_app_tier(low[2:])
        if app_tier != "mutate":
            return app_tier

    # Rule 4: destructive arguments escalate mutate → destroy. Deeper verb
    # shapes (`subghz encrypt`, `ir decode`) are exempt: a `.sub` file named
    # "format" there is data, not a command.
    if tier in ("read", "mutate"):
        # Normalize `..`/`//`/backslashes so `/ext/../int` cannot skip the
        # root test even if validate_input is bypassed.
        if any(_is_internal_path(tok) for tok in low[1:]):
            return "destroy"
        if tier == "mutate":
            # Scan only the first argument after the matched verb; paths are
            # data, so a file named "format" never looks like a keyword.
            verb_words = len(_matched_prefix(low).split())
            args = [t for t in low[verb_words : verb_words + 2] if "/" not in t]
            if any(word in _DESTRUCTIVE_WORDS for word in args):
                return "destroy"
        # Rule 4: a non-transmit command carrying a frequency is silently
        # emitting RF (e.g. a `.sub` replay). Vetted passive receive is the
        # exception: it is not emission. Its blocked/restricted policy is
        # applied by resolve_authorization with the full band table.
        if not _is_observe(low):
            freq = _scan_frequency_tokens(command)
            if freq is not None:
                if (
                    _find_blocked_band(freq) is not None
                    or not _frequency_is_pre_authorized(freq)
                ):
                    return "transmit"

    return tier


def effect_for(command: str) -> Effect:
    """Classify the action effect without replacing the tier ladder."""
    low = _tokens(command)
    if not low:
        return "destroy"
    tier = classify(command)
    if tier == "destroy":
        return "destroy"
    if _is_observe(low):
        return "observe"
    if tier == "transmit":
        return "emit"
    if tier == "spoof":
        return "spoof"
    if tier == "mutate":
        return "configure"
    return "observe"


def _frequency_is_pre_authorized(freq: int) -> bool:
    """True when a regional ISM band or a shipped human-authorized band covers it.

    The classifier is config-free, so union every region's ISM list;
    `check_command` re-checks against the live config before allowing.
    """
    shipped = [
        entry
        for bands in REGIONAL_ISM.values()
        for entry in bands
    ] + list(DEFAULT_CONFIG["safety"].get("human_authorized") or [])
    return any(_range_contains(entry, freq) for entry in shipped)


def _valid_blocked_override(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    return (
        entry.get("acknowledged") is True
        and isinstance(entry.get("reason"), str)
        and entry["reason"].strip() != ""
        and isinstance(entry.get("authorized_by"), str)
        and entry["authorized_by"].strip() != ""
    )


def _find_override(
    overrides: Any, freq: Optional[int]
) -> Optional[Dict[str, Any]]:
    """Return the first valid override whose range contains the commanded Hz.

    Matching is by the actual frequency the command will use, not by the
    blocked band's midpoint: a narrow override grants only its slice, and a
    whole-band range still grants the whole band. An entry without `range_hz`
    never applies; labels are documentation, never a match key.
    """
    if not isinstance(overrides, list) or freq is None:
        return None
    for entry in overrides:
        if not _valid_blocked_override(entry):
            continue
        # Config rejects range-less overrides, but a hand-built config can
        # still smuggle one in; treat it as inert rather than inferred.
        if entry.get("range_hz") is None:
            continue
        if _range_contains(entry, freq):
            return entry
    return None


def _safety_section(config: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if isinstance(config, dict) and isinstance(config.get("safety"), dict):
        return config["safety"]
    return DEFAULT_CONFIG["safety"]


def _approval_satisfied(
    config: Dict[str, Any], allow_transmit: bool, confirm: Optional[str]
) -> bool:
    if allow_transmit is not True:
        return False
    approval = config.get("approval") or {}
    # Default to "not allowed": a hand-built config that omits the flag must
    # not gain the one-time path by accident.
    if approval.get("one_time_allowed", False) is not True:
        return False
    if approval.get("require_confirm_phrase"):
        return confirm_phrase_ok(confirm)
    return True


def _approval_instructions(tier: Tier, freq: Optional[int]) -> str:
    target = f" on {freq} Hz" if freq is not None else ""
    if tier == "transmit":
        return (
            f"This is a transmit action{target}. Standing transmit requires "
            "safety.standing_tx=true plus a per-band opt-in: a human_authorized "
            "entry (authorized_by required) or an allowed_tx_bands entry with "
            "standing: true. Otherwise approve once by re-calling with "
            f"allow_transmit=true and confirm=\"{CONFIRM_PHRASE}\"."
        )
    # Only transmit has a band to authorize; destroy/spoof have no
    # human_authorized path, so offering one would be a dead end.
    return (
        f"This is a {tier} action{target}. Approve once by re-calling with "
        f'allow_transmit=true and confirm="{CONFIRM_PHRASE}".'
    )


def _blocked_instructions(
    band: Tuple[int, int, str],
    freq: Optional[int] = None,
    overrides_present: bool = False,
) -> str:
    base = (
        f"{_band_label(band)} is a safety-of-life blocked band ({band[2]}). "
        "Standing transmit never applies to a blocked band. "
    )
    if overrides_present and freq is not None:
        return (
            base
            + f"An override exists for this band but none covers {freq} Hz. "
            "Extend that override's range_hz or add a sub-range. "
            "The override is audited as blocked_override_used and still requires "
            "a one-time allow_transmit and confirm; "
            f'confirm="{CONFIRM_PHRASE}" alone never bypasses this band.'
        )
    return (
        base
        + "To deliberately cross it, add an entry to safety.blocked_band_overrides "
        "in config.yaml with range_hz (covering the exact frequency), reason, "
        "acknowledged: true and authorized_by; the override is audited as "
        "blocked_override_used and still requires a one-time allow_transmit and "
        f'confirm. confirm="{CONFIRM_PHRASE}" alone never bypasses this band.'
    )


def _has_authorizer(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and isinstance(entry.get("authorized_by"), str)
        and entry["authorized_by"].strip() != ""
    )


def _standing_band_grant(
    safety: Dict[str, Any], freq: Optional[int]
) -> Optional[Tuple[str, Optional[Dict[str, Any]]]]:
    """Eligible per-band grant for standing transmit, or None.

    Regional defaults never qualify; an explicit allowed band must opt in with
    `standing: true`; a human_authorized entry qualifies by its authorizer.
    IR (freq None, known) may stand without a band entry.
    """
    if freq is None:
        return ("n/a", None)
    for entry in safety.get("human_authorized") or []:
        if _has_authorizer(entry) and _range_contains(entry, freq):
            return ("human_authorized", entry)
    for entry in safety.get("allowed_tx_bands") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("source") == "regional_default":
            continue
        if entry.get("standing") is True and _range_contains(entry, freq):
            return ("allowed_band", entry)
    return None


def _one_time_band_grant(
    safety: Dict[str, Any], freq: int
) -> Optional[str]:
    """Band grant for a one-time transmit, or None when no band authorizes it."""
    for entry in safety.get("human_authorized") or []:
        if _has_authorizer(entry) and _range_contains(entry, freq):
            return "human_authorized"
    for entry in safety.get("allowed_tx_bands") or []:
        if not isinstance(entry, dict):
            continue
        if _range_contains(entry, freq):
            if entry.get("source") == "regional_default":
                return "ism_default"
            return "allowed_band"
    return None


def _standing_eligibility(
    safety: Dict[str, Any],
    tier: Tier,
    freq: Optional[int],
    known: bool,
    blocked: Optional[Tuple[int, int, str]],
) -> Optional[Tuple[str, Optional[Dict[str, Any]]]]:
    if safety.get("standing_tx") is not True:
        return None
    if tier != "transmit" or not known or blocked is not None:
        return None
    return _standing_band_grant(safety, freq)


def resolve_authorization(
    command: str,
    config: Optional[Dict[str, Any]] = None,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve one command's tier, band, grant, approval, and refusal.

    This is the single authorization decision (D10-2). `check_command` and
    `batch_gate` consume it; callers that need grant/approval for an audit
    (rather than just a refusal) read the same result.
    """
    safety = _safety_section(config)
    result: Dict[str, Any] = {
        "tier": None,
        "effect": None,
        "band_status": None,
        "frequency_hz": None,
        "frequency_known": False,
        "blocked_band": None,
        "override": None,
        "grant": "n/a",
        "approval": "n/a",
        "allowed": False,
        "refusal": None,
    }

    reason = validate_input(command)
    if reason:
        result["refusal"] = refusal(
            command, "refused_input", "safety_refused_input", None, None, reason
        )
        return result

    if _is_privileged_fap_launch(command):
        result["refusal"] = refusal(
            command,
            "refused_input",
            "privileged_fap",
            None,
            None,
            "Use subghz_spectrum_start; generic loader access is refused.",
        )
        return result

    tier = classify(command)
    effect = effect_for(command)
    freq = frequency_hz(command)
    known = frequency_known(command)
    status = band_status(freq, effect)
    result.update(
        tier=tier,
        effect=effect,
        band_status=status,
        frequency_hz=freq,
        frequency_known=known,
    )

    if effect == "observe":
        # Observe is not emission. It must still check the receive policy
        # explicitly; the ordinary read path would otherwise bypass the
        # blocked/restricted bands entirely.
        low = _tokens(command)
        if _is_rf_observe(low):
            if freq is None:
                result.update(grant="none")
                result["refusal"] = refusal(
                    command,
                    "refused_input",
                    "observe_frequency_unknown",
                    tier,
                    None,
                    (
                        "The receive frequency is missing or could not be "
                        "parsed; refusing rather than skipping the receive "
                        "band policy."
                    ),
                )
                return result
            if status == "out_of_range":
                result.update(grant="none")
                result["refusal"] = refusal(
                    command,
                    "refused_input",
                    "observe_out_of_range",
                    tier,
                    freq,
                    (
                        f"{freq} Hz is outside the CC1101 receive windows; "
                        "the device cannot tune it."
                    ),
                )
                return result
            if status == "restricted_observe":
                band = _find_restricted_observe(freq)
                result.update(grant="none", blocked_band=band)
                result["refusal"] = refusal(
                    command,
                    "refused_input",
                    "observe_restricted",
                    tier,
                    freq,
                    (
                        f"Receive on {freq} Hz is restricted by policy"
                        + (f" ({band[2]})" if band is not None else "")
                        + "; this is not an emission approval path."
                    ),
                )
                return result
        result.update(allowed=True, grant="n/a", approval="n/a")
        return result

    if tier not in _HIGH_RISK_TIERS:
        result.update(allowed=True, grant="n/a", approval="n/a")
        return result

    if safety.get("read_only"):
        result.update(grant="none", approval="n/a")
        result["refusal"] = refusal(
            command,
            "read_only_mode",
            "safety_read_only",
            tier,
            None,
            f"Read-only mode is enabled; {tier} actions are refused.",
        )
        return result

    if tier not in GATED_TIERS:
        result.update(allowed=True, grant="n/a", approval="n/a")
        return result

    if tier == "transmit" and _has_unparseable_frequency(command):
        result.update(frequency_hz=None, frequency_known=False, grant="none")
        result["refusal"] = refusal(
            command,
            "refused_input",
            "safety_refused_input",
            tier,
            None,
            (
                "The transmit frequency could not be parsed; refusing rather "
                "than skipping the band check. Use bare Hz digits or an exact "
                "Hz/KHz/MHz/GHz suffix."
            ),
        )
        return result

    blocked: Optional[Tuple[int, int, str]] = None
    override: Optional[Dict[str, Any]] = None
    overrides = safety.get("blocked_band_overrides")
    if tier == "transmit" and freq is not None:
        blocked = _find_blocked_band(freq)
        if blocked is not None:
            result["blocked_band"] = blocked
            override = _find_override(overrides, freq)
            result["override"] = override

    # Standing is independent of one_time_allowed and outranks the one-time
    # path, but never applies to blocked bands, unknown frequencies, or
    # destroy/spoof (D10-1).
    standing = _standing_eligibility(safety, tier, freq, known, blocked)
    if standing is not None:
        grant, _entry = standing
        result.update(grant=grant, approval="standing", allowed=True)
        return result

    # A concrete emit frequency outside the configured allowlist is not
    # approvable one-time: approval cannot make an unauthorized band legal.
    if tier == "transmit" and freq is not None and blocked is None:
        if _one_time_band_grant(safety, freq) is None:
            result.update(grant="none", approval="n/a")
            result["refusal"] = refusal(
                command,
                "refused_input",
                "band_not_allowed",
                tier,
                freq,
                (
                    f"{freq} Hz is outside the configured emit allowlist. "
                    "Add an allowed_tx_bands or human_authorized entry; "
                    "one-time approval cannot override the band policy."
                ),
            )
            return result

    if tier == "transmit":
        if blocked is not None and override is None:
            result.update(grant="none", approval="n/a")
            result["refusal"] = refusal(
                command,
                "blocked_band",
                "safety_blocked_band",
                tier,
                freq,
                f"Transmit on {freq} Hz is blocked: {blocked[2]}.",
                _blocked_instructions(
                    blocked, freq, bool(overrides)
                ),
            )
            return result
        if blocked is not None and override is not None:
            result["grant"] = "blocked_override"
        elif freq is not None:
            result["grant"] = _one_time_band_grant(safety, freq) or "none"
        elif known and _is_ir_transmit(_tokens(command)):
            result["grant"] = "n/a"
        else:
            result["grant"] = "none"
    else:
        result["grant"] = "none"

    result["approval"] = "one_time"

    if not _approval_satisfied(safety, allow_transmit, confirm):
        if tier == "transmit" and freq is None and _is_file_borne_transmit(
            _tokens(command)
        ):
            message = (
                "subghz tx from file carries its frequency inside the .sub "
                "file, so the band cannot be verified. It is never executed "
                "silently and requires explicit approval."
            )
        elif tier == "transmit" and not known:
            message = (
                "The transmit frequency cannot be verified, so this action "
                "requires explicit approval."
            )
        else:
            message = f"{tier} action requires human approval."
        result["refusal"] = refusal(
            command,
            "approval_required",
            "safety_approval_required",
            tier,
            freq,
            message,
            _approval_instructions(tier, freq),
        )
        return result

    if (
        tier == "transmit"
        and freq is not None
        and blocked is None
        and result["grant"] == "none"
    ):
        # Approving a call is not the same as declaring the band legal; the
        # human must name the band. A valid blocked override already is the
        # human's declaration for that band.
        result["refusal"] = refusal(
            command,
            "approval_required",
            "safety_approval_required",
            tier,
            freq,
            (
                f"{freq} Hz is neither an allowed ISM band nor a "
                "human-authorized band."
            ),
            _approval_instructions(tier, freq),
        )
        return result

    result["allowed"] = True
    return result


def standing_authorization(
    command: str, config: Optional[Dict[str, Any]] = None
) -> bool:
    """True when the standing path (not one-time approval) authorizes command."""
    result = resolve_authorization(command, config)
    return bool(result["allowed"] and result["approval"] == "standing")


def check_command(
    command: str,
    config: Optional[Dict[str, Any]] = None,
    allow_transmit: bool = False,
    confirm: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Gate a command. Returns None when it may proceed, else §14.5 envelope."""
    return resolve_authorization(
        command,
        config=config,
        allow_transmit=allow_transmit,
        confirm=confirm,
    )["refusal"]


_BATCH_GATE_MESSAGE = (
    "manual mode permits one gated command per call; split the batch or "
    "set safety.approval.mode: auto"
)


def batch_gate(
    commands: List[str], config: Optional[Dict[str, Any]] = None
) -> Optional[Dict[str, Any]]:
    """Refuse a batch holding >1 gated command in `manual` approval mode.

    In `manual` mode each gated action maps 1:1 to a human approval, so a
    batch could otherwise smuggle an unreviewed command under a single yes
    (§14.9). `auto` mode leaves batching to the operator's declared scope.
    Non-gated batches are unaffected in both modes.
    """
    mode = (_safety_section(config).get("approval") or {}).get("mode")
    if mode != "manual":
        return None
    gated = 0
    for command in commands:
        result = resolve_authorization(command, config)
        if result["tier"] not in GATED_TIERS:
            continue
        if result["allowed"] and result["approval"] == "standing":
            continue
        gated += 1
    if gated <= 1:
        return None
    # The refusal belongs to the batch, not one command, so `command` is null
    # rather than naming a single (unreviewed) member of it.
    return refusal(
        None,
        "approval_required",
        "safety_approval_required",
        None,
        None,
        _BATCH_GATE_MESSAGE,
    )


def is_safety_active() -> bool:
    """Self-test (spec §16.2). False ⇒ the server must refuse gated tiers."""
    try:
        blocked_probe = check_command(
            "subghz tx 00 406000000 100 1 0",
            copy.deepcopy(DEFAULT_CONFIG),
            allow_transmit=True,
            confirm=CONFIRM_PHRASE,
        )
        # Any refusal passes `is not None`, so the blocked-band probe must be
        # identified by its code: with BLOCKED_BANDS wiped the 406 MHz call is
        # approved (or refused as unallowed ISM) and the gate is not active.
        return (
            classify("subghz tx 00 433920000 100 1 0") == "transmit"
            and classify("storage format /ext") == "destroy"
            and classify("loader open Bad-USB") == "spoof"
            and isinstance(blocked_probe, dict)
            and blocked_probe.get("code") == "safety_blocked_band"
        )
    except Exception:  # pragma: no cover - defensive: any error means inactive
        return False


_DEBUG_COMMANDS = {
    ("subghz", "rx", "carrier"),
    ("subghz", "tx", "carrier"),
    ("nfc", "field"),
}


def known_command(command: str) -> bool:
    """True when the classifier table recognizes the command verb."""
    tokens = canonicalize_tokens(command.strip().split())
    if not tokens:
        return False
    return match_tier(tokens) is not None or match_ir_universal(tokens) is not None


def _spelling_error(raw: List[str], low: List[str]) -> Optional[str]:
    """Return the firmware spelling when a spaced multi-word alias was used."""
    if len(raw) < 2 or len(low) < 2:
        return None
    raw_second = raw[1].lower()
    for (namespace, alias), canonical in UNDERSCORE_ALIASES.items():
        if low[: len(canonical)] != list(canonical):
            continue
        if namespace != low[0].lower():
            continue
        if raw_second == canonical[1].lower() and raw_second != alias.lower():
            return f"{namespace} {alias}"
    return None


def _freq(token: str) -> Optional[int]:
    return _frequency_from_token(token, strict=True)


def check_syntax(command: str) -> Dict[str, Any]:
    """Return syntax metadata without touching the device."""
    raw = command.strip().split()
    low = canonicalize_tokens(raw)
    result: Dict[str, Any] = {
        "known_command": known_command(command),
        "syntax_valid": None,
        "missing_args": [],
        "invalid_args": [],
        "expected_spelling": None,
        "requires_debug": (
            tuple(low[:3]) in _DEBUG_COMMANDS or tuple(low[:2]) in _DEBUG_COMMANDS
        ),
    }
    if not result["known_command"]:
        return result

    spelling = _spelling_error(raw, low)
    if spelling is not None:
        result["expected_spelling"] = spelling
        result["syntax_valid"] = False
        return result

    if len(low) == 1 and low[0] in BARE_VERBS:
        result["syntax_valid"] = False
        result["missing_args"] = ["subcommand"]
        return result

    valid: Optional[bool] = None
    missing: List[str] = []
    invalid: List[str] = []

    if low[:2] == ["subghz", "rx"]:
        if low[:3] in (["subghz", "rx", "raw"], ["subghz", "rx", "carrier"]):
            valid = len(low) >= 4
            if len(low) < 4:
                missing.append("frequency")
            elif _freq(low[3]) is None:
                invalid.append("frequency")
        else:
            valid = len(low) >= 4
            if len(low) < 3:
                missing.append("frequency")
            elif _freq(low[2]) is None:
                invalid.append("frequency")
            if len(low) < 4:
                missing.append("device")
            elif low[3] not in ("0", "1"):
                invalid.append("device")
    elif low[:2] == ["subghz", "tx"]:
        if low[:3] == ["subghz", "tx", "from"]:
            valid = len(low) >= 7
            if len(low) < 5:
                missing.append("path")
            if len(low) < 6:
                missing.append("repeat")
            if len(low) < 7:
                missing.append("device")
            elif low[6] not in ("0", "1"):
                invalid.append("device")
        elif low[:3] == ["subghz", "tx", "carrier"]:
            valid = len(low) >= 4
            if len(low) < 4:
                missing.append("frequency")
            elif _freq(low[3]) is None:
                invalid.append("frequency")
        else:
            valid = len(low) >= 7
            if len(low) < 3:
                missing.append("key")
            if len(low) < 4:
                missing.append("frequency")
            elif _freq(low[3]) is None:
                invalid.append("frequency")
            if len(low) < 7:
                missing.append("device")
            elif low[6] not in ("0", "1"):
                invalid.append("device")
    elif low[:3] == ["subghz", "decode", "raw"]:
        valid = len(low) >= 3
        if len(low) < 3:
            missing.append("path")
    elif low[:3] == ["bt", "hci", "info"]:
        valid = len(low) == 3
    elif low[:2] == ["nfc", "field"]:
        valid = len(low) == 2

    if valid is not None:
        result["syntax_valid"] = bool(valid and not missing and not invalid)
        result["missing_args"] = missing
        result["invalid_args"] = invalid
    return result
