"""The command → tier table: the one source for classification and docs.

A security artifact kept in code (not YAML) so it is reviewable in a PR and
cannot be downgraded by a config edit. `safety.py` classifies through here,
`server.py` renders `flipper://safety-policy` from here, and
`test_tiers.py` renders this module into the table region of
`docs/COMMAND-SURFACE.md` so hand-edits cannot drift.

`TIERS` is a dict because a duplicate prefix is impossible in a dict; a list of
tuples silently accepts one and the second copy is dead. Matching is
longest-prefix by token count, so a more specific row (`subghz tx from file`)
can never be shadowed by a generic one (`subghz tx`) regardless of insertion
order — the whole ordering-bug class is gone.

Two firmware quirks need explicit handling rather than a global `_`→space
rewrite. The three real underscore verbs (`free_blocks`, `reload_ext_cmds`,
`start_rpc_session`) are listed with their firmware spelling. Rewriting every
`_` as a separator would make invented spellings of multi-word commands
(`loader_open`, `storage_write format`) match rows whose argument-dependent
escalations inspect the raw tokens, which could bypass app-capability gating or
the destructive-word check. `BARE_VERBS` holds namespace verbs that are only
meaningful without arguments; it is matched exactly, never as a prefix, so
`storage` is mutate while an unknown `storage erase` still fails closed.

Multi-word verbs also arrive in underscore form (`subghz tx_carrier`,
`rfid raw_read`). Those are a *closed* alias list (`UNDERSCORE_ALIASES`), not a
rewrite rule: only the pairs the firmware actually accepts are canonicalized,
so an invented `loader_open` still reaches the unknown-verb path. Every
consumer that inspects tokens (the classifier, the TX-frequency parser, the
timeout table) canonicalizes through the same helper (D8-40). Destructive
raw-write spellings were retired with their rows; `RETIRED_ALIASES` records
them so they resolve to no row and fail closed as `destroy`.
"""

from typing import List, Literal, Mapping, Optional, Tuple

Tier = Literal["read", "mutate", "destroy", "spoof", "transmit"]

# Least to most dangerous. Ordering is for display and for human reading only;
# policy is membership (GATED_TIERS / _HIGH_RISK_TIERS), never index math.
TIER_ORDER: Tuple[str, ...] = ("read", "mutate", "destroy", "spoof", "transmit")

# Alias families are explicit rows resolving to the same tier, so the gate
# cannot be reached through one spelling and missed through another.
TIERS: Mapping[str, str] = {
    # --- read ---
    "help": "read",
    "?": "read",
    "!": "read",
    "info": "read",
    "info device": "read",
    "info power": "read",
    "device_info": "read",
    "uptime": "read",
    "date": "read",
    "free": "read",
    "free blocks": "read",
    # The device spells this `free_blocks`; the space form is a tolerated alias.
    "free_blocks": "read",
    "ps": "read",
    "top": "read",
    "log": "read",
    # Rescans the external-command list; it changes no data on the device.
    "reload_ext_cmds": "read",
    "storage list": "read",
    "storage tree": "read",
    "storage info": "read",
    "storage read chunks": "read",
    "storage read": "read",
    "storage md5": "read",
    "storage stat": "read",
    "storage timestamp": "read",
    "ir rx raw": "read",
    "ir rx": "read",
    "ir universal list": "read",
    "infrared rx raw": "read",
    "infrared rx": "read",
    "infrared universal list": "read",
    "rfid raw analyze": "read",
    "rfid read": "read",
    "lfrfid raw analyze": "read",
    "lfrfid read": "read",
    "lfrfid detect": "read",
    "ikey read": "read",
    "ibutton read": "read",
    "gpio read": "read",
    "subghz rx raw": "read",
    "subghz rx carrier": "read",
    "subghz rx": "read",
    "subghz read": "read",
    "subghz decode raw": "read",
    "nfc read": "read",
    "power info": "read",
    "bt hci info": "read",
    "bt rx carrier": "read",
    # Continuous button-event stream and a finite bus scan: both read-only.
    "input dump": "read",
    "onewire search": "read",
    # --- mutate ---
    "led": "mutate",
    "vibro": "mutate",
    "gpio mode": "mutate",
    "gpio set": "mutate",
    "storage write chunk": "mutate",
    "storage write": "mutate",
    "storage copy": "mutate",
    "storage rename": "mutate",
    "storage mkdir": "mutate",
    "ir decode": "mutate",
    "infrared decode": "mutate",
    "rfid raw read": "mutate",
    "lfrfid raw read": "mutate",
    "rfid write": "mutate",
    "lfrfid write": "mutate",
    "ibutton write": "mutate",
    "subghz encrypt": "mutate",
    "subghz write": "mutate",
    "nfc save": "mutate",
    "crypto encrypt": "mutate",
    "crypto decrypt": "mutate",
    "crypto has key": "mutate",
    "loader list": "mutate",
    "loader info": "mutate",
    "loader close": "mutate",
    "loader open": "mutate",
    "loader signal": "mutate",
    "power 5v": "mutate",
    "power 3v3": "mutate",
    "sysctl debug": "mutate",
    "sysctl heap track": "mutate",
    "input send": "mutate",
    # Reinitialises the BT stack, dropping any active link.
    "bt rx packet": "mutate",
    "update backup": "mutate",
    # Switches the CLI into protobuf mode; a session-state change, not data loss.
    "start_rpc_session": "mutate",
    # --- destroy ---
    "storage format": "destroy",
    "storage remove": "destroy",
    "storage extract": "destroy",
    "power off": "destroy",
    "power reboot2dfu": "destroy",
    "power reboot": "destroy",
    "update install": "destroy",
    "update restore": "destroy",
    "crypto store key": "destroy",
    "factory_reset": "destroy",
    "js": "destroy",
    # --- spoof ---
    "rfid raw emulate": "spoof",
    "rfid emulate": "spoof",
    "lfrfid raw emulate": "spoof",
    "lfrfid emulate": "spoof",
    "ikey emulate": "spoof",
    "ikey write": "spoof",
    "ibutton emulate": "spoof",
    "nfc raw emulate": "spoof",
    "nfc emulate": "spoof",
    "nfc apdu": "spoof",
    "badusb": "spoof",
    # --- transmit ---
    "subghz tx from file": "transmit",
    "subghz tx carrier": "transmit",
    "subghz tx": "transmit",
    "subghz chat": "transmit",
    "bt tx carrier": "transmit",
    "bt tx packet": "transmit",
    "nfc field": "transmit",
    "ir tx raw": "transmit",
    "ir tx": "transmit",
    "infrared tx raw": "transmit",
    "infrared tx": "transmit",
}

# Closed list of firmware-accepted underscore spellings for multi-word verbs.
# Keyed by the two-token (namespace, alias) prefix; the value is the canonical
# token sequence. A pair absent here is *not* rewritten — see the module
# docstring for why a global `_`→space rule would be unsafe.
UNDERSCORE_ALIASES: Mapping[Tuple[str, ...], Tuple[str, ...]] = {
    ("subghz", "tx_from_file"): ("subghz", "tx", "from", "file"),
    ("subghz", "tx_carrier"): ("subghz", "tx", "carrier"),
    ("subghz", "rx_raw"): ("subghz", "rx", "raw"),
    ("subghz", "rx_carrier"): ("subghz", "rx", "carrier"),
    ("subghz", "decode_raw"): ("subghz", "decode", "raw"),
    ("subghz", "encrypt_keeloq"): ("subghz", "encrypt", "keeloq"),
    ("subghz", "encrypt_raw"): ("subghz", "encrypt", "raw"),
    ("rfid", "raw_read"): ("rfid", "raw", "read"),
    ("rfid", "raw_analyze"): ("rfid", "raw", "analyze"),
    ("rfid", "raw_emulate"): ("rfid", "raw", "emulate"),
    ("lfrfid", "raw_read"): ("lfrfid", "raw", "read"),
    ("lfrfid", "raw_analyze"): ("lfrfid", "raw", "analyze"),
    ("lfrfid", "raw_emulate"): ("lfrfid", "raw", "emulate"),
    ("bt", "hci_info"): ("bt", "hci", "info"),
    ("bt", "rx_packet"): ("bt", "rx", "packet"),
    ("bt", "rx_carrier"): ("bt", "rx", "carrier"),
    ("bt", "tx_carrier"): ("bt", "tx", "carrier"),
}

# Retired aliases are deliberately not rewritten: the destructive raw-write
# spellings fail closed to `destroy` instead of resolving to a removed row.
RETIRED_ALIASES: Mapping[Tuple[str, ...], str] = {
    ("rfid", "raw_write"): "raw write is destructive and was removed",
    ("lfrfid", "raw_write"): "raw write is destructive and was removed",
}


def canonicalize_tokens(tokens: List[str]) -> List[str]:
    """Rewrite a known underscore alias prefix to its canonical space form.

    Only the explicit `UNDERSCORE_ALIASES` pairs are rewritten; the remainder
    is preserved byte-for-byte (case included) so paths and keys never change.
    """
    if len(tokens) < 2:
        return list(tokens)
    canonical = UNDERSCORE_ALIASES.get(
        (tokens[0].lower(), tokens[1].lower())
    )
    if canonical is None:
        return list(tokens)
    return list(canonical) + list(tokens[2:])


# Bare top-level namespace verbs are usage/no-op: they print usage rather than
# acting, so they are mutate; only their subcommands do work. They are matched
# exactly, never as prefixes. A prefix row would shadow argument-dependent
# subcommands (`ir universal …` picks read vs transmit from the next token) and
# would downgrade an unknown subcommand such as `storage erase` from destroy to
# mutate. `js` and `factory_reset` stay in TIERS as destroy: bare `js` runs a
# script and factory reset is destructive even with no arguments.
BARE_VERBS: Mapping[str, str] = {
    "bt": "mutate",
    "crypto": "mutate",
    "loader": "mutate",
    "nfc": "mutate",
    "exit": "mutate",
    "input": "mutate",
    "neofetch": "mutate",
    "echo": "mutate",
    "onewire": "mutate",
    "storage": "mutate",
    "ikey": "mutate",
    "power": "mutate",
    "i2c": "mutate",
    "subghz": "mutate",
    "ir": "mutate",
    "update": "mutate",
    "rfid": "mutate",
    "sysctl": "mutate",
    "gpio": "mutate",
    # `usb` is a namespace verb: only bare `usb` reads; subcommands fail closed.
    "usb": "read",
}

# The token after `universal` decides the tier for both spellings: a bare or
# `list` selector only reads, anything else names a remote and transmits.
# Kept out of `TIERS` because the rows there are static prefix → tier
# mappings and this one depends on the argument that follows the prefix.
IR_UNIVERSAL_PREFIXES: Tuple[str, ...] = ("ir universal", "infrared universal")

# Indexed once at import; `match_tier` is called per command and must not
# re-split every key on the hot path.
_TIER_ROWS: Tuple[Tuple[Tuple[str, ...], str, str], ...] = tuple(
    (tuple(prefix.split()), prefix, tier) for prefix, tier in TIERS.items()
)

_UNIVERSAL_ROWS: Tuple[Tuple[Tuple[str, ...], str], ...] = tuple(
    (tuple(prefix.split()), prefix) for prefix in IR_UNIVERSAL_PREFIXES
)


def _longest_match(
    rows: Tuple[Tuple[Tuple[str, ...], str, str], ...], tokens: List[str]
) -> Optional[Tuple[str, str]]:
    best: Optional[Tuple[str, str]] = None
    best_len = -1
    for parts, prefix, tier in rows:
        n = len(parts)
        if n > best_len and tokens[:n] == list(parts):
            best = (prefix, tier)
            best_len = n
    return best


def match_tier(tokens: List[str]) -> Optional[Tuple[str, str]]:
    """Return `(matched_prefix, tier)` for the longest matching row, else None.

    Longest wins by token count, so specificity is a property of the row and
    not of its position in the table.
    """
    tokens = canonicalize_tokens(tokens)
    if not tokens:
        return None
    # Exact-match bare verbs first. They must not participate in prefix
    # matching; see the BARE_VERBS comment for the shadowing/downgrade reason.
    if len(tokens) == 1:
        bare_tier = BARE_VERBS.get(tokens[0])
        if bare_tier is not None:
            return (tokens[0], bare_tier)
    return _longest_match(_TIER_ROWS, tokens)


def match_ir_universal(tokens: List[str]) -> Optional[str]:
    """Classify an `ir universal …` command, or None when it is not one."""
    tokens = canonicalize_tokens(tokens)
    if not tokens:
        return None
    for parts, _prefix in _UNIVERSAL_ROWS:
        if tokens[: len(parts)] == list(parts):
            rest = tokens[len(parts) :]
            return "read" if not rest or rest == ["list"] else "transmit"
    return None


__all__ = [
    "Tier",
    "TIER_ORDER",
    "TIERS",
    "BARE_VERBS",
    "IR_UNIVERSAL_PREFIXES",
    "UNDERSCORE_ALIASES",
    "RETIRED_ALIASES",
    "canonicalize_tokens",
    "match_tier",
    "match_ir_universal",
]


def render_markdown() -> str:
    """Render the inventory table region of `COMMAND-SURFACE.md` from `TIERS`.

    One row per tier in `TIER_ORDER`, prefixes in a code span so both alias
    spellings stay visible. `test_tiers.py` compares this against the region
    between the sentinels in the doc and fails with a diff; the doc is
    hand-written on purpose, so a mismatch is a human edit to review, not a
    file to overwrite.
    """
    lines = ["| Tier | Command prefixes |", "| --- | --- |"]
    for tier in TIER_ORDER:
        prefixes = [prefix for prefix, t in TIERS.items() if t == tier]
        # Bare verbs render with the other prefixes so the policy is visible;
        # matching still treats them as exact-only (see `match_tier`).
        prefixes.extend(verb for verb, t in BARE_VERBS.items() if t == tier)
        cells = ", ".join(f"`{prefix}`" for prefix in prefixes)
        lines.append(f"| {tier} | {cells} |")
    return "\n".join(lines)
