"""Contract tests for the single-source tier table (`mcp_flipper/tiers.py`).

These guard the table itself: longest-prefix matching independent of dict
order, alias parity, the five-tier ordering, doc parity for the rendered
region of `COMMAND-SURFACE.md`, and completeness against the captured `help`
fixture so a new firmware verb fails the suite instead of silently becoming
`destroy`.
"""

import os
import re
import sys
from typing import get_args

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tiers import (  # noqa: E402
    BARE_VERBS,
    RETIRED_ALIASES,
    UNDERSCORE_ALIASES,
    TIER_ORDER,
    TIERS,
    Tier,
    match_ir_universal,
    match_tier,
    render_markdown,
)
from safety import classify  # noqa: E402

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
COMMAND_SURFACE = os.path.join(REPO_ROOT, "docs", "COMMAND-SURFACE.md")
BEGIN_SENTINEL = "<!-- BEGIN GENERATED: tiers"
END_SENTINEL = "<!-- END GENERATED: tiers -->"

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures", "raw")
HELP_FIXTURE = os.path.join(FIXTURES, "help__captured.txt")

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_VERB_TOKEN = re.compile(r"\A[A-Za-z0-9_?!]+\Z")


def _captured_help_verbs():
    """Top-level verbs from the device's own `help`, not from scraped prose.

    The listing is a column-wrapped ANSI-colored block. Strip the color codes,
    split every line on whitespace, and stop at the first line containing a
    token that cannot be a verb (the trailing prose paragraph). The fixture is
    therefore the inventory, not a hand-maintained copy of the docs.
    """
    with open(HELP_FIXTURE, encoding="utf-8") as handle:
        text = _ANSI.sub("", handle.read())
    lines = text.replace("\r", "").splitlines()
    start = next(
        index
        for index, line in enumerate(lines)
        if line.strip().startswith("Available commands:")
    ) + 1
    verbs = []
    for line in lines[start:]:
        tokens = line.split()
        if not tokens:
            continue
        if any(_VERB_TOKEN.match(token) is None for token in tokens):
            break
        verbs.extend(tokens)
    return tuple(verbs)


CAPTURED_VERBS = _captured_help_verbs()

# Every top-level verb the real device lists must have an explicit expected
# tier. A verb added by a future firmware is absent from this map and from
# KNOWN_UNCLASSIFIED, so the completeness test fails until someone classifies
# it deliberately. That is the point of testing against the fixture: scraped
# docs drift, the device's own `help` does not.
CAPTURED_VERB_TIERS = {
    # read
    "help": "read",
    "?": "read",
    "!": "read",
    "info": "read",
    "device_info": "read",
    "uptime": "read",
    "date": "read",
    "free": "read",
    "free_blocks": "read",
    "top": "read",
    "log": "read",
    "reload_ext_cmds": "read",
    # mutate
    "bt": "mutate",
    "loader": "mutate",
    "crypto": "mutate",
    "nfc": "mutate",
    "exit": "mutate",
    "input": "mutate",
    "neofetch": "mutate",
    "echo": "mutate",
    "onewire": "mutate",
    "storage": "mutate",
    "ikey": "mutate",
    "start_rpc_session": "mutate",
    "power": "mutate",
    "i2c": "mutate",
    "subghz": "mutate",
    "ir": "mutate",
    "update": "mutate",
    "rfid": "mutate",
    "sysctl": "mutate",
    "gpio": "mutate",
    "vibro": "mutate",
    "led": "mutate",
    # destroy
    "js": "destroy",
    "factory_reset": "destroy",
}

# Captured verbs deliberately left at the fail-closed default. Each entry must
# say why; "unknown" alone is not a reason.
KNOWN_UNCLASSIFIED = {
    "hello_world": (
        "external demo command; effect is not documented, so it stays destroy"
    ),
    "subshell_demo": (
        "demo command whose name suggests shell access; effect unverified, "
        "so it stays destroy"
    ),
}


def _tier_of(command: str) -> str:
    return classify(command)


class TestTableShape:
    def test_tier_order_is_exactly_the_five_tiers(self):
        assert TIER_ORDER == ("read", "mutate", "destroy", "spoof", "transmit")
        assert set(TIER_ORDER) == set(get_args(Tier))

    def test_every_row_names_a_known_tier(self):
        assert set(TIERS.values()) <= set(TIER_ORDER)
        assert set(BARE_VERBS.values()) <= set(TIER_ORDER)

    def test_table_is_a_mapping_with_no_duplicates(self):
        assert len(TIERS) == len(set(TIERS))
        assert isinstance(TIERS, dict)
        assert len(BARE_VERBS) == len(set(BARE_VERBS))


class TestLongestPrefix:
    # The dict's insertion order puts the generic `subghz tx` early; the
    # matcher must still pick the 4-token row.
    @pytest.mark.parametrize(
        "command, expected_prefix",
        [
            ("subghz tx from file /ext/x.sub 1 0", "subghz tx from file"),
            ("subghz tx 00 433920000 1 1 0", "subghz tx"),
            ("SUBGHZ TX FROM FILE /ext/x.sub 1 0", "subghz tx from file"),
            ("subghz rx raw 433920000", "subghz rx raw"),
        ],
    )
    def test_longest_prefix_wins(self, command, expected_prefix):
        prefix, tier = match_tier(command.strip().lower().split())
        assert prefix == expected_prefix
        assert tier == "transmit" if expected_prefix.startswith("subghz tx") else tier == "read"

    def test_specific_row_beats_generic_row_under_any_order(self, monkeypatch):
        # Document the contract: order in the dict is irrelevant.
        import tiers as tiers_module

        reordered = dict(reversed(list(TIERS.items())))
        monkeypatch.setattr(tiers_module, "TIERS", reordered)
        monkeypatch.setattr(
            tiers_module,
            "_TIER_ROWS",
            tuple((tuple(p.split()), p, t) for p, t in reordered.items()),
        )
        from safety import classify as reordered_classify

        assert reordered_classify("subghz tx from file /ext/x.sub 1 0") == "transmit"
        assert reordered_classify("subghz tx 00 433920000 1 1 0") == "transmit"

    def test_prefix_boundary_not_fooled(self):
        assert match_tier(["subghz", "txfake"]) is None
        assert match_tier(["jsfoo"]) is None


class TestAliases:
    @pytest.mark.parametrize(
        "legacy_row, modern_row, tier",
        [
            ("ikey read", "ibutton read", "read"),
            ("ikey emulate", "ibutton emulate", "spoof"),
            ("rfid read", "lfrfid read", "read"),
            ("rfid write", "lfrfid write", "mutate"),
            ("rfid emulate", "lfrfid emulate", "spoof"),
            ("ir rx", "infrared rx", "read"),
            ("ir tx", "infrared tx", "transmit"),
            ("ir universal list", "infrared universal list", "read"),
        ],
    )
    def test_alias_rows_are_explicit_and_agree(self, legacy_row, modern_row, tier):
        assert TIERS[legacy_row] == TIERS[modern_row] == tier

    def test_ikey_write_remains_intentional_spoof(self):
        # The legacy clone path predates `ibutton write`; mismatch is on purpose.
        assert TIERS["ikey write"] == "spoof"
        assert TIERS["ibutton write"] == "mutate"

    def test_alias_family_classification_parity(self):
        assert classify("ibutton read") == classify("ikey read") == "read"
        assert classify("lfrfid read") == classify("rfid read") == "read"
        assert classify("infrared rx") == classify("ir rx") == "read"
        assert classify("infrared tx nec 0x01 0x02") == classify(
            "ir tx nec 0x01 0x02"
        ) == "transmit"
        assert classify("infrared universal tv power") == classify(
            "ir universal tv power"
        ) == "transmit"

    @pytest.mark.parametrize(
        "underscore, spaced, tier",
        [
            ("subghz tx_from_file /ext/x.sub 1 0", "subghz tx from file /ext/x.sub 1 0", "transmit"),
            ("subghz tx_carrier 406000000", "subghz tx carrier 406000000", "transmit"),
            ("subghz rx_raw 433920000", "subghz rx raw 433920000", "read"),
            ("subghz rx_carrier 433920000", "subghz rx carrier 433920000", "read"),
            ("subghz decode_raw /ext/x.raw", "subghz decode raw /ext/x.raw", "read"),
            ("subghz encrypt_keeloq /ext/a /ext/b 00", "subghz encrypt keeloq /ext/a /ext/b 00", "mutate"),
            ("subghz encrypt_raw /ext/a /ext/b 00", "subghz encrypt raw /ext/a /ext/b 00", "mutate"),
            ("rfid raw_read ask /ext/x", "rfid raw read ask /ext/x", "mutate"),
            ("rfid raw_analyze /ext/x", "rfid raw analyze /ext/x", "read"),
            ("rfid raw_emulate /ext/x", "rfid raw emulate /ext/x", "spoof"),
            ("bt hci_info", "bt hci info", "read"),
            ("bt rx_packet", "bt rx packet", "mutate"),
            ("bt rx_carrier", "bt rx carrier", "read"),
            ("bt tx_carrier 2400000000", "bt tx carrier 2400000000", "transmit"),
        ],
    )
    def test_underscore_alias_matches_space_form(self, underscore, spaced, tier):
        assert classify(underscore) == classify(spaced) == tier

    @pytest.mark.parametrize(
        "alias, canonical", list(UNDERSCORE_ALIASES.items())
    )
    def test_every_alias_matches_canonical_tier(self, alias, canonical):
        assert classify(" ".join(alias)) == classify(" ".join(canonical))

    @pytest.mark.parametrize("alias, canonical", list(UNDERSCORE_ALIASES.items()))
    def test_every_alias_has_a_target_row(self, alias, canonical):
        assert match_tier(list(canonical)) is not None, (
            f"{' '.join(alias)} canonicalizes to {' '.join(canonical)}, "
            "which matches no tier row"
        )

    def test_retired_raw_write_aliases_fail_closed(self):
        for alias in RETIRED_ALIASES:
            assert classify(" ".join(alias)) == "destroy"
        assert ("rfid", "raw_write") in RETIRED_ALIASES
        assert ("rfid", "raw_write") not in UNDERSCORE_ALIASES
        assert ("lfrfid", "raw_write") not in UNDERSCORE_ALIASES
        assert "rfid raw write" not in TIERS
        assert "lfrfid raw write" not in TIERS

    @pytest.mark.parametrize(
        "command, tier",
        [
            ("bt rx packet", "mutate"),
            ("bt tx carrier 2400000000", "transmit"),
            ("bt rx carrier", "read"),
            ("bt tx packet 00112233", "transmit"),
            ("subghz rx carrier 433920000", "read"),
            ("update backup /ext/backup.tar", "mutate"),
        ],
    )
    def test_new_batch_10_rows(self, command, tier):
        assert classify(command) == tier

    def test_invented_underscore_verb_is_not_rewritten(self):
        # Only firmware-accepted pairs are canonicalized; a global `_`->space
        # rewrite would let this match the `loader open` row.
        assert classify("loader_open Clock") == "destroy"

    def test_ir_universal_arg_decides(self):
        assert match_ir_universal(["ir", "universal"]) == "read"
        assert match_ir_universal(["ir", "universal", "list"]) == "read"
        assert match_ir_universal(["ir", "universal", "tv", "power"]) == "transmit"
        assert match_ir_universal(["ir", "rx"]) is None


class TestCompleteness:
    def test_captured_help_inventory_is_not_empty(self):
        assert len(CAPTURED_VERBS) >= 30
        assert len(set(CAPTURED_VERBS)) == len(CAPTURED_VERBS)

    def test_every_captured_verb_is_reconciled(self):
        declared = set(CAPTURED_VERB_TIERS) | set(KNOWN_UNCLASSIFIED)
        assert set(CAPTURED_VERBS) == declared, (
            "The device `help` inventory and the test's declared expectations "
            "differ. Classify new verbs in CAPTURED_VERB_TIERS or add a reason "
            "to KNOWN_UNCLASSIFIED."
        )

    @pytest.mark.parametrize("prefix, tier", TIERS.items())
    def test_each_table_row_classifies_to_its_tier(self, prefix, tier):
        assert classify(prefix) == tier

    @pytest.mark.parametrize("verb, tier", BARE_VERBS.items())
    def test_each_bare_verb_classifies_to_its_tier(self, verb, tier):
        assert classify(verb) == tier

    @pytest.mark.parametrize("verb", CAPTURED_VERBS)
    def test_captured_verb_resolves_to_declared_tier(self, verb):
        expected = CAPTURED_VERB_TIERS.get(verb)
        if expected is None:
            assert verb in KNOWN_UNCLASSIFIED, (
                f"{verb!r} is in the device help but is neither classified nor "
                "listed in KNOWN_UNCLASSIFIED with a reason"
            )
            assert _tier_of(verb) == "destroy"
        else:
            assert _tier_of(verb) == expected

    def test_underscore_verbs_use_real_firmware_spellings(self):
        # The device spells these with underscores. The table must carry the
        # real spelling, not a space-separated form that never matches.
        assert classify("free_blocks") == "read"
        assert classify("reload_ext_cmds") == "read"
        assert classify("start_rpc_session") == "mutate"

    def test_bare_verb_policy_is_exact_match_only(self):
        # Bare namespace verbs are usage/no-op and are mutate. They are
        # deliberately not prefix rows: a prefix row would shadow
        # argument-dependent subcommands (`ir universal` decides on the next
        # token) and would downgrade unknown subcommands from destroy.
        assert classify("storage") == "mutate"
        assert classify("storage erase /ext") == "destroy"
        assert classify("ir") == "mutate"
        assert classify("ir universal tv power") == "transmit"
        assert classify("bt") == "mutate"
        assert classify("bt on") == "destroy"
        assert classify("onewire") == "mutate"
        assert classify("onewire search") == "read"

    @pytest.mark.parametrize("verb", sorted(KNOWN_UNCLASSIFIED))
    def test_known_unclassified_is_still_destroy(self, verb):
        assert _tier_of(verb) == "destroy", (
            f"{verb!r} is listed in KNOWN_UNCLASSIFIED but no longer classifies "
            "as destroy; move it into CAPTURED_VERB_TIERS or drop the exemption"
        )

    def test_unlisted_unknown_verb_fails_closed(self):
        assert _tier_of("frobnicate the widget") == "destroy"


class TestDocParity:
    def _rendered_region(self) -> str:
        with open(COMMAND_SURFACE, encoding="utf-8") as handle:
            text = handle.read()
        begin = text.index(BEGIN_SENTINEL)
        begin = text.index("\n", begin) + 1
        end = text.index(END_SENTINEL)
        return text[begin:end].strip("\n")

    def test_rendered_table_matches_doc_region(self):
        expected = render_markdown()
        actual = self._rendered_region()
        if actual != expected:
            raise AssertionError(
                "COMMAND-SURFACE.md tier region is out of date with "
                "mcp_flipper/tiers.py.\n"
                "Replace the region between the sentinels with:\n\n"
                f"{expected}\n\n"
                "--- doc ---\n"
                f"{actual}\n"
            )

    def test_doc_covers_every_tier(self):
        region = self._rendered_region()
        for tier in TIER_ORDER:
            assert f"| {tier} |" in region
