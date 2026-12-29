import copy
import os
import sys

import pytest
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from safety import (  # noqa: E402
    BLOCKED_BANDS,
    DEFAULT_CONFIG,
    FIXED_FREQUENCY_HZ,
    MAX_COMMAND_BYTES,
    batch_gate,
    check_command,
    classify,
    extract_tx_frequency,
    frequency_hz,
    frequency_known,
    is_safety_active,
    resolve_authorization,
    standing_authorization,
    validate_input,
)
import safety  # noqa: E402
from config import load_config  # noqa: E402

# Frequencies used throughout. The packaged config is US-flavoured, so 915 MHz
# is the canonical "allowed ISM" transmit and 433.92 MHz is not.
ISM_FREQ = "915000000"
NON_ISM_FREQ = "450000000"
BLOCKED_FREQ = "406000000"
BLOCKED_BAND_LABEL = "399.9-410 MHz"


def cfg(**safety_overrides):
    """Deep-copy DEFAULT_CONFIG and apply safety-layer overrides."""
    config = copy.deepcopy(DEFAULT_CONFIG)
    config["safety"].update(safety_overrides)
    return config


def valid_override(**overrides):
    entry = {
        "band": BLOCKED_BAND_LABEL,
        "range_hz": [399_900_000, 410_000_000],
        "reason": "shielded RF test enclosure",
        "acknowledged": True,
        "authorized_by": "jdoe",
        "authorized_at": "2026-11-12",
    }
    entry.update(overrides)
    return entry


def write_config(tmp_path, safety):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"safety": safety}), encoding="utf-8")
    return str(path)


class TestClassifyTiers:
    @pytest.mark.parametrize(
        "command",
        [
            "help",
            "?",
            "info",
            "info device",
            "info power",
            "!",
            "device_info",
            "uptime",
            "date",
            "free",
            "free blocks",
            "ps",
            "top",
            "log",
            "storage list /ext",
            "storage tree /ext/dir",
            "storage info /ext",
            "storage read /ext/file.txt",
            "storage read chunks /ext/f.bin 64",
            "storage md5 /ext/f.bin",
            "storage stat /ext/f.bin",
            "storage timestamp /ext/f.bin",
            "ir rx",
            "ir rx raw",
            "ir universal list",
            "rfid read",
            "rfid raw analyze /ext/r",
            "ikey read",
            "gpio read PA7",
            "subghz rx 433920000 0",
            "subghz rx raw 433920000",
            "subghz decode raw /ext/x.raw",
            "power info",
        ],
    )
    def test_read(self, command):
        assert classify(command) == "read"

    @pytest.mark.parametrize(
        "command",
        [
            "led bl 255",
            "vibro 1",
            "gpio mode PA7 1",
            "gpio set PA7 1",
            "storage write /ext/f.txt hello",
            "storage write chunk /ext/f.bin 64",
            "storage copy /ext/a /ext/b",
            "storage rename /ext/a /ext/b",
            "storage mkdir /ext/dir",
            "sysctl debug 1",
            "sysctl heap track main",
            "input send ok short",
            "loader list",
            "loader info",
            "loader close",
            "loader open Clock",
            "crypto encrypt 1 00112233445566778899aabbccddeeff text",
            "crypto decrypt 1 00112233445566778899aabbccddeeff 00",
            "crypto has key 1",
            "subghz encrypt keeloq /ext/a /ext/b 00112233445566778899aabbccddeeff",
            "subghz encrypt raw /ext/a /ext/b 00112233445566778899aabbccddeeff",
            "rfid write em4100 1122334455",
            "ir decode /ext/in.ir /ext/out",
            "rfid raw read ask /ext/r",
            "power 5v 1",
            "power 3v3 1",
        ],
    )
    def test_mutate(self, command):
        assert classify(command) == "mutate"

    @pytest.mark.parametrize(
        "command",
        [
            "storage format /ext",
            "storage remove /ext/f.txt",
            "storage extract /ext/a.tar /ext/dir",
            "factory_reset",
            "power off",
            "power reboot",
            "power reboot2dfu",
            "update install /ext/update.fuf",
            "update restore /ext/backup.tar",
            "crypto store key 1 simple 128 00112233",
            "js /ext/script.js",
            # D10-10: the raw-write rows were removed and their aliases retired.
            "rfid raw write ask /ext/x",
            "lfrfid raw write ask /ext/x",
            "rfid raw_write ask /ext/x",
            "lfrfid raw_write ask /ext/x",
        ],
    )
    def test_destroy(self, command):
        assert classify(command) == "destroy"

    @pytest.mark.parametrize(
        "command",
        [
            "rfid emulate em4100 1122334455",
            "rfid raw emulate /ext/x",
            "ikey emulate dallas 1122334455667788",
            "ikey write dallas 1122334455667788",
            "nfc emulate",
            "nfc raw emulate /ext/x",
            "nfc apdu 00A4040000",
            "badusb run /ext/x.txt",
            "badusb",
        ],
    )
    def test_spoof(self, command):
        assert classify(command) == "spoof"

    @pytest.mark.parametrize(
        "command",
        [
            "subghz tx 11AA22BB 433920000 100 1 0",
            "subghz tx carrier 433920000",
            "subghz tx from file /ext/x.sub 1 0",
            "nfc field",
            "subghz chat 868150000 0",
            "ir tx nec 0x01 0x02",
            "ir tx raw f 38000 dc 50 100 200",
            "ir universal tv power",
        ],
    )
    def test_transmit(self, command):
        assert classify(command) == "transmit"


class TestPrecedence:
    def test_longest_prefix_subghz(self):
        assert classify("subghz tx 11AA22BB 433920000 100 1 0") == "transmit"
        assert classify("subghz rx 433920000 0") == "read"
        assert classify("subghz tx from file /ext/x.sub 1 0") == "transmit"
        assert classify("subghz tx carrier 433920000") == "transmit"

    def test_ir_universal_token_after_universal_decides(self):
        assert classify("ir universal list") == "read"
        assert classify("ir universal list tv") == "read"
        assert classify("ir universal tv power") == "transmit"
        assert classify("ir universal ac on") == "transmit"

    def test_rfid_families(self):
        assert classify("rfid read") == "read"
        assert classify("rfid raw read ask /ext/x") == "mutate"
        assert classify("rfid write em4100 1122334455") == "mutate"
        assert classify("rfid emulate em4100 1122334455") == "spoof"
        assert classify("rfid raw emulate /ext/x") == "spoof"

    def test_case_insensitive(self):
        assert classify("SUBGHZ TX 11 433920000") == "transmit"
        assert classify("Storage FORMAT /ext") == "destroy"

    def test_prefix_boundary_not_fooled(self):
        # 'subghz txfake' and 'jsfoo' are not the 'subghz tx' / 'js' verbs.
        assert classify("subghz txfake 1 2 3") == "destroy"
        assert classify("jsfoo /ext/x") == "destroy"

    @pytest.mark.parametrize(
        "command",
        [
            "foobar baz",
            "wibble",
            "",
            "   ",
        ],
    )
    def test_unknown_fails_closed_to_destroy(self, command):
        assert classify(command) == "destroy"

    def test_previously_unclassified_verbs_now_resolve(self):
        # These used to fall through to `destroy` (DECISIONS-batch-4 D4b-1);
        # they are real CLI verbs and now classify by their documented effect.
        assert classify("subghz write /ext/x") == "mutate"
        assert classify("lfrfid emulate") == "spoof"
        assert classify("nfc detect") == "destroy"


class TestTierAliases:
    """Alias families are explicit rows; both spellings must agree (D5-26)."""

    @pytest.mark.parametrize(
        "legacy, modern",
        [
            ("ikey", "ibutton"),
            ("rfid", "lfrfid"),
        ],
    )
    def test_alias_family_read(self, legacy, modern):
        assert classify(f"{legacy} read") == classify(f"{modern} read") == "read"

    def test_ibutton_family(self):
        assert classify("ibutton read") == "read"
        assert classify("ibutton write dallas 1122334455667788") == "mutate"
        assert classify("ibutton emulate dallas 1122334455667788") == "spoof"
        # `ikey write` is the legacy clone path and predates `ibutton write`
        # mirroring `rfid/lfrfid write`; its spoof tier is intentional.
        assert classify("ikey write dallas 1122334455667788") == "spoof"

    def test_lfrfid_family(self):
        assert classify("rfid read") == classify("lfrfid read") == "read"
        assert classify("rfid write em4100 1122334455") == classify(
            "lfrfid write em4100 1122334455"
        ) == "mutate"
        assert classify("rfid emulate em4100 1122334455") == classify(
            "lfrfid emulate em4100 1122334455"
        ) == "spoof"
        assert classify("lfrfid detect") == "read"

    def test_infrared_family(self):
        assert classify("ir rx") == classify("infrared rx") == "read"
        assert classify("ir decode /ext/in.ir /ext/out") == classify(
            "infrared decode /ext/in.ir /ext/out"
        ) == "mutate"
        assert classify("ir universal list") == classify("infrared universal list") == "read"
        assert classify("ir tx nec 0x01 0x02") == classify(
            "infrared tx nec 0x01 0x02"
        ) == "transmit"
        assert classify("ir universal tv power") == classify(
            "infrared universal tv power"
        ) == "transmit"

    def test_documented_verbs_resolve(self):
        assert classify("nfc read") == "read"
        assert classify("nfc save") == "mutate"
        assert classify("subghz read") == "read"
        assert classify("bt hci info") == "read"
        assert classify("usb") == "read"
        # `usb` is a namespace verb now; an unknown subcommand fails closed.
        assert classify("usb status") == "destroy"


class TestArgumentEscalation:
    def test_vetted_receive_with_blocked_frequency_stays_read(self):
        # Receive is observe, not emission; the resolver applies the receive
        # policy (sensitive here), not a transmit approval.
        assert classify("subghz rx 406000000 0") == "read"

    def test_mutate_with_blocked_frequency_becomes_transmit(self):
        assert classify("subghz encrypt keeloq /ext/a /ext/b 406000000") == "transmit"

    def test_mutate_destructive_args_become_destroy(self):
        assert classify("storage write /int/f.txt hello") == "destroy"
        assert classify("lfrfid write factory /int/x") == "destroy"
        assert classify("input send factory ok") == "destroy"

    def test_format_argument_escalates(self):
        # A bare `format` argument (device sub-verb form) is destructive; the
        # same word inside a path is data, not a command.
        assert classify("storage write format") == "destroy"
        assert classify("storage write /ext/format") == "mutate"

    def test_destructive_path_inside_deeper_verb_is_data(self):
        # `.sub`/raw filenames are data, not verbs; only mutate-level args count.
        assert classify("subghz encrypt keeloq /ext/a /ext/format 00") == "mutate"
        assert classify("ir decode /ext/format.ir /ext/out") == "mutate"

    def test_benign_args_do_not_escalate(self):
        assert classify("storage write /ext/notes.txt hello") == "mutate"
        assert classify("storage read /ext/int") == "read"

    @pytest.mark.parametrize(
        "command",
        [
            "loader open NFC",
            "loader open nfc emulate",
            'loader open "NFC Emulate"',
            "loader open Bad-USB",
            "loader open Bad_USB",
            "loader open badusb",
            "loader open Ducky",
            "loader open U2F",
            "loader open HID",
            "loader open /ext/apps/Tools/Bad-USB.fap",
        ],
    )
    def test_loader_open_spoof_app_escalates_to_spoof(self, command):
        assert classify(command) == "spoof"

    @pytest.mark.parametrize(
        "command",
        [
            "loader open Sub-GHz",
            "loader open Sub-GHz Remote",
            "loader open subghz",
            "loader open Frequency Analyzer",
        ],
    )
    def test_loader_open_transmitting_app_escalates_to_transmit(self, command):
        assert classify(command) == "transmit"

    @pytest.mark.parametrize(
        "command",
        [
            "loader open Clock",
            "loader open About",
            "loader open Storage",
        ],
    )
    def test_loader_open_benign_app_stays_mutate(self, command):
        assert classify(command) == "mutate"

    @pytest.mark.parametrize(
        "command",
        [
            # Unknown⇒gated (D1-1): a user FAP or a new firmware app is never
            # default-allowed, under any spelling or SD path.
            "loader open MyCustomTool",
            "loader open /ext/apps/x/Unknown.fap",
            "loader open /ext/apps/x/my_tool.fap",
        ],
    )
    def test_loader_open_unknown_app_is_gated_as_destroy(self, command):
        assert classify(command) == "destroy"

    def test_bare_loader_open_stays_mutate(self):
        # Status quo (S1 §5.6): malformed, fails on the device anyway.
        assert classify("loader open") == "mutate"

    @pytest.mark.parametrize(
        "command",
        [
            "loader open subghz_spectrum",
            "loader open Spectrum CSV",
            "loader open /ext/apps/Tools/subghz_spectrum.fap",
            "loader open subghz_spectrum.fap",
        ],
    )
    def test_privileged_spectrum_launch_is_refused(self, command):
        result = check_command(command, cfg())
        assert result is not None
        assert result["code"] == "privileged_fap"


class TestExtractTxFrequency:
    def test_subghz_tx(self):
        assert extract_tx_frequency("subghz tx 11AA22BB 433920000 100 1 0") == 433920000

    def test_subghz_tx_carrier(self):
        assert extract_tx_frequency("subghz tx carrier 433920000") == 433920000

    def test_subghz_chat(self):
        assert extract_tx_frequency("subghz chat 868150000 0") == 868150000

    def test_from_file_has_no_frequency(self):
        assert extract_tx_frequency("subghz tx from file /ext/x.sub 1 0") is None

    def test_non_tx_has_none(self):
        assert extract_tx_frequency("subghz rx 433920000 0") is None
        assert extract_tx_frequency("led bl 255") is None

    def test_malformed_has_none(self):
        assert extract_tx_frequency("subghz tx") is None
        assert extract_tx_frequency("subghz tx notanumber") is None
        assert extract_tx_frequency("subghz tx 11AA22BB") is None
        assert extract_tx_frequency("subghz chat") is None


class TestFrequencyParsing:
    """C1: the device stops at the first non-digit; a suffix must be a unit."""

    @pytest.mark.parametrize(
        "token,expected",
        [
            ("406000000", 406_000_000),
            ("406MHz", 406_000_000),
            ("406KHz", 406_000),
            ("406Hz", 406),
            ("3GHz", 3_000_000_000),
        ],
    )
    def test_parse_table(self, token, expected):
        assert extract_tx_frequency(f"subghz tx 00 {token} 100 1 0") == expected

    @pytest.mark.parametrize(
        "token", ["406000000.0", "406e6", "406000000abc", "406MHzx"]
    )
    def test_unparseable_frequency_fails_closed(self, token):
        # Would previously return None and let a blocked band through with
        # allow_transmit+confirm; now it is refused before any transmit.
        env = check_command(
            f"subghz tx 00 {token} 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "refused_input"
        assert env["code"] == "safety_refused_input"

    def test_dotted_blocked_frequency_never_reaches_wire_decision(self):
        # 406 MHz in a decimal form must not be treated as "no frequency".
        assert check_command(
            "subghz tx 00 406000000.0 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )["status"] == "refused_input"

    def test_from_file_still_unverifiable_not_unparseable(self):
        env = check_command("subghz tx from file /ext/x.sub 1 0", DEFAULT_CONFIG)
        assert env["status"] == "approval_required"


class TestEscalation:
    def test_non_ism_observe_stays_read(self):
        assert classify("subghz rx 450000000 0") == "read"

    def test_ism_read_frequency_stays_read(self):
        assert classify("subghz rx 433920000 0") == "read"

    def test_small_integers_are_not_frequencies(self):
        assert classify("power 5v 1") == "mutate"
        assert classify("led bl 255") == "mutate"

    def test_out_of_range_observe_is_refused(self):
        env = check_command("subghz rx 2400MHz 0", DEFAULT_CONFIG)
        assert env is not None
        assert env["code"] == "observe_out_of_range"

    def test_non_ism_observe_is_allowed(self):
        assert check_command("subghz rx 450000000 0", DEFAULT_CONFIG) is None


class TestValidateInput:
    def test_valid(self):
        assert validate_input("led bl 255") is None
        assert validate_input("storage read /ext/file.txt") is None

    def test_empty(self):
        assert validate_input("") is not None
        assert validate_input("   ") is not None

    def test_too_long(self):
        assert validate_input("led " + "a" * MAX_COMMAND_BYTES) is not None

    def test_newline(self):
        assert validate_input("led bl 255\npower off") is not None
        assert validate_input("led bl 255\rpower off") is not None

    @pytest.mark.parametrize("ch", [";", "|", "&", "$", "`", ">", "<", "!", "#"])
    def test_forbidden_chars(self, ch):
        assert validate_input(f"led bl 255 {ch} rm") is not None

    def test_backslash_forbidden(self):
        # No documented Flipper command uses `\`, and it aliases the `/int`
        # root, so it is rejected at input (S2).
        assert validate_input("storage write \\int/f.txt hi") is not None

    def test_check_command_refuses_backslash_path(self):
        env = check_command("storage write \\int/f.txt hi", DEFAULT_CONFIG)
        assert env is not None
        assert env["code"] == "safety_refused_input"

    def test_validate_input_separate_from_path_escalation(self):
        # The classifier's path rule must not depend on validate_input (a
        # future relaxed `_FORBIDDEN_CHARS` must not reopen `\int`).
        assert validate_input("storage write \\int/f.txt hi") is not None
        assert classify("storage write \\int/f.txt hi") == "destroy"
        assert classify("storage write /int/f.txt hi") == "destroy"

    def test_check_command_refuses_bad_input(self):
        env = check_command("led bl 255; power off", DEFAULT_CONFIG)
        assert env is not None
        assert env["status"] == "refused_input"
        assert env["code"] == "safety_refused_input"
        assert env["tier"] is None


class TestCheckCommandAllowed:
    @pytest.mark.parametrize(
        "command",
        ["led bl 255", "info device", "storage list /ext", "subghz rx 433920000 0"],
    )
    def test_read_and_mutate_allowed_without_approval(self, command):
        assert check_command(command, DEFAULT_CONFIG) is None

    def test_default_config_argument_optional(self):
        assert check_command("led bl 255") is None

    def test_ism_with_flag_and_confirm_allowed(self):
        assert (
            check_command(
                f"subghz tx 00 {ISM_FREQ} 100 1 0",
                DEFAULT_CONFIG,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_human_authorized_band_allowed(self):
        config = cfg(
            human_authorized=[
                {"range_hz": [450_000_000, 450_500_000], "authorized_by": "jdoe"}
            ]
        )
        assert (
            check_command(
                f"subghz tx 00 {NON_ISM_FREQ} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )


class TestApprovalInstructions:
    def test_destroy_does_not_mention_human_authorized(self):
        env = check_command("storage format /ext", DEFAULT_CONFIG)
        assert "human_authorized" not in env["how_to_approve"]
        assert "allow_transmit" in env["how_to_approve"]
        assert "TRANSMIT" in env["how_to_approve"]

    def test_transmit_names_both_paths(self):
        env = check_command(f"subghz tx 00 {ISM_FREQ} 100 1 0", DEFAULT_CONFIG)
        assert "human_authorized" in env["how_to_approve"]


class TestOneTimeAllowed:
    def test_one_time_disabled_ignores_allow_transmit(self):
        config = cfg(approval={"one_time_allowed": False, "require_confirm_phrase": True})
        env = check_command(
            f"subghz tx 00 {ISM_FREQ} 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "approval_required"


class TestCheckCommandApproval:
    def test_transmit_refused_by_default(self):
        env = check_command(f"subghz tx 00 {ISM_FREQ} 100 1 0", DEFAULT_CONFIG)
        assert env is not None
        assert env["success"] is False
        assert env["status"] == "approval_required"
        assert env["code"] == "safety_approval_required"
        assert env["tier"] == "transmit"
        assert env["frequency_hz"] == int(ISM_FREQ)
        assert "human_authorized" in env["how_to_approve"]
        assert "allow_transmit" in env["how_to_approve"]
        assert "TRANSMIT" in env["how_to_approve"]

    def test_non_ism_non_authorized_needs_both_paths(self):
        env = check_command(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "refused_input"
        assert env["frequency_hz"] == int(NON_ISM_FREQ)
        assert env["code"] == "band_not_allowed"
        assert "allowed_tx_bands" in env["message"]
        assert "human_authorized" in env["message"]

    def test_missing_confirm_phrase_refused(self):
        env = check_command(
            f"subghz tx 00 {ISM_FREQ} 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
        )
        assert env is not None
        assert env["status"] == "approval_required"

    def test_wrong_confirm_phrase_refused(self):
        env = check_command(
            f"subghz tx 00 {ISM_FREQ} 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="transmit",
        )
        assert env is not None
        assert env["status"] == "approval_required"

    def test_confirm_phrase_not_required_when_disabled(self):
        config = cfg(approval={"one_time_allowed": True, "require_confirm_phrase": False})
        assert (
            check_command(
                f"subghz tx 00 {ISM_FREQ} 100 1 0",
                config,
                allow_transmit=True,
            )
            is None
        )

    @pytest.mark.parametrize(
        "command", ["storage format /ext", "factory_reset", "nfc emulate", "badusb"]
    )
    def test_gated_tiers_need_approval(self, command):
        env = check_command(command, DEFAULT_CONFIG)
        assert env is not None
        assert env["status"] == "approval_required"
        assert env["tier"] == classify(command)

    def test_destroy_allowed_with_flag_and_confirm(self):
        assert (
            check_command(
                "storage format /ext",
                DEFAULT_CONFIG,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_destroy_needs_no_frequency(self):
        env = check_command("factory_reset", DEFAULT_CONFIG)
        assert env["frequency_hz"] is None


class TestTxFromFile:
    def test_needs_approval_and_says_unverifiable(self):
        command = "subghz tx from file /ext/x.sub 1 0"
        env = check_command(command, DEFAULT_CONFIG)
        assert env is not None
        assert env["status"] == "approval_required"
        assert env["tier"] == "transmit"
        assert env["frequency_hz"] is None
        assert ".sub" in env["message"]

    def test_allowed_with_flag_and_confirm(self):
        assert (
            check_command(
                "subghz tx from file /ext/x.sub 1 0",
                DEFAULT_CONFIG,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )


class TestBlockedBands:
    def test_blocked_band_refused_with_flag_and_confirm(self):
        env = check_command(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "blocked_band"
        assert env["code"] == "safety_blocked_band"
        assert env["tier"] == "transmit"
        assert env["frequency_hz"] == int(BLOCKED_FREQ)
        assert "blocked_band_overrides" in env["how_to_approve"]

    @pytest.mark.parametrize("low,high,_reason", BLOCKED_BANDS)
    def test_each_blocked_band_edge_is_refused(self, low, high, _reason):
        for freq in {low, high, (low + high) // 2}:
            if freq > 928_000_000:
                continue
            env = check_command(
                f"subghz tx 00 {freq} 100 1 0",
                DEFAULT_CONFIG,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            assert env is not None and env["status"] == "blocked_band", freq

    def test_override_in_config_allows_blocked_band(self):
        config = cfg(blocked_band_overrides=[valid_override()])
        assert (
            check_command(
                f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_override_still_requires_approval(self):
        config = cfg(blocked_band_overrides=[valid_override()])
        env = check_command(f"subghz tx 00 {BLOCKED_FREQ} 100 1 0", config)
        assert env is not None
        assert env["status"] == "approval_required"

    def test_override_without_range_is_inert_hand_built(self):
        # A hand-built config bypasses config.py's validation; an override
        # that names a band but no Hz range must not apply either.
        entry = valid_override()
        del entry["range_hz"]
        env = check_command(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
            cfg(blocked_band_overrides=[entry]),
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    def test_override_label_mismatch_still_matches_by_range(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(
                    band="EPIRB (renamed by operator)", range_hz=[399_900_000, 410_000_000]
                )
            ]
        )
        assert (
            check_command(
                f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_override_for_other_band_does_not_apply(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(band="869-894 MHz", range_hz=[869_000_000, 894_000_000])
            ]
        )
        env = check_command(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    @pytest.mark.parametrize(
        "missing", ["acknowledged", "reason", "authorized_by"]
    )
    def test_incomplete_override_hand_built_config_has_no_effect(self, missing):
        entry = valid_override()
        if missing == "acknowledged":
            entry["acknowledged"] = False
        else:
            del entry[missing]
        config = cfg(blocked_band_overrides=[entry])
        env = check_command(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    @pytest.mark.parametrize(
        "missing", ["acknowledged", "reason", "authorized_by"]
    )
    def test_incomplete_override_through_load_config_is_dropped(self, tmp_path, missing):
        entry = valid_override()
        if missing == "acknowledged":
            entry["acknowledged"] = False
        else:
            del entry[missing]
        assert "range_hz" in entry
        config = load_config(write_config(tmp_path, {"blocked_band_overrides": [entry]}))
        assert config["safety"]["blocked_band_overrides"] == []
        env = check_command(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    def test_complete_override_through_load_config_applies(self, tmp_path):
        config = load_config(
            write_config(tmp_path, {"blocked_band_overrides": [valid_override()]})
        )
        assert (
            check_command(
                f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )


class TestReadOnlyMode:
    def test_gated_and_mutate_refused(self):
        config = cfg(read_only=True)
        for command in [
            "led bl 255",
            "storage format /ext",
            "nfc emulate",
            f"subghz tx 00 {ISM_FREQ} 100 1 0",
        ]:
            env = check_command(command, config, allow_transmit=True, confirm="TRANSMIT")
            assert env is not None, command
            assert env["status"] == "read_only_mode"
            assert env["code"] == "safety_read_only"

    def test_read_still_allowed(self):
        assert check_command("info device", cfg(read_only=True)) is None


class TestEscalatedCommandsAreGated:
    def test_destructive_argument_requires_approval(self):
        env = check_command("storage write /int/f.txt hi", DEFAULT_CONFIG)
        assert env is not None
        assert env["tier"] == "destroy"
        assert env["status"] == "approval_required"

    def test_loader_open_dangerous_app_requires_approval(self):
        env = check_command("loader open badusb", DEFAULT_CONFIG)
        assert env is not None
        assert env["tier"] == "spoof"

    def test_mutate_with_blocked_frequency_is_blocked(self):
        # Rule 4 escalation is a classifier rule, independent of approval args.
        assert classify(f"subghz encrypt keeloq /ext/a /ext/b {BLOCKED_FREQ}") == "transmit"
        env = check_command(
            f"subghz encrypt keeloq /ext/a /ext/b {BLOCKED_FREQ}",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "blocked_band"


class TestIsSafetyActive:
    def test_true_on_defaults(self):
        assert is_safety_active() is True

    def test_selftest_detects_wiped_blocklist(self, monkeypatch):
        # With BLOCKED_BANDS empty the 406 MHz probe no longer refuses as
        # blocked_band, so a self-test that only checked "some refusal" would
        # report active while the band gate is dead (D5-25).
        monkeypatch.setattr(safety, "BLOCKED_BANDS", [])
        assert is_safety_active() is False


class TestEnvelopeShape:
    def test_refusal_has_exact_fields(self):
        env = check_command(f"subghz tx 00 {BLOCKED_FREQ} 100 1 0", DEFAULT_CONFIG)
        assert set(env) == {
            "success",
            "status",
            "code",
            "tier",
            "command",
            "frequency_hz",
            "message",
            "how_to_approve",
        }

    def test_approval_envelope_omits_how_to_approve_never(self):
        env = check_command("storage format /ext", DEFAULT_CONFIG)
        assert "how_to_approve" in env

    def test_no_how_to_approve_on_read_only(self):
        env = check_command("storage format /ext", cfg(read_only=True))
        assert "how_to_approve" not in env

    def test_never_mutates_input_config(self):
        config = cfg()
        snapshot = copy.deepcopy(config)
        check_command("subghz tx 00 406000000 100 1 0", config, True, "TRANSMIT")
        assert config == snapshot


class TestBatchGate:
    GATED_A = f"subghz tx 00 {ISM_FREQ} 100 1 0"
    GATED_B = "storage format /ext"

    def _cfg(self, mode):
        return cfg(approval={"mode": mode, "one_time_allowed": True, "require_confirm_phrase": True})

    def test_all_read_batch_passes(self):
        assert batch_gate(["info", "storage list /ext"], self._cfg("manual")) is None

    @pytest.mark.parametrize("mode", ["manual", "auto"])
    def test_single_gated_command_passes(self, mode):
        assert batch_gate(["info", self.GATED_A], self._cfg(mode)) is None

    def test_two_gated_in_manual_refused(self):
        env = batch_gate([self.GATED_A, self.GATED_B], self._cfg("manual"))
        assert env is not None
        assert env["success"] is False
        assert env["status"] == "approval_required"
        assert env["code"] == "safety_approval_required"
        assert env["tier"] is None
        assert env["command"] is None
        assert env["frequency_hz"] is None
        assert "manual mode permits one gated command per call" in env["message"]

    def test_two_gated_in_auto_passes(self):
        assert batch_gate([self.GATED_A, self.GATED_B], self._cfg("auto")) is None


class TestReadOnlyFileWrites:
    """D8-40: file-writing verbs are mutate, so read-only refuses them."""

    @pytest.mark.parametrize(
        "command",
        [
            "ir decode /ext/in.ir /ext/out",
            "rfid raw read ask /ext/r",
            "lfrfid raw read ask /ext/r",
        ],
    )
    def test_file_writing_reads_refused_in_read_only(self, command):
        config = cfg(read_only=True)
        env = check_command(command, config)
        assert env is not None
        assert env["code"] == "safety_read_only"
        assert env["tier"] == "mutate"

    def test_underscore_band_bypass_is_closed(self):
        # D8-40 reproducer: the underscore form must classify as transmit and
        # hit the blocked-band check, not fall through to destroy.
        assert classify("subghz tx_carrier 406000000") == "transmit"
        env = check_command(
            "subghz tx_carrier 406000000",
            DEFAULT_CONFIG,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["code"] == "safety_blocked_band"


class TestBlockedBandBypassRegression:
    """D8-40 follow-up: an unreadable TX frequency must fail closed even when a
    later token looks like a valid frequency, and uppercase hex is not a key."""

    @pytest.mark.parametrize(
        "command",
        [
            "subghz tx 00 406000000A 100 1 0",
            "subghz tx 00 406000000.0 433920000 1 0",
            "subghz tx_carrier 406000000E 433920000",
            "subghz tx carrier 406000000E 433920000",
        ],
    )
    def test_unreadable_frequency_refused(self, command):
        env = check_command(
            command, DEFAULT_CONFIG, allow_transmit=True, confirm="TRANSMIT"
        )
        assert env is not None
        assert env["code"] == "safety_refused_input"

    def test_control_character_refused(self):
        assert validate_input("led bl 255\x03") is not None
        assert validate_input("led bl 255\x7f") is not None

    @pytest.mark.parametrize(
        "command",
        [
            "storage write /ext/../int/x",
            "storage write //int/x",
            "storage write /ext/./../int/x",
        ],
    )
    def test_path_traversal_to_internal_flash_escalates(self, command):
        assert classify(command) == "destroy"


class TestFrequencyKnowledge:
    def test_fixed_table_is_code_owned(self):
        assert FIXED_FREQUENCY_HZ == {"nfc field": 13_560_000}

    def test_normal_tx_is_known(self):
        command = f"subghz tx 00 {ISM_FREQ} 100 1 0"
        assert frequency_known(command) is True
        assert frequency_hz(command) == int(ISM_FREQ)

    def test_escalated_read_frequency_is_known(self):
        command = f"subghz rx {NON_ISM_FREQ} 0"
        assert frequency_known(command) is True
        assert frequency_hz(command) == int(NON_ISM_FREQ)

    def test_file_borne_tx_is_unknown_and_never_scanned(self):
        command = "subghz tx from file /ext/433920000.sub 1 0"
        assert frequency_known(command) is False
        assert frequency_hz(command) is None

    def test_transmitting_loader_app_is_unknown(self):
        assert frequency_known("loader open Sub-GHz") is False
        assert frequency_hz("loader open Sub-GHz") is None

    def test_nfc_field_is_known_at_13_56_mhz(self):
        assert frequency_known("nfc field") is True
        assert frequency_hz("nfc field") == 13_560_000

    def test_ir_tx_is_known_without_an_rf_band(self):
        assert frequency_known("ir tx nec 0x01 0x02") is True
        assert frequency_hz("ir tx nec 0x01 0x02") is None
        assert frequency_known("ir universal tv power") is True
        assert frequency_hz("ir universal tv power") is None

    def test_unparseable_tx_frequency_is_unknown(self):
        assert frequency_known("subghz tx 00 406000000.0 100 1 0") is False


class TestResolveAuthorization:
    def test_read_is_allowed_with_na_grant(self):
        result = resolve_authorization("info device", DEFAULT_CONFIG)
        assert result["allowed"] is True
        assert result["tier"] == "read"
        assert result["grant"] == "n/a"
        assert result["approval"] == "n/a"
        assert result["refusal"] is None

    def test_default_transmit_is_one_time(self):
        command = f"subghz tx 00 {ISM_FREQ} 100 1 0"
        result = resolve_authorization(command, DEFAULT_CONFIG)
        assert result["tier"] == "transmit"
        assert result["frequency_hz"] == int(ISM_FREQ)
        assert result["frequency_known"] is True
        assert result["grant"] == "ism_default"
        assert result["approval"] == "one_time"
        assert result["allowed"] is False
        assert result["refusal"]["status"] == "approval_required"

    def test_standing_explicit_allowed_band(self):
        config = cfg(
            standing_tx=True,
            allowed_tx_bands=[
                {"range_hz": [450_000_000, 450_500_000], "standing": True}
            ],
        )
        result = resolve_authorization(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config
        )
        assert result["allowed"] is True
        assert result["grant"] == "allowed_band"
        assert result["approval"] == "standing"
        assert result["refusal"] is None
        assert standing_authorization(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config
        ) is True

    def test_standing_authorization_is_false_for_one_time_path(self):
        assert (
            standing_authorization(f"subghz tx 00 {ISM_FREQ} 100 1 0", DEFAULT_CONFIG)
            is False
        )

    def test_standing_requires_explicit_band_opt_in(self):
        config = cfg(
            standing_tx=True,
            allowed_tx_bands=[{"range_hz": [450_000_000, 450_500_000]}],
        )
        result = resolve_authorization(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config
        )
        assert result["allowed"] is False
        assert result["approval"] == "one_time"

    def test_standing_human_authorized(self):
        config = cfg(
            standing_tx=True,
            human_authorized=[
                {"range_hz": [450_000_000, 450_500_000], "authorized_by": "jdoe"}
            ],
        )
        result = resolve_authorization(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config
        )
        assert result["allowed"] is True
        assert result["grant"] == "human_authorized"
        assert result["approval"] == "standing"

    def test_regional_defaults_never_stand(self):
        result = resolve_authorization(
            f"subghz tx 00 {ISM_FREQ} 100 1 0", cfg(standing_tx=True)
        )
        assert result["allowed"] is False
        assert result["approval"] == "one_time"
        assert result["grant"] == "ism_default"

    def test_unknown_frequency_never_stands(self):
        config = cfg(standing_tx=True)
        result = resolve_authorization(
            "subghz tx from file /ext/433920000.sub 1 0", config
        )
        assert result["frequency_known"] is False
        assert result["allowed"] is False
        assert result["approval"] == "one_time"
        assert result["grant"] == "none"

    def test_unknown_frequency_one_time_still_requires_approval(self):
        config = cfg(standing_tx=True)
        assert (
            check_command(
                "subghz tx from file /ext/x.sub 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_destroy_and_spoof_never_stand(self):
        config = cfg(standing_tx=True)
        for command, tier in [
            ("storage format /ext", "destroy"),
            ("nfc emulate", "spoof"),
        ]:
            result = resolve_authorization(command, config)
            assert result["tier"] == tier
            assert result["approval"] == "one_time"
            assert result["allowed"] is False

    def test_one_time_disabled_does_not_block_standing(self):
        config = cfg(
            standing_tx=True,
            allowed_tx_bands=[
                {"range_hz": [450_000_000, 450_500_000], "standing": True}
            ],
            approval={"one_time_allowed": False, "require_confirm_phrase": True},
        )
        assert (
            check_command(f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config) is None
        )

    def test_read_only_wins_over_standing(self):
        config = cfg(
            standing_tx=True,
            read_only=True,
            allowed_tx_bands=[
                {"range_hz": [450_000_000, 450_500_000], "standing": True}
            ],
        )
        result = resolve_authorization(
            f"subghz tx 00 {NON_ISM_FREQ} 100 1 0", config
        )
        assert result["allowed"] is False
        assert result["refusal"]["code"] == "safety_read_only"

    def test_ir_stands_without_a_band_entry(self):
        result = resolve_authorization(
            "ir tx nec 0x01 0x02", cfg(standing_tx=True)
        )
        assert result["allowed"] is True
        assert result["approval"] == "standing"
        assert result["grant"] == "n/a"

    def test_nfc_field_standing_requires_13_56_authorization(self):
        config = cfg(
            standing_tx=True,
            allowed_tx_bands=[
                {"range_hz": [13_400_000, 13_700_000], "standing": True}
            ],
        )
        result = resolve_authorization("nfc field", config)
        assert result["frequency_hz"] == 13_560_000
        assert result["frequency_known"] is True
        assert result["allowed"] is True
        assert result["approval"] == "standing"

    def test_nfc_field_one_time_needs_band_authorization(self):
        env = check_command(
            "nfc field",
            cfg(standing_tx=True),
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert env["status"] == "refused_input"

    def test_blocked_override_is_always_one_time(self):
        config = cfg(
            standing_tx=True,
            blocked_band_overrides=[valid_override()],
            human_authorized=[
                {
                    "range_hz": [399_900_000, 410_000_000],
                    "authorized_by": "jdoe",
                }
            ],
        )
        result = resolve_authorization(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0", config
        )
        assert result["allowed"] is False
        assert result["approval"] == "one_time"
        assert result["blocked_band"][2]
        assert result["override"] is not None
        assert (
            check_command(
                f"subghz tx 00 {BLOCKED_FREQ} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            )
            is None
        )

    def test_blocked_band_without_override_refuses_even_when_standing(self):
        result = resolve_authorization(
            f"subghz tx 00 {BLOCKED_FREQ} 100 1 0", cfg(standing_tx=True)
        )
        assert result["allowed"] is False
        assert result["approval"] == "n/a"
        assert result["refusal"]["status"] == "blocked_band"
        assert "Standing transmit never applies" in result["refusal"][
            "how_to_approve"
        ]

    def test_role_grant_values_are_stable(self):
        result = resolve_authorization("factory_reset", DEFAULT_CONFIG)
        assert result["grant"] == "none"
        assert result["approval"] == "one_time"


class TestBangAlias:
    def test_exact_bang_is_allowed(self):
        assert validate_input("!") is None
        assert classify("!") == "read"
        assert check_command("!", DEFAULT_CONFIG) is None

    @pytest.mark.parametrize("command", ["!foo", "! foo", "!!", "!\n", "! \n"])
    def test_non_exact_bang_is_refused(self, command):
        assert validate_input(command) is not None
        env = check_command(command, DEFAULT_CONFIG)
        assert env is not None
        assert env["status"] == "refused_input"


class TestBatchGateStanding:
    STANDING_TX = f"subghz tx 00 {NON_ISM_FREQ} 100 1 0"

    def _standing_cfg(self):
        return cfg(
            standing_tx=True,
            allowed_tx_bands=[
                {"range_hz": [450_000_000, 450_500_000], "standing": True}
            ],
            approval={
                "mode": "manual",
                "one_time_allowed": True,
                "require_confirm_phrase": True,
            },
        )

    def test_two_standing_commands_do_not_trip_manual_batch_gate(self):
        assert (
            batch_gate(["info", self.STANDING_TX, self.STANDING_TX], self._standing_cfg())
            is None
        )

    def test_one_standing_plus_one_one_time_passes(self):
        assert (
            batch_gate(
                ["info", self.STANDING_TX, "storage format /ext"],
                self._standing_cfg(),
            )
            is None
        )

    def test_two_non_standing_commands_still_refused(self):
        env = batch_gate(
            ["storage format /ext", "nfc emulate"], self._standing_cfg()
        )
        assert env is not None
        assert env["status"] == "approval_required"


class TestOverrideExactFrequency:
    """D10: an override covers the commanded frequency, never the band midpoint."""

    def test_whole_band_override_still_covers_every_frequency(self):
        config = cfg(blocked_band_overrides=[valid_override()])
        for freq in (400_500_000, 404_950_000, 406_000_000, 409_500_000):
            assert check_command(
                f"subghz tx 00 {freq} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            ) is None

    def test_narrow_override_covers_only_its_slice(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(range_hz=[405_900_000, 406_100_000])
            ]
        )
        assert check_command(
            "subghz tx 00 406000000 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        ) is None
        env = check_command(
            "subghz tx 00 400500000 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    def test_midpoint_only_override_no_longer_unlocks_band(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(range_hz=[404_900_000, 405_000_000])
            ]
        )
        env = check_command(
            "subghz tx 00 406000000 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None and env["status"] == "blocked_band"

    def test_endpoints_inclusive(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(range_hz=[405_900_000, 406_100_000])
            ]
        )
        for freq in (405_900_000, 406_100_000):
            assert check_command(
                f"subghz tx 00 {freq} 100 1 0",
                config,
                allow_transmit=True,
                confirm="TRANSMIT",
            ) is None

    def test_refusal_names_an_override_that_does_not_cover_frequency(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(range_hz=[405_900_000, 406_100_000])
            ]
        )
        env = check_command(
            "subghz tx 00 400500000 100 1 0",
            config,
            allow_transmit=True,
            confirm="TRANSMIT",
        )
        assert env is not None
        assert "none covers" in env["how_to_approve"]
        assert "range_hz" in env["how_to_approve"]

    def test_override_still_requires_one_time_approval(self):
        config = cfg(
            blocked_band_overrides=[
                valid_override(range_hz=[405_900_000, 406_100_000])
            ]
        )
        env = check_command("subghz tx 00 406000000 100 1 0", config)
        assert env is not None and env["status"] == "approval_required"
