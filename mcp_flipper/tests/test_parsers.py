import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers import (  # noqa: E402
    firmware_error,
    normalize_device_info,
    parse_device_info,
    parse_power_info,
    parse_rssi_report,
    parse_storage_info,
    parse_storage_stat,
    parse_uptime,
)

RAW = Path(__file__).parent / "fixtures" / "raw"


def load(name: str) -> str:
    # Bytes, not read_text: universal-newline translation would hide the real
    # \r\n framing the parsers must tolerate.
    return (RAW / name).read_bytes().decode("utf-8")


class TestParseDeviceInfo:
    def test_dotted_keys_keep_dots_and_string_versions(self):
        parsed = parse_device_info(load("device_info__captured.txt"))
        assert parsed["firmware.version"] == "1.3.4"
        assert parsed["hardware.uid"] == "AABBCCDDEEFF0011"
        assert parsed["radio.stack.major"] == 1
        assert parsed["radio.stack.minor"] == 20
        assert parsed["radio.stack.sub"] == 0
        assert parsed["format.major"] == 3

    def test_booleans_and_dotted_values(self):
        parsed = parse_device_info(load("device_info__captured.txt"))
        assert parsed["radio.alive"] is True
        assert parsed["firmware.commit.dirty"] is False
        assert parsed["firmware.origin.git"].startswith("https://github.com/")

    def test_echo_and_prompt_are_not_keys(self):
        parsed = parse_device_info(load("device_info__captured.txt"))
        assert "info device" not in parsed
        assert ">:" not in parsed
        assert all("." in key for key in parsed)

    def test_normalizer_builds_documented_fields(self):
        normalized = normalize_device_info(
            parse_device_info(load("device_info__captured.txt"))
        )
        assert normalized["firmware_version"] == "1.3.4"
        assert normalized["radio_stack_version"] == "1.20.0"
        assert normalized["name"] == "TestDevice"

    def test_missing_fields_degrade_without_raising(self):
        assert parse_device_info("") == {}
        assert parse_device_info("info device\r\n\r\n>: ") == {}
        normalized = normalize_device_info({})
        assert normalized["firmware_version"] == "unknown"
        assert normalized["radio_stack_version"] == "unknown"


class TestParsePowerInfo:
    def test_level_and_charge_state(self):
        parsed = parse_power_info(load("power_info__captured.txt"))
        assert parsed["battery_level_pct"] == 3
        assert parsed["battery_charging"] is True

    def test_raw_keys_survive(self):
        parsed = parse_power_info(load("power_info__captured.txt"))
        assert parsed["battery.voltage"] == 3516
        assert parsed["capacity.full"] == 2100
        assert parsed["charge.state"] == "charging"

    def test_missing_level_does_not_raise(self):
        parsed = parse_power_info("info power\r\n\r\n>: ")
        assert parsed.get("battery_level_pct") is None
        assert parsed["battery_charging"] is False


class TestParseStorageInfo:
    def test_positional_block_is_parsed(self):
        parsed = parse_storage_info(load("storage_info__captured.txt"))
        assert parsed["total_kb"] == 15556096
        assert parsed["free_kb"] == 15501312
        assert parsed["label"] == "FLIPPER SD"
        assert parsed["type"] == "FAT32"
        assert parsed["serial"] == "00000000 00/0000"

    def test_missing_fields_are_omitted(self):
        parsed = parse_storage_info("storage info /ext\r\n\r\n>: ")
        assert "total_kb" not in parsed
        assert "label" not in parsed


class TestParseUptime:
    def test_real_humanized_format(self):
        assert parse_uptime("Uptime: 12h34m56s") == 12 * 3600 + 34 * 60 + 56

    def test_bare_seconds_with_suffix(self):
        assert parse_uptime("123s") == 123

    def test_bare_integer_is_seconds(self):
        assert parse_uptime("123") == 123

    def test_days_and_prompt_framing(self):
        assert parse_uptime("Uptime: 1d2h3m4s\r\n>:") == 86400 + 7200 + 180 + 4

    def test_unparseable_returns_none(self):
        assert parse_uptime("") is None
        assert parse_uptime("no uptime here") is None
        assert parse_uptime("Uptime: ?") is None


class TestParseStorageStat:
    def test_missing_path_variants(self):
        for text in (
            "Storage error: not found",
            "No such file or directory",
            "path does not exist",
        ):
            assert parse_storage_stat(text) == {"exists": False}

    def test_file_with_size(self):
        assert parse_storage_stat("File, size: 42\r\n>:") == {
            "exists": True,
            "kind": "file",
            "size": 42,
        }

    def test_directory(self):
        assert parse_storage_stat("Directory\r\n>:") == {
            "exists": True,
            "kind": "directory",
        }

    def test_unknown_is_empty_not_guessed(self):
        assert parse_storage_stat("") == {}
        assert parse_storage_stat("something else") == {}


class TestNormalizeDeviceInfo:
    def test_system_debug_is_boolean(self):
        parsed = parse_device_info(load("device_info__captured.txt"))
        assert normalize_device_info(parsed)["system_debug"] is False
        assert normalize_device_info({"system.debug": 1})["system_debug"] is True


def test_storage_stat_not_exist_and_storage_summary():
    from parsers import parse_storage_stat

    assert parse_storage_stat(
        "storage stat /ext/nope\r\nStorage error: file/dir not exist"
    ) == {"exists": False}
    assert parse_storage_stat(
        "storage stat /ext\r\nStorage, 15556096KiB total, 15501440KiB free"
    ) == {
        "exists": True,
        "kind": "storage",
        "total_kb": 15556096,
        "free_kb": 15501440,
    }


class TestFirmwareError:
    def test_usage_and_illegal_option(self):
        assert firmware_error("Usage: nfc <cmd>\r\nCmd list:\r\n>:") == "Usage: nfc <cmd>"
        assert firmware_error("illegal option -- ?\r\n>:", "x") == "illegal option -- ?"
        assert firmware_error("Cmd list:\r\n>:") == "Cmd list:"
        assert firmware_error("Error open file /ext/subghz/test.sub\r\n>:") == (
            "Error open file /ext/subghz/test.sub"
        )

    def test_normal_output_is_not_a_failure(self):
        assert firmware_error("Packets received 12\r\n>:") is None
        assert firmware_error("RSSI: -86.5dbm\r\n>:") is None
        assert firmware_error("Log line\r\nError later in a log\r\n>:") is None

    def test_echoed_command_is_skipped(self):
        assert firmware_error(
            "subghz decode_raw /ext/x\r\nError open file /ext/x\r\n>:",
            "subghz decode_raw /ext/x",
        ) == "Error open file /ext/x"

    def test_rssi_report(self):
        report = parse_rssi_report("RSSI: -86.5dbm\nRSSI: -82.0dbm\nFreq: 433919830")
        assert report["rssi_samples_db"] == [-86.5, -82.0]
        assert report["rssi_min_db"] == -86.5
        assert report["rssi_max_db"] == -82.0
        assert report["tuned_hz"] == 433919830
