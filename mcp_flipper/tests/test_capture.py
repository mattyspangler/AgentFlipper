"""Lifecycle classification (CAPTURE-CLASSIFICATION.md, revision 2).

These pin the properties the typed tools rely on: a streaming tool's command
must classify streaming, and the passthrough guard must refuse terminal verbs.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from capture import classify_capture, is_streaming, is_terminal  # noqa: E402


class TestModels:
    @pytest.mark.parametrize(
        "command",
        [
            "subghz rx 433920000 0",
            "subghz rx_raw 433920000",
            "subghz rx_carrier 433920000",
            "subghz tx_carrier 433920000",
            "ir rx",
            "ir rx raw",
            "rfid read",
            "rfid raw_read",
            "rfid emulate em4100 1122334455",
            "rfid raw_emulate /ext/x",
            "ikey read",
            "ikey emulate dallas 11",
            "nfc field",
            "log 1",
            "input dump",
            "top",
            "bt rx_packet",
            "bt rx_carrier",
            "bt tx_carrier 2400000000",
            "bt tx packet 00112233",
            "subghz rx carrier 433920000",
        ],
    )
    def test_streaming(self, command):
        assert classify_capture(command) == "streaming"

    @pytest.mark.parametrize(
        "command",
        [
            "top 0",
            "led bl 255",
            "subghz tx 00 433920000 100 1 0",
            "subghz tx_from_file /ext/x.sub 1 0",
            "ir tx nec 0x01 0x02",
            "ir decode /ext/a /ext/b",
            "rfid write em4100 1122334455",
            "onewire search",
            "bt hci_info",
            "info device",
            "storage copy /ext/a /ext/b",
            "update backup /ext/backup.tar",
        ],
    )
    def test_bounded(self, command):
        assert classify_capture(command) == "bounded"

    @pytest.mark.parametrize(
        "command",
        [
            "storage write /ext/f.txt",
            "storage write chunk /ext/f.bin 64",
            "subghz chat 433920000 0",
            "echo hi",
        ],
    )
    def test_interactive(self, command):
        assert classify_capture(command) == "interactive"

    @pytest.mark.parametrize(
        "command",
        [
            "power off",
            "power reboot",
            "power reboot2dfu",
            "update install /ext/f.fuf",
            "factory_reset",
            "exit",
            "start_rpc_session",
            "subshell_demo",
        ],
    )
    def test_terminal(self, command):
        assert is_terminal(command) is True

    def test_case_and_unknown(self):
        assert classify_capture("SUBGHZ RX 433920000 0") == "streaming"
        assert classify_capture("frobnicate now") == "bounded"
        assert is_streaming("led bl 1") is False


class TestTypedToolConsistency:
    """A typed tool's declared lifecycle must agree with the classifier."""

    @pytest.mark.parametrize(
        "command",
        [
            "subghz rx 433920000 0",
            "ir rx",
            "rfid read",
            "rfid emulate em4100 1122334455",
            "ikey read",
            "ikey emulate dallas 11",
        ],
    )
    def test_streaming_tools_build_streaming_commands(self, command):
        assert is_streaming(command)

    @pytest.mark.parametrize(
        "command",
        [
            "subghz tx 00 433920000 100 1 0",
            "subghz tx from file /ext/x.sub 1 0",
            "ir tx nec 0x01 0x02",
            "rfid write em4100 1122334455",
            "led bl 255",
            "vibro 1",
        ],
    )
    def test_bounded_tools_build_bounded_commands(self, command):
        assert classify_capture(command) == "bounded"

    def test_storage_write_is_interactive(self):
        assert classify_capture("storage write /ext/f.txt") == "interactive"
