import os
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flipper_manager import SerialBuffer  # noqa: E402


class TestAppendReadAvailable:
    def test_empty_buffer_reads_empty(self):
        buf = SerialBuffer()
        assert buf.read_available() == b""

    def test_append_then_read_available(self):
        buf = SerialBuffer()
        buf.append(b"abc")
        buf.append(b"def")
        assert buf.read_available() == b"abcdef"

    def test_read_available_drains(self):
        buf = SerialBuffer()
        buf.append(b"x")
        assert buf.read_available() == b"x"
        assert buf.read_available() == b""


class TestReadUntil:
    def test_includes_delimiter(self):
        buf = SerialBuffer()
        buf.append(b"hello>:")
        assert buf.read_until(b">:", 0.5) == b"hello>:"

    def test_stops_at_first_delimiter_and_keeps_remainder(self):
        buf = SerialBuffer()
        buf.append(b"one>:two>:")
        assert buf.read_until(b">:", 0.5) == b"one>:"
        assert buf.read_available() == b"two>:"

    def test_waits_for_data_appended_by_another_thread(self):
        buf = SerialBuffer()

        def producer():
            time.sleep(0.05)
            buf.append(b"late>:")

        thread = threading.Thread(target=producer)
        thread.start()
        # 1 s margin: a slow CI box must not turn this into a flake.
        assert buf.read_until(b">:", 1.0) == b"late>:"
        thread.join()

    def test_timeout_returns_partial_and_consumes_it(self):
        buf = SerialBuffer()
        buf.append(b"partial")
        start = time.monotonic()
        assert buf.read_until(b">:", 0.1) == b"partial"
        assert time.monotonic() - start < 1.0
        assert buf.read_available() == b""

    def test_timeout_with_empty_buffer_returns_empty(self):
        buf = SerialBuffer()
        assert buf.read_until(b">:", 0.05) == b""


class TestClear:
    def test_clear_discards(self):
        buf = SerialBuffer()
        buf.append(b"junk")
        buf.clear()
        assert buf.read_available() == b""


class TestReadChunk:
    def test_returns_buffered_data_immediately(self):
        buf = SerialBuffer()
        buf.append(b"one")
        buf.append(b"two")
        assert buf.read_chunk(0.5) == b"onetwo"
        assert buf.read_available() == b""

    def test_waits_for_producer(self):
        buf = SerialBuffer()

        def producer():
            time.sleep(0.05)
            buf.append(b"late")

        thread = threading.Thread(target=producer)
        thread.start()
        assert buf.read_chunk(1.0) == b"late"
        thread.join()

    def test_empty_on_timeout(self):
        buf = SerialBuffer()
        start = time.monotonic()
        assert buf.read_chunk(0.05) == b""
        assert time.monotonic() - start < 1.0
