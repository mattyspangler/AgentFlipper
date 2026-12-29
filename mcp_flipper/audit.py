"""Append-only JSON Lines audit log (spec §14.7).

The audit log is itself a gate (§14.8): a gated action is refused when the
configured path cannot be written. `write` therefore raises OSError rather
than swallowing it, and `is_healthy` probes writability without creating
directories the operator did not intend to exist.
"""

import errno
import json
import os
import stat

_OPEN_FLAGS = os.O_WRONLY | os.O_APPEND | os.O_CREAT
_OPEN_FLAGS |= getattr(os, "O_NOFOLLOW", 0)
_OPEN_FLAGS |= getattr(os, "O_CLOEXEC", 0)
_OPEN_FLAGS |= getattr(os, "O_NONBLOCK", 0)


class AuditLog:
    def __init__(self, path: str):
        self.path = path
        self._fd = -1

    def _ensure_open(self) -> int:
        """Open the log once, without following symlinks or blocking on a FIFO.

        The descriptor is held for the process lifetime so a health check and
        the subsequent gated action use the same inode. That keeps a path
        swap between check and write from redirecting the evidence record.
        """
        if self._fd >= 0:
            return self._fd
        fd = os.open(self.path, _OPEN_FLAGS, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise OSError(
                    errno.EINVAL,
                    "audit log is not a regular file",
                    self.path,
                )
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return fd

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def write(self, entry: dict) -> None:
        """Append one entry as a single JSON line.

        Key order is preserved (no sort_keys) so entries read in the order the
        caller built them. Raises OSError when the file cannot be written.
        """
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        data = memoryview(line.encode("utf-8"))
        fd = self._ensure_open()
        try:
            while data:
                written = os.write(fd, data)
                if written <= 0:
                    raise OSError(errno.EIO, "audit log write made no progress")
                data = data[written:]
        except BaseException:
            self.close()
            raise

    def is_healthy(self) -> bool:
        """Return True only if a zero-length append succeeds.

        Opening in append mode does not create missing parents, so a missing
        directory surfaces as OSError and yields False. Symlinks, FIFOs, and
        directories are rejected rather than followed or blocked on.
        """
        try:
            self._ensure_open()
        except OSError:
            return False
        return True
