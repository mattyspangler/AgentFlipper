"""Append-only JSON Lines audit log (spec §14.7).

The audit log is itself a gate (§14.8): a gated action is refused when the
configured path cannot be written. `write` therefore raises OSError rather
than swallowing it, and `is_healthy` probes writability without creating
directories the operator did not intend to exist.
"""

import json


class AuditLog:
    def __init__(self, path: str):
        self.path = path

    def write(self, entry: dict) -> None:
        """Append one entry as a single JSON line.

        Key order is preserved (no sort_keys) so entries read in the order the
        caller built them. Raises OSError when the file cannot be written.
        """
        line = json.dumps(entry, separators=(",", ":")) + "\n"
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)

    def is_healthy(self) -> bool:
        """Return True only if a zero-length append succeeds.

        Opening in append mode does not create missing parents, so a missing
        directory surfaces as OSError and yields False.
        """
        try:
            open(self.path, "a", encoding="utf-8").close()
        except OSError:
            return False
        return True
