# Device output fixtures

Raw serial transcripts used by `test_parsers.py`, the `device_info()`
end-to-end test, and the tier completeness test. They are stored as bytes,
including the command echo and the trailing `>: ` prompt, so the parsers are
exercised against the real framing rather than a cleaned-up ideal.

| File | Provenance | Source | Date | Format |
| --- | --- | --- | --- | --- |
| `raw/device_info__captured.txt` | captured | Real Flipper Zero, official FW 1.3.4 | 2026-11-14 | dotted `key : value` |
| `raw/power_info__captured.txt` | captured | Real Flipper Zero, official FW 1.3.4 | 2026-11-14 | dotted `key : value` |
| `raw/storage_info__captured.txt` | captured | Real Flipper Zero, official FW 1.3.4 | 2026-11-14 | **not** `key:value` |
| `raw/help__captured.txt` | captured | Real Flipper Zero, official FW 1.3.4 | 2026-11-14 | ANSI-colored column list |

`captured` means pasted verbatim from a real device. A hand-authored fixture
must be marked `assumed` and may never be described as captured.

**Identifiers are redacted.** The device UID, BLE MAC, region, device name, and
SD-card serial below/in the fixtures are replaced with placeholder hex, `XX`, or
`TestDevice`. The framing, keys, firmware, and values used by parsers are
unchanged.

## `storage info /ext` is not key:value

Unlike `info device` and `info power`, storage output is a positional block:

```
Label: FLIPPER SD
Type: FAT32
15556096KiB total
15501312KiB free
03SD SL16G v8.0
SN:00000000 00/0000
```

Only `Label:`, `Type:` and `SN:` are labelled; the sizes are bare
`<n>KiB total` / `<n>KiB free` lines and the card model line is unlabelled.
`parse_storage_info` matches each shape explicitly instead of splitting on a
colon.
