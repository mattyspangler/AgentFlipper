# subghz tools

> `subghz_tx*` emit RF and are **transmit** (gated). `subghz_rx*` are **streams**
> and return a task id. `subghz_decode_raw` only reads a file.

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `subghz_tx` | transmit | bounded | `key` hex, `frequency` Hz, `te`, `repeat`, `device`, `allow_transmit`, `confirm` |
| `subghz_tx_from_file` | transmit | bounded | `path`, `repeat`, `device`, `allow_transmit`, `confirm` |
| `subghz_rx` | read | streaming → task id | `frequency`, `device`, `allow_transmit`, `confirm`, `max_duration_s` |
| `subghz_rx_raw` | read | streaming → task id | `frequency`, `allow_transmit`, `confirm`, `max_duration_s` |
| `subghz_decode_raw` | read | bounded | `path` |

**Does not:** expose typed carrier tools. Passthrough tiers: `subghz
tx_carrier` is **transmit** (gated) and `subghz rx_carrier` is **read**
(stream); use `scan_start` or `capture`. `tx_carrier` is debug-only: call
`sysctl_debug(on=True)` first. Chat (`subghz chat`) is interactive and
`raw_command` refuses it.

**Cap:** a human-approved start is not capped by the standing default; pass
`max_duration_s` for a longer run (an operator ceiling still clamps it).

Commands built: `subghz tx …`, `subghz tx_from_file …`, `subghz rx …`,
`subghz rx_raw …`, `subghz decode_raw …`. Hardware 1.3.4 rejects the space
forms for the multi-word verbs; the classifier still canonicalizes both.

**Tests:** `test_typed_tools.py::TestBuiltCommandTiers`; blocked-band and
streaming cases in `test_tasks.py::TestGatedStreaming`.
