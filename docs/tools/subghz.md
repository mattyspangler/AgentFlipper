# subghz tools

> **Observe/emit:** receive on 315/318/345/390/418 MHz is passive observe; it
> is not a transmit approval. Restricted cellular/public-safety receive and
> sensitive aviation/space receive follow the capability policy. Both carrier
> commands are debug-gated.

> `subghz_tx*` emit RF and are **transmit** (gated). The receive tools stream
> task data or block for a bounded listen; `subghz_decode_raw` only reads a file.

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `subghz_tx` | transmit | bounded | `key` hex, `frequency` Hz, `te`, `repeat`, `device`, `allow_transmit`, `confirm` |
| `subghz_tx_from_file` | transmit | bounded | `path`, `repeat`, `device`, `allow_transmit`, `confirm` |
| `subghz_rx` | read/observe | streaming → task id | `frequency`, `device`, `max_duration_s` |
| `subghz_rx_raw` | read/observe | streaming → task id | `frequency`, `max_duration_s`; streams samples, does not write a file |
| `subghz_rx_carrier` | read/observe | streaming → task id | `frequency`, `max_duration_s`; debug-gated |
| `subghz_tx_carrier` | transmit/emit | bounded | `frequency`, `allow_transmit`, `confirm`; debug-gated |
| `subghz_listen` | read/observe | blocking | `frequency`, `duration_s` (0–60); returns p95/median; debug-gated |
| `subghz_sweep` | read/observe | blocking | `frequencies` (≤64), `dwell_s` (2–30), `repeat` (1–5); returns p95/median; debug-gated |
| `subghz_decode_raw` | read | bounded | `path` |

Typed carrier tools exist now. Both are debug-gated: call
`sysctl_debug(on=True)` first; neither enables debug automatically.
`subghz_rx_carrier` is observe (no approval); `subghz_tx_carrier` is emit.
Chat (`subghz chat`) is interactive and `raw_command` refuses it.

**Cap:** a human-approved start is not capped by the standing default; pass
`max_duration_s` for a longer run (an operator ceiling still clamps it).

Commands built: `subghz tx …`, `subghz tx_from_file …`, `subghz rx …`,
`subghz rx_raw …`, `subghz rx_carrier …`, `subghz tx_carrier …`,
`subghz decode_raw …`. Hardware 1.3.4 rejects the space
forms for the multi-word verbs; the classifier still canonicalizes both.

**Tests:** `test_typed_tools.py::TestBuiltCommandTiers`; blocked-band and
streaming cases in `test_tasks.py::TestGatedStreaming`.
