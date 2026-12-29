# Core tools and the passthrough boundary

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `raw_command` | per command | bounded batch | `commands`, `allow_transmit`, `confirm` |
| `capture` | per command | bounded window | `command`, `duration_s`, `allow_transmit`, `confirm` |
| `validate` | pure | pure | `commands`, `allow_transmit`, `confirm` |
| `capabilities` | read | lazy runtime usage | none |
| `scan_start` | per command | streaming → task id | `command`, `allow_transmit`, `confirm`, `max_duration_s` |
| `scan_status` | read | task op | `task_id` |
| `scan_stop` | mutate | task op | `task_id` |
| `onewire_search` | read | bounded | none |
| `i2c` | mutate | bounded | none |

`onewire_search` scans the 1-Wire bus; `i2c` scans the I2C bus. Both are
bounded passthrough-style tools with no arguments.

Rules:

- `raw_command` refuses **streaming** and **interactive** commands (a
  request/response round-trip cannot run them). Terminal verbs are accepted;
  prefer `reboot`/`power_off`, and note `update install` can drop the link.
- `capture` refuses terminal commands and blocks for up to `duration_s`
  (plus a 5 s drain grace). A bounded command may finish sooner; a stream is
  Ctrl-C'd at the window and stopped in a `finally`. Use `scan_start` for
  windows beyond the client timeout or the 60 s default.
- `scan_start` requires a **streaming** command; bounded commands are refused
  (use `raw_command`/`capture`).
- `storage_write` is the sole interactive tool; `echo`/`subghz chat` have no
  typed tool and cannot run through `raw_command`.
- `validate` is side-effect free: classifier tier/effect, syntax, band status,
  capture model, and the manual-mode batch rule as information. It does not run
  the self-test, audit-health, or streaming-routing checks and never touches the
  device.
- `capabilities` is lazy and reads debug-off namespace usage; it never enables
  debug. Debug-gated commands are marked/absent until an explicit
  `sysctl_debug(on=True)`.
- `js` is deliberately untyped (unknown lifecycle).

**Streaming cap:** one-time start → no standing default; `standing_tx`-authorized →
`gated_stream_standing_max_s` (default 300 s, caller may raise); operator ceiling
`gated_stream_max_s` (default null) clamps every gated stream. A caller
`max_duration_s` is honored (finite, ≤ 24 h), so the cap never blocks work
unless an operator sets a ceiling.
