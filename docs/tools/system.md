# system tools

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `device_info` | read | bounded | `refresh` |
| `status` | read | bounded | `probe` |
| `reconnect` | special | special | none |
| `led` | mutate | bounded | `channel` (`r`/`g`/`b`/`bl`), `value` 0-255 |
| `vibro` | mutate | bounded | `on` |
| `power_5v` / `power_3v3` | mutate | bounded | `on` |
| `gpio_mode` | mutate | bounded | `pin`, `output` |
| `gpio_set` | mutate | bounded | `pin`, `value` |
| `gpio_read` | read | bounded | `pin` |
| `input_send` | mutate | bounded | `key` (up/down/left/right/back/ok), `event` (press/release/short/long) |
| `sysctl_debug` | mutate | bounded | `on` |
| `log` | read | streaming → task id | `level` (error/warn/info/default/debug/trace), `max_duration_s` |
| `input_dump` | read | streaming → task id | `max_duration_s` |
| `top` | read | streaming / bounded | `snapshot` (`true` → `top 0`), `max_duration_s` |
| `nfc_field` | transmit | streaming → task id | `allow_transmit`, `confirm`, `max_duration_s` |
| `power_off` | destroy | terminal | `allow_transmit`, `confirm` |
| `reboot` | destroy | terminal | `mode` (`normal`/`dfu`), `allow_transmit`, `confirm` |

`nfc_field` reads `system.debug` from `device_info`; when debug is off it refuses
with a hint rather than enabling it. The cached info is invalidated after
`sysctl_debug`. The gate also requires the 13.56 MHz band to be authorized (a
`human_authorized` entry), because the field is fixed at 13.56 MHz.

**Does not:** `factory_reset`, `update install`, `update restore` (destroy/terminal;
reachable via `raw_command`, which accepts terminal verbs); `power info` (use
`device_info`); `sysctl heap track`.

> Firmware-dependent passthrough names below are classifier aliases; verify them
> with `capabilities`/runtime usage before relying on them.
>
**Passthrough tier rows (no typed tool):** `bt rx packet` **mutate** (it
disconnects/reinits), `bt tx carrier` **transmit**, `bt rx carrier` **read**,
`bt tx packet` **transmit**, `update backup` **mutate** (bounded). Use
`raw_command`, `capture`, or `scan_start` as the lifecycle requires.


`reboot` and `power_off` both run the same gate as other destroy actions
(read-only, self-test, `allow_transmit` + confirm, audit health).
