# RFID / iButton tools

> Reads/emulation wait for an event or never return (**streaming**); writes and
> file analysis are bounded.

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `rfid_read` | read | streaming → task id | `allow_transmit`, `confirm`, `max_duration_s` |
| `rfid_raw_read` | mutate | streaming → task id | `key_type` (`ask`/`psk`), `path`, `allow_transmit`, `confirm`, `max_duration_s` |
| `rfid_emulate` | spoof | streaming → task id | `key_type`, `key_data`, `allow_transmit`, `confirm`, `max_duration_s` |
| `rfid_raw_emulate` | spoof | streaming → task id | `path`, `allow_transmit`, `confirm`, `max_duration_s` |
| `rfid_write` | mutate | bounded | `key_type`, `key_data`, `allow_transmit`, `confirm` |
| `rfid_raw_analyze` | read | bounded | `path` |
| `ikey_read` | read | streaming → task id | `allow_transmit`, `confirm`, `max_duration_s` |
| `ikey_emulate` | spoof | streaming → task id | `key_type`, `key_data`, `allow_transmit`, `confirm`, `max_duration_s` |
| `ikey_write` | spoof | bounded | `key_type`, `key_data`, `allow_transmit`, `confirm` |

`rfid raw_read` writes a file, so it is **mutate** and read-only refuses it.
`key_type`/`key_data` must be single tokens (no whitespace injection). The
`key_type` is canonicalized to the firmware spelling (`em4100` → `EM4100`,
`hidprox` → `HIDProx`, …); the raw verbs are emitted as `rfid raw_read`,
`rfid raw_emulate`, `rfid raw_analyze` (1.3.4 rejects the space forms).

**No raw-write typed tool.** The retired `rfid raw_write` underscore alias
fails closed; `lfrfid raw_write` is retired the same way.


**Cap:** a human-approved gated start is not capped by the standing default;
`standing_tx`-authorized starts use `gated_stream_standing_max_s` as a default; `max_duration_s` overrides
(it can be larger; only an operator ceiling can lower it).
