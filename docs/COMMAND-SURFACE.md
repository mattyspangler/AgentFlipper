# Flipper CLI Command Surface — reference for tier tables and tool descriptions

> **Note (2026-11-13):** This file resolves places where the spec's tier tables (§14.2) reference Flipper CLI syntax. The table below is rendered from `mcp_flipper/tiers.py`, which is what `safety.py` classifies against. It is a classifier superset, not a per-device inventory; runtime usage and `flipper://capabilities/current` are authoritative.
>
> **Do not invent commands.** If a command is not listed here or in `cli_docs.txt`, it is `destroy` tier by default (§14.2 rule 3).

> **Firmware note (2026-12-25):** this table is the classifier's superset, not a
> per-device inventory. Some rows are legacy/alias/fork entries and some commands
> are debug-gated or use firmware underscore spellings. Runtime usage and
> `flipper://capabilities/current` are authoritative. A concrete emit frequency
> outside the configured allowlist is hard-refused; one-time approval cannot
> override it.
>
## Command inventory (verb → tier)

<!-- BEGIN GENERATED: tiers — rendered from `mcp_flipper/tiers.py` by `render_markdown()`; `mcp_flipper/tests/test_tiers.py` fails if this region drifts. Do not hand-edit inside the sentinels. -->

| Tier | Command prefixes |
| --- | --- |
| read | `help`, `?`, `!`, `info`, `info device`, `info power`, `device_info`, `uptime`, `date`, `free`, `free blocks`, `free_blocks`, `ps`, `top`, `log`, `reload_ext_cmds`, `storage list`, `storage tree`, `storage info`, `storage read chunks`, `storage read`, `storage md5`, `storage stat`, `storage timestamp`, `ir rx raw`, `ir rx`, `ir universal list`, `infrared rx raw`, `infrared rx`, `infrared universal list`, `rfid raw analyze`, `rfid read`, `lfrfid raw analyze`, `lfrfid read`, `lfrfid detect`, `ikey read`, `ibutton read`, `gpio read`, `subghz rx raw`, `subghz rx carrier`, `subghz rx`, `subghz read`, `subghz decode raw`, `nfc read`, `power info`, `bt hci info`, `bt rx carrier`, `input dump`, `onewire search`, `usb` |
| mutate | `led`, `vibro`, `gpio mode`, `gpio set`, `storage write chunk`, `storage write`, `storage copy`, `storage rename`, `storage mkdir`, `ir decode`, `infrared decode`, `rfid raw read`, `lfrfid raw read`, `rfid write`, `lfrfid write`, `ibutton write`, `subghz encrypt`, `subghz write`, `nfc save`, `crypto encrypt`, `crypto decrypt`, `crypto has key`, `loader list`, `loader info`, `loader close`, `loader open`, `loader signal`, `power 5v`, `power 3v3`, `sysctl debug`, `sysctl heap track`, `input send`, `bt rx packet`, `update backup`, `start_rpc_session`, `bt`, `crypto`, `loader`, `nfc`, `exit`, `input`, `neofetch`, `echo`, `onewire`, `storage`, `ikey`, `power`, `i2c`, `subghz`, `ir`, `update`, `rfid`, `sysctl`, `gpio` |
| destroy | `storage format`, `storage remove`, `storage extract`, `power off`, `power reboot2dfu`, `power reboot`, `update install`, `update restore`, `crypto store key`, `factory_reset`, `js` |
| spoof | `rfid raw emulate`, `rfid emulate`, `lfrfid raw emulate`, `lfrfid emulate`, `ikey emulate`, `ikey write`, `ibutton emulate`, `nfc raw emulate`, `nfc emulate`, `nfc apdu`, `badusb` |
| transmit | `subghz tx from file`, `subghz tx carrier`, `subghz tx`, `subghz chat`, `bt tx carrier`, `bt tx packet`, `nfc field`, `ir tx raw`, `ir tx`, `infrared tx raw`, `infrared tx` |
<!-- END GENERATED: tiers -->

## Frequency-bearing commands (for band checks)

| Command | Frequency position | Parseable? |
|---|---|---|
| `subghz tx <key_hex> <freq_hz> <te> <repeat> <device>` | arg 3 | yes |
| `subghz tx carrier <freq_hz>` | arg 3 | yes |
| `subghz chat <freq_hz> <device>` | arg 2 | yes |
| `subghz rx <freq_hz> <device>` | arg 2 | yes (observe; restricted/sensitive receive policy applies, not a transmit approval) |
| `subghz tx from file <path> <repeat> <device>` | **inside file** | **no — fail-closed per §14.13** |

## Blocked bands (from spec §14.11; code source `config.BLOCKED_BANDS`, consumed by `safety.py`)

| Range (MHz) | Reason |
|---|---|
| 322–335.4 | Aeronautical radionavigation (ILS glideslope) |
| 399.9–410 | Space research + EPIRB/Cospas-Sarsat 406.0–406.1 + radio astronomy 406.1–410 |
| 729–746 | LTE 700 downlink |
| 746–756 | LTE 700 downlink (upper) |
| 758–769 | Public-safety 700 (FirstNet) |
| 788–799 | Public-safety 700 (upper) |
| 851–854 | Public-safety 800 (NPSPAC) |
| 869–894 | Cellular 850 downlink |

## ISM / unlicensed default allowlist (from spec §14.4)

| Band (MHz) | `region: US` | `region: EU` |
|---|---|---|
| 314–316 (315) | ✔ | ✘ |
| 433.05–434.79 | ✔ (also covers US 433.5–434.5) | ✔ |
| 863–870 (868) | ✘ | ✔ |
| 902–928 (915) | ✔ | ✘ |
