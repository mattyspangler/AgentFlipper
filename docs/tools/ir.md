# ir tools

> `ir_tx`/`ir_universal_send` emit (**transmit**); `ir_rx` is a **stream**;
> `ir_decode` writes an output file (**mutate**, refused read-only).

| Tool | Tier | Model | Inputs |
| --- | --- | --- | --- |
| `ir_tx` | transmit | bounded | `protocol`, `address`, `command`, `allow_transmit`, `confirm` |
| `ir_universal_list` | read | bounded | `remote` |
| `ir_universal_send` | transmit | bounded | `remote`, `button`, `allow_transmit`, `confirm` |
| `ir_rx` | read | streaming → task id | `allow_transmit`, `confirm`, `max_duration_s` |
| `ir_decode` | mutate | bounded | `input_path`, `output_path` |

**Does not:** raw IR (`ir tx raw f <freq> dc <duty> <samples>` has a different
shape; use `raw_command`); `ir_tx` is not the universal path — use
`ir_universal_send`. A bare `ir universal list` (no remote) is not typed;
reach it through `raw_command`.

`ir_tx` rejects `protocol="raw"` on purpose. Protocol/address/command must be
single tokens (no whitespace injection).

Commands built: `ir tx <protocol> <address> <command>`, `ir universal <remote>
<button>`, `ir universal list <remote>`, `ir rx`, `ir decode <in> <out>`.
