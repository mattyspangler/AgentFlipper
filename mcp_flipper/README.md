# AgentFlipper MCP Server

Control a Flipper Zero device through natural language via any MCP-compatible host (opencode, Claude Desktop, Continue, Cursor, etc.).

## Overview

AgentFlipper MCP is a lightweight server that exposes Flipper Zero as tools and resources via the Model Context Protocol. The MCP host handles all agent logic (planning, reflection, conversation management) — you only maintain the Flipper-specific tool definitions and hardware interaction.

## Requirements

- Python 3.10+
- Flipper Zero device connected via USB
- `pyflipper==0.22` from PyPI (declared in `pyproject.toml`)

## Quick Start

1. Install the server and its dependencies from the repo root:

```bash
uv sync            # or: pip install -e .
```

   `uv sync` creates a local `.venv/` and `uv.lock`; both are
   gitignored and are not committed.

2. Grant access to the serial device. On Linux `/dev/ttyACM0` is normally
   owned by the `dialout` group; either add your user to it (log out/in after)
   or install a udev rule that grants `uaccess`:

```bash
sudo usermod -aG dialout "$USER"
# or: SUBSYSTEM=="tty", ATTRS{idVendor}=="0483", ATTRS{idProduct}=="5740", TAG+="uaccess"
```

3. Create `mcp_flipper/config.yaml` (it is git-ignored, so a fresh clone does
   not have one; the server falls back to built-in defaults when it is
   missing). At minimum set the port:

```yaml
flipper:
  port: /dev/ttyACM0
```

   See "Safety configuration" below for the approval flags; a missing
   `safety` block gets the defaults (region US, regional ISM allowlist,
   manual approval, no standing grants, one-time approval available, confirm
   phrase required). Missing config does not enable standing transmit.

4. Start the server:

```bash
flipper-mcp            # or: python -m mcp_flipper.server
```

## Configuration

The server connects to the MCP host via stdio. Start it from your host's MCP server configuration:

```json
{
  "mcpServers": {
    "flipper": {
      "command": "flipper-mcp"
    }
  }
}
```

If the console script is not on `PATH`, use
`"command": "python", "args": ["-m", "mcp_flipper.server"]` instead.

## Tools

**Typed-first (D7-34).** Typed tools are the primary interface: each validates its fields (bounds,
enums, units) and builds the Flipper CLI command internally. `raw_command` remains the passthrough
fallback for the long tail, new firmware commands, and anything a schema cannot express.

Every command string — typed or raw — passes through the same safety classifier; typed tools do **not**
bypass the gate. Names are prefix-free (D7-37); in opencode they appear as `flipper_<tool>`.

### Typed tools (primary)

Shipped in the typed wave. Each builds its command internally and still passes the safety gate.

| Group | Tools | Lifecycle |
| --- | --- | --- |
| Sub-GHz | `subghz_tx`, `subghz_tx_from_file`, `subghz_decode_raw`, `subghz_tx_carrier` | bounded |
| Sub-GHz | `subghz_rx`, `subghz_rx_raw`, `subghz_rx_carrier` | streaming (returns a task id); carriers debug-gated |
| Sub-GHz | `subghz_listen`, `subghz_sweep` | blocking observe helpers; debug-gated |
| IR | `ir_tx`, `ir_universal_send`, `ir_universal_list`, `ir_decode` | bounded |
| IR | `ir_rx` | streaming |
| RFID / iButton | `rfid_write`, `rfid_raw_analyze`, `ikey_write` | bounded |
| RFID / iButton | `rfid_read`, `rfid_raw_read`, `rfid_emulate`, `rfid_raw_emulate`, `ikey_read`, `ikey_emulate` | streaming |
| NFC | `nfc_field` | streaming |
| Storage | `storage_list`, `storage_read`, `storage_stat`, `storage_md5`, `storage_remove`, `storage_mkdir`, `storage_copy`, `storage_rename` | bounded |
| Storage | `storage_write` | interactive |
| System | `led`, `vibro`, `gpio_mode`, `gpio_set`, `gpio_read`, `power_5v`, `power_3v3`, `input_send`, `sysctl_debug` | bounded |
| System | `power_off` | terminal |
| System | `log`, `input_dump`, `top` | streaming |
| Loader / misc | `loader_list`, `loader_open`, `loader_close`, `loader_info`, `onewire_search`, `i2c` | bounded |

Remaining Phase 2 operations (e.g. `crypto_*`, `update install/backup/restore`, `nfc apdu`) stay on
`raw_command` until a schema is needed. `js` is deliberately untyped: its lifecycle is unknown (short
script vs loop); use `raw_command` or `capture`.


Gated typed tools (`subghz_tx`, `ir_tx`, `rfid_emulate`, `ikey_emulate`, `storage_remove`, …) take the
same `allow_transmit` / `confirm` approval parameters as `raw_command`.

### `raw_command` (passthrough fallback)

Run any CLI command that returns a prompt, singly or in a batch.

```
raw_command(commands: ["led bl 255", "led bl 0"])
```

It refuses **streaming** and **interactive** commands and names the right tool in the refusal (a
request/response round-trip cannot run them). Terminal verbs are still accepted — `power off` can drop
the link; prefer `reboot`/`power_off`. Unknown commands run bounded with a conservative timeout.

Passthrough-only commands keep their classifier tier: `bt rx packet` (mutate),
`bt tx carrier`/`bt tx packet` (transmit), `bt rx carrier` (read), `update backup`
(mutate). Carrier commands are debug-gated and use firmware underscore spellings
(`subghz rx_carrier`, `subghz tx_carrier`). Receive outside the ISM allowlist is
observe unless the band is restricted/sensitive; emit and spoof still require
approval.

### `capture`

Run any command for a fixed window, stop it, and return everything captured. Terminal commands are
refused. It blocks for up to `duration_s`.

```
capture(command: "subghz rx 433920000 0", duration_s: 10)
```

Use for "capture for a bit" without managing a task. Streaming typed tools return a task id instead.

### Gated streaming and the duration cap

`rfid_emulate`, `ikey_emulate`, `nfc_field`, and `scan_start` for a gated stream are approved **at
start** (`allow_transmit` + confirm). A one-time human-approved start has no standing default. A
`standing_tx`-authorized start defaults to `safety.gated_stream_standing_max_s` (300 s). Pass `max_duration_s` for a
longer run — a larger value is honored; only an operator ceiling (`safety.gated_stream_max_s`, off by
default) can lower it. At the cap the task sends Ctrl-C, drains to the prompt, and audits
`ended_by: "timeout"`.

### `device_info`

Structured snapshot: name, firmware version, radio stack, battery level/charging, storage totals.
`refresh=true` bypasses the short-lived cache.

### `reboot`

Reboot with graceful disconnect and reconnect. `mode: normal | dfu`. Requires `confirm` when the
approval policy asks for it; refused in read-only mode.

### `reconnect`

Reconnect after a disconnection. Works while disconnected.

### `validate`

Pure dry run. It reports `known_command`, `syntax_valid`, `missing_args`,
`invalid_args`, `expected_spelling`, `requires_debug`, `effect`,
`band_status`, `allowed`, `would_refuse`, and `batch_would_refuse` as
information. It never calls the device and never refuses itself for the
execution batch rule.

### `scan_start`

Start a streaming **passthrough** command (a command string that never returns). Returns a task id.
Refuses bounded commands — use `raw_command` or a typed tool for those.

### `scan_status` / `scan_stop`

Operate on a task id returned by `scan_start` or by a streaming typed tool (`subghz_rx`, `rfid_read`,
`ir_rx`, `log`, `input_dump`, `top`). `scan_status` returns accumulated data, `bytes_lost`, `elapsed_s`, and `ended_by`;
`scan_stop` sends Ctrl-C and drains back to the prompt.

### `status`

`{connected, active_task, probe, safety_active, firmware, debug}`. `probe=true` performs a live
round-trip instead of trusting the cached connection flag; firmware/debug come from the current
cached device snapshot when available.

## Resources

### `flipper://cli-docs` and `flipper://capabilities/current`

Scraped Flipper Zero CLI prose; firmware-dependent. `flipper://capabilities/current` is the lazy, runtime debug-off usage snapshot; both defer to live usage.

### `flipper://safety-policy`

Read-only JSON mirror of the safety gate: the tier→verb table, the
safety-of-life blocked bands (MHz label + reason), the regional ISM defaults,
and the active region, read-only flag, safety self-test, grants
(`human_authorized`, `blocked_band_overrides`), and approval mode. It is a
mirror for the model to reason with — the runtime gate in `safety.py` is what
actually refuses commands.

## Safety configuration (`config.yaml`)

`safety.approval` flags are booleans and are validated: a non-boolean value
(e.g. the string `"false"`) stops startup with a `ConfigError` rather than
being coerced to `true`. Setting `require_confirm_phrase: false` logs a
warning and is mirrored under `active.approval` in `flipper://safety-policy`.

Gated commands carrying a frequency are checked against the blocked bands and
the ISM / `human_authorized` allowlists. A frequency that cannot be parsed
(`406000000.0`, `406e6`, an unknown unit) is refused rather than treated as
"no frequency". Vetted passive receive is observe: outside-ISM receive is
allowed unless the band is restricted or sensitive. Non-observe read/mutate
commands that carry a frequency still fail closed into the band gate. A concrete
emit frequency outside `allowed_tx_bands`/`human_authorized` is a hard refusal;
one-time approval cannot make an unauthorized band legal.

Streaming caps live under `safety`:

```yaml
safety:
  gated_stream_standing_max_s: 300   # default for standing_tx streams
  gated_stream_max_s: null           # optional operator ceiling (null = off)
```

Read-only mode (`safety.read_only: true`) refuses every mutate/destroy/spoof/
transmit action at call time, including `reboot`. All tools remain
listed in `tools/list`; the manager's call-time refusal is the gate. There is
no `FLIPPER_READ_ONLY` env override.

### Approval modes

`safety.approval.mode` chooses how much friction a gated action carries.
Missing → `manual`. Any other value stops startup with a `ConfigError`.

| Mode | Behaviour | For |
| --- | --- | --- |
| **`manual`** (default) | Gated-tier commands (`destroy`/`spoof`/`transmit`) must be single-call: a batch may contain at most one gated command. Each gated action maps 1:1 to a human approval. Batches of `read`/`mutate` are fine. | High-stakes one-offs; default posture. |
| **`auto`** | Batches may contain any number of gated commands under one `allow_transmit`+`confirm`. The human accepted the scope up front via `human_authorized` + `one_time_allowed`; the audit log is the record. | Large pentest engagements where per-action prompts are impractical. |

In `manual` mode a batch with more than one gated command is refused whole
(`code: "safety_approval_required"`, `status: "approval_required"`) before
anything reaches the device; the audit log records `reason: batch_gate`.

**Composing with the host's permission mode.** The server cannot read the
host's permission mode (Claude Code `--permission-mode`, opencode permission
config), so `approval.mode` is the operator's *declared intent* and the server
enforces the matching floor. The two gates are complementary:

- Host pauses on every tool call → server `auto` just avoids double-gating;
  the host's pause is the human gate.
- Host auto-approves tool calls → server `manual` is the backstop that still
  forces 1:1 approval on gated actions.

`auto` relies on declared scope plus the audit log; it is not cryptographically
enforced. Every gated command is audited individually in both modes.

## Safety: what the guardrail does and does not do

The guardrail prevents catastrophic safety-of-life interference and enforces
human authority: gated tiers require explicit approval, blocked bands cannot be
crossed with `allow_transmit` alone, and every gated action is audited.

**It cannot make transmission legal.** Even ISM emission can be non-compliant
on power, duty cycle, bandwidth, or device type-certification. Compliance with
local RF regulation remains the operator's responsibility, not the server's.

## Testing

Unit tests (no hardware required; `pytest` lives in the `dev` dependency group):

```bash
uv sync --group dev   # or: pip install pytest
pytest mcp_flipper/tests/
```

Integration test (physical Flipper required):

```bash
python integration_test.py
```

## Architecture

```
MCP Host (opencode, Claude, etc.)
    │  MCP protocol over stdio
    ▼
server.py          ← Tool handlers, resource provider
    │
flipper_manager.py ← Hardware abstraction
    │  pyserial / PyFlipper
    ▼
Flipper Zero
```

## License

GNU General Public License v3.0 (GPLv3)