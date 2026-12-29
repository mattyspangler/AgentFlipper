# Minimal working demo

This demo uses a 433.92 MHz ISM band and a receive-only capture. The transmit call is optional and requires explicit approval.

## 1. Install

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

## 2. Configure

Copy the demo config:

```bash
cp examples/minimal/config.example.yaml mcp_flipper/config.yaml
```

The relevant part is:

```yaml
flipper:
  port: auto

safety:
  approval:
    mode: manual
    one_time_allowed: true
    require_confirm_phrase: true
  allowed_tx_bands:
    - range_hz: [433050000, 434790000]
      label: 433 MHz ISM
```

`allowed_tx_bands` authorizes the 433 MHz ISM range. `manual` approval means a gated call must pass `allow_transmit=true` and the confirmation phrase.

## 3. Connect the MCP client

Use the included `mcp.json` or add this to your client config:

```json
{
  "mcpServers": {
    "flipper": {
      "command": "flipper-mcp"
    }
  }
}
```

Start `flipper-mcp`.

## 4. Verify

Call:

```text
flipper_device_info()
flipper_status()
```

In clients that do not add the `flipper_` prefix, the tool names are `device_info` and `status`.

## 5. Receive

Start a ten-second receive on 433.92 MHz:

```text
flipper_subghz_rx(frequency=433920000, max_duration_s=10)
```

The call returns a `task_id`. Poll it:

```text
flipper_scan_status(task_id="<task_id>")
```

Stop it early if needed:

```text
flipper_scan_stop(task_id="<task_id>")
```

## 6. Optional transmit

Only run this where the band, power, and target are legal and authorized.

```text
flipper_subghz_tx(
  key="11AA22",
  frequency=433920000,
  allow_transmit=True,
  confirm="TRANSMIT"
)
```

The config allows the band, but the call still needs the per-call approval. Approval does not make the transmission legal. Check local rules before transmitting.

## Troubleshooting

- `flipper_status()` should show `device_connected: true`.
- If the device is busy, stop old direct servers and verify the port:

```bash
fuser -v /dev/ttyACM0
```


## Safety

See [Responsible use](../../README.md#responsible-use) and the [detailed safety configuration](../../mcp_flipper/README.md#safety-configuration-configyaml).
