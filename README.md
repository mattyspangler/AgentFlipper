<p align="center">
  <img src="mascot.png" width="200" alt="AgentFlipper mascot">
</p>

# AgentFlipper

An MCP server for controlling a Flipper Zero from AI agents. It runs locally over USB and exposes Sub-GHz receive and transmit, NFC/RFID, IR, GPIO, storage, and app tools through MCP.

<p align="center">
  <img src="Screenshot.png" width="900" alt="opencode running a receive-only Sub-GHz sweep through AgentFlipper">
</p>

## Quick start

```bash
git clone https://github.com/matthewspangler/AgentFlipper.git
cd AgentFlipper
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
flipper-mcp
```

The shim auto-starts `flipperd`. The default port is `/dev/ttyACM0`; set `flipper.port` in `mcp_flipper/config.yaml` or use `auto`.

## MCP client configuration

```json
{
  "mcpServers": {
    "flipper": {
      "command": "flipper-mcp"
    }
  }
}
```

## Responsible use

Transmitting or receiving on some radio frequencies can be illegal where you live. Radio actions are disabled unless explicitly allowed in the configs. Config approval does not mean those actions are legal. Check your local laws. Additionally, only pentest systems you own or are authorized to test.

## Documentation

- [Minimal working demo](examples/minimal/README.md)
- [Detailed server guide](mcp_flipper/README.md)
- [Command reference](docs/COMMAND-SURFACE.md)

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
