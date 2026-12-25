<p align="center">
  <img src="mascot.png" width="200" alt="AgentFlipper mascot">
</p>

# AgentFlipper

An MCP server for controlling a Flipper Zero from AI agents.

## Quick start

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
flipper-mcp
```

By default the server looks for `/dev/ttyACM0`. On Linux the Flipper is usually a
`ttyACM` device, but the number can vary (and macOS/Windows use different names).
Set `flipper.port` in `mcp_flipper/config.yaml`, or use `auto` to find the Flipper
by USB ID.

## License

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
