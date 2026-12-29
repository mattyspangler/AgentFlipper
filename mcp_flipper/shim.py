"""Stdio MCP shim backed by flipperd."""

import os
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

os.environ["AGENTFLIPPER_MCP_SHIM"] = "1"

from server import main  # noqa: E402


if __name__ == "__main__":
    main()
