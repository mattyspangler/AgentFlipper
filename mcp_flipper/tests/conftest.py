import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# `mcp_flipper/config.yaml` is git-ignored: a clean clone has none, and any
# code that implicitly loads it at construction would read the developer's
# real config (including their audit path). Point the implicit path at an
# empty file shipped in the repo so tests are identical on every checkout.
_EMPTY_CONFIG = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "empty_config.yaml"
)
import config  # noqa: E402

config.DEFAULT_CONFIG_PATH = _EMPTY_CONFIG
