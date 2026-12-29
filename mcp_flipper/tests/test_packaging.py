"""Packaging contract for D5-23.

Pins the install surface a clean clone relies on: the authoritative
`pyproject.toml`, a runtime-only `requirements.txt`, and a diagnosable
missing-pyflipper path.
"""

import ast
import logging
import os
import sys
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python 3.10
    import tomli as tomllib

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from device import PyFlipperDevice  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]

RUNTIME_DEPS = {
    "pyserial>=3.5",
    "pyyaml>=6.0",
    "mcp>=2.3.0,<3.0",
    "pyflipper==0.22",
}


def _pyproject():
    with open(REPO_ROOT / "pyproject.toml", "rb") as fh:
        return tomllib.load(fh)


class TestPyproject:
    def test_parses_and_declares_runtime_dependencies(self):
        project = _pyproject()["project"]
        assert project["name"]
        assert project["requires-python"] == ">=3.10"
        assert set(project["dependencies"]) == RUNTIME_DEPS

    def test_dev_group_is_separate_from_runtime(self):
        data = _pyproject()
        assert data["dependency-groups"]["dev"] == [
            "pytest",
            "tomli; python_version < '3.11'",
        ]
        assert all("pytest" not in dep for dep in data["project"]["dependencies"])

    def test_console_scripts_target_shim_daemon_and_legacy(self):
        scripts = _pyproject()["project"]["scripts"]
        assert scripts["flipper-mcp"] == "mcp_flipper.shim:main"
        assert scripts["flipperd"] == "mcp_flipper.supervisor:main"
        assert "flipper-mcp-direct" not in scripts

    def test_pytest_testpaths(self):
        assert _pyproject()["tool"]["pytest"]["ini_options"]["testpaths"] == [
            "mcp_flipper/tests"
        ]


class TestRuntimeRequirements:
    def test_requirements_exclude_pytest(self):
        content = (REPO_ROOT / "mcp_flipper" / "requirements.txt").read_text()
        assert "pytest" not in content.lower()

    def test_requirements_mirror_runtime_deps(self):
        content = (REPO_ROOT / "mcp_flipper" / "requirements.txt").read_text()
        lines = {
            line.strip()
            for line in content.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        assert lines == RUNTIME_DEPS


class TestMissingPyflipperDiagnostic:
    def test_import_error_is_distinct_from_port_failure(self, caplog):
        dev = PyFlipperDevice(port="/dev/ttyACM0")
        dev._import_pyflipper = lambda: (_ for _ in ()).throw(
            ImportError("No module named 'pyflipper'")
        )

        with caplog.at_level(logging.ERROR, logger="mcp_flipper"):
            assert dev.connect(timeout=1.0) is False

        assert "pyflipper not installed" in dev.last_error
        assert "pyflipper not installed" in caplog.text
        assert "port /dev/ttyACM0 not found" not in caplog.text

    def test_port_failure_names_the_port_not_the_dependency(self, caplog):
        class Unopenable:
            def __init__(self, com):
                raise OSError("No such file or directory")

        dev = PyFlipperDevice(port="/dev/ttyACM0")
        dev._import_pyflipper = lambda: Unopenable

        with caplog.at_level(logging.WARNING, logger="mcp_flipper"):
            assert dev.connect(timeout=1.0) is False

        assert "port /dev/ttyACM0 not found" in dev.last_error
        assert "pyflipper not installed" not in dev.last_error
        assert "port /dev/ttyACM0 not found" in caplog.text


def test_tools_subpackage_is_declared():
    """A non-editable install must ship mcp_flipper.tools (server imports it)."""
    root = Path(__file__).resolve().parents[2]
    data = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    include = data["tool"]["setuptools"]["packages"]["find"]["include"]
    assert "mcp_flipper*" in include


FLAT_SIBLING_MODULES = {
    "config",
    "safety",
    "tiers",
    "envelope",
    "parsers",
    "device",
    "audit",
    "capture",
    "instructions",
    "flipper_manager",
    "tools",
}


def _flat_sibling_imports(root: Path) -> list[str]:
    """Return ``path:line: from <module> import ...`` for production modules."""
    offenders: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if "tests" in path.relative_to(root).parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or node.level:
                continue
            top_level = (node.module or "").split(".", 1)[0]
            if top_level in FLAT_SIBLING_MODULES:
                rel = path.relative_to(root.parent)
                offenders.append(
                    f"{rel}:{node.lineno}: from {node.module} import ..."
                )
    return offenders


# D10-13: the full package-import refactor is deferred, so existing debt is
# allowed but must not grow. Lower this baseline as the refactor proceeds; drop
# it to 0 when the refactor lands.
FLAT_IMPORT_BASELINE = 32


def test_flat_import_debt_does_not_grow():
    """D9-7/D10-13: no new flat sibling imports in production code."""
    offenders = _flat_sibling_imports(REPO_ROOT / "mcp_flipper")
    assert len(offenders) <= FLAT_IMPORT_BASELINE, (
        f"flat sibling imports grew to {len(offenders)} (baseline "
        f"{FLAT_IMPORT_BASELINE}); add a package-relative import instead:\n"
        + "\n".join(offenders)
    )
