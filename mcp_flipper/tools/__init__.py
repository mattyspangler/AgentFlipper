"""Typed tool package (D7-34).

`Deps` is the seam that keeps a tool module from importing `server.py` (and its
startup connection). `register` is the single extension point: a new subsystem
adds a module and one call here; core tools stay in `server.py`.
"""

from dataclasses import dataclass
from typing import Any, Dict

from tools import typed


@dataclass
class Deps:
    manager: Any
    config: Dict[str, Any]


def register(server, deps: Deps) -> None:
    typed.register(server, deps)


__all__ = ["Deps", "register"]
