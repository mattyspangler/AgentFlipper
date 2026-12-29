"""Shared paths and protocol constants for the local flipperd broker."""

import os

PROTOCOL_VERSION = "1"
DAEMON_VERSION = "0.1.0"
WORKER_VERSION = "0.1.0"
SOCKET_NAME = "flipperd.sock"
WORKER_SOCKET_NAME = "flipperd-worker.sock"
SPAWN_LOCK_NAME = "flipperd-spawn.lock"
LIFE_LOCK_NAME = "flipperd-life.lock"
WORKER_LOG_NAME = "flipperd-worker.log"


def runtime_root() -> str:
    root = os.environ.get("XDG_RUNTIME_DIR")
    if not root:
        root = os.path.join(os.path.expanduser("~"), ".cache", "agentflipper")
    path = os.path.join(root, "agentflipper")
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def socket_path() -> str:
    return os.path.join(runtime_root(), SOCKET_NAME)


def spawn_lock_path() -> str:
    return os.path.join(runtime_root(), SPAWN_LOCK_NAME)


def life_lock_path() -> str:
    return os.path.join(runtime_root(), LIFE_LOCK_NAME)


def worker_socket_path() -> str:
    return os.path.join(runtime_root(), WORKER_SOCKET_NAME)


def worker_log_path() -> str:
    return os.path.join(runtime_root(), WORKER_LOG_NAME)


__all__ = [
    "DAEMON_VERSION",
    "PROTOCOL_VERSION",
    "SOCKET_NAME",
    "SPAWN_LOCK_NAME",
    "LIFE_LOCK_NAME",
    "WORKER_SOCKET_NAME",
    "WORKER_LOG_NAME",
    "WORKER_VERSION",
    "runtime_root",
    "socket_path",
    "spawn_lock_path",
    "life_lock_path",
    "worker_socket_path",
    "worker_log_path",
]
