"""The installed Python entry point for portable and Linux agent wheels."""

import argparse
import os
import sys
from pathlib import Path

_PID_FILE = Path("/run/fleetdoctor-agent/controller.pid")
_NATIVE_ALLOCATOR_DEFAULTS = (
    (
        "glibc.malloc.arena_max",
        "1",
        ("MALLOC_ARENA_MAX", "MALLOC_ARENA_TEST"),
        ("glibc.malloc.arena_test",),
    ),
    ("glibc.malloc.tcache_count", "2", (), ()),
    ("glibc.malloc.trim_threshold", "65536", ("MALLOC_TRIM_THRESHOLD_",), ()),
)


def _native_environment() -> dict[str, str]:
    env = os.environ.copy()
    local = env.get("GLIBC_TUNABLES")
    if local == "":
        return env
    entries = local.split(":") if local is not None else []
    supplied = {entry.partition("=")[0] for entry in entries}
    defaults = [
        f"{name}={value}"
        for name, value, legacy, related in _NATIVE_ALLOCATOR_DEFAULTS
        if name not in supplied
        and not supplied.intersection(related)
        and not any(alias in env for alias in legacy)
    ]
    if defaults:
        env["GLIBC_TUNABLES"] = ":".join(entries + defaults)
    return env


def _portable_daemonize(pid_file: Path) -> None:
    """Leave one managed process for systemd when a portable wheel is installed."""
    if os.name != "posix":
        raise ValueError("service supervision requires Linux")
    pid = os.fork()
    if pid:
        pid_file.write_text(f"{pid}\n", encoding="ascii")
        os._exit(0)


def main() -> None:
    parser = argparse.ArgumentParser(description="Collect and deliver host observations")
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--daemonize", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--pid-file", type=Path, default=_PID_FILE, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.once and args.daemonize:
        parser.error("--once is a foreground operation")
    artifacts = Path(__file__).with_name("_agent_artifacts")
    controller = artifacts / "controller"
    if sys.platform == "linux" and controller.is_file():
        mode = "once" if args.once else "continuous"
        os.execve(
            controller,
            [
                str(controller),
                sys.executable,
                str(artifacts / "journal"),
                mode,
                str(args.pid_file) if args.daemonize else "",
            ],
            _native_environment(),
        )
    if args.daemonize:
        _portable_daemonize(args.pid_file)
    from fleetdoctor.agent import main as portable_main

    portable_main(["--once"] if args.once else [])
