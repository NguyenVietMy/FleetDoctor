import os
import sys
from pathlib import Path

import pytest

from fleetdoctor import launcher

ARENA = "glibc.malloc.arena_max=1"
CACHE = "glibc.malloc.tcache_count=2"
TRIM = "glibc.malloc.trim_threshold=65536"


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({}, ":".join((ARENA, CACHE, TRIM))),
        (
            {"GLIBC_TUNABLES": "glibc.malloc.perturb=0:glibc.malloc.tcache_count=5"},
            ":".join(("glibc.malloc.perturb=0:glibc.malloc.tcache_count=5", ARENA, TRIM)),
        ),
        ({"GLIBC_TUNABLES": ""}, ""),
        ({"MALLOC_ARENA_MAX": "3", "MALLOC_TRIM_THRESHOLD_": "131072"}, CACHE),
        ({"MALLOC_ARENA_TEST": "4"}, ":".join((CACHE, TRIM))),
        (
            {"GLIBC_TUNABLES": "glibc.malloc.arena_test=4"},
            ":".join(("glibc.malloc.arena_test=4", CACHE, TRIM)),
        ),
    ],
)
def test_native_cli_preserves_allocator_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, overrides: dict[str, str], expected: str
) -> None:
    for name in (
        "GLIBC_TUNABLES",
        "MALLOC_ARENA_MAX",
        "MALLOC_ARENA_TEST",
        "MALLOC_TRIM_THRESHOLD_",
    ):
        monkeypatch.delenv(name, raising=False)
    for name, value in overrides.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("FLEETDOCTOR_NODE_ID", "fixture")
    monkeypatch.setattr(launcher, "__file__", str(tmp_path / "launcher.py"))
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "argv", ["fleetdoctor-agent", "--once"])
    artifacts = tmp_path / "_agent_artifacts"
    artifacts.mkdir()
    controller = artifacts / "controller"
    controller.touch()
    original = os.environ.copy()
    calls = []

    def execve(executable: Path, argv: list[str], environment: dict[str, str]) -> None:
        calls.append((executable, argv, environment))
        raise RuntimeError("fixture exec")

    monkeypatch.setattr(os, "execve", execve)
    with pytest.raises(RuntimeError, match="fixture exec"):
        launcher.main()
    assert calls == [
        (
            controller,
            [str(controller), sys.executable, str(artifacts / "journal"), "once", ""],
            {**original, "GLIBC_TUNABLES": expected},
        )
    ]
    assert os.environ == original
