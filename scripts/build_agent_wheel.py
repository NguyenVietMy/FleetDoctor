"""Build the Linux agent wheel with the supplied libcurl toolchain."""

import argparse
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _flags(config: str, option: str) -> list[str]:
    return shlex.split(subprocess.check_output([config, option], text=True))


def build(destination: Path, compiler: str, curl_config: str) -> None:
    if sys.platform != "linux":
        raise ValueError("build the native agent wheel on Linux")
    source = ROOT / "src/fleetdoctor/native"
    destination = destination.resolve()
    with tempfile.TemporaryDirectory(prefix="fleetdoctor-agent-wheel-") as directory:
        artifacts = Path(directory)
        common = [compiler, "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror"]
        subprocess.run(
            [
                *common,
                "-pthread",
                "-ffunction-sections",
                "-fdata-sections",
                *_flags(curl_config, "--cflags"),
                str(source / "controller.c"),
                *_flags(curl_config, "--static-libs"),
                "-Wl,--gc-sections",
                "-o",
                str(artifacts / "controller"),
            ],
            check=True,
        )
        subprocess.run(
            [*common, str(source / "journal.c"), "-ldl", "-o", str(artifacts / "journal")],
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/generate_agent_schemas.py"),
                str(artifacts / "schemas"),
            ],
            check=True,
        )
        subprocess.run(
            ["uv", "build", "--wheel", "--out-dir", str(destination)],
            cwd=ROOT,
            env={**os.environ, "FLEETDOCTOR_WHEEL_ARTIFACTS": directory},
            check=True,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--curl-config", default="curl-config")
    args = parser.parse_args()
    build(args.out_dir, args.cc, args.curl_config)


if __name__ == "__main__":
    main()
