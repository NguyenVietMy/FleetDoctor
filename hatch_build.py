"""Place the checked native artifacts in an architecture-specific agent wheel."""

import os
import sys
import sysconfig
from pathlib import Path

from hatchling.builders.hooks.plugin.interface import BuildHookInterface


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        artifacts = os.getenv("FLEETDOCTOR_WHEEL_ARTIFACTS")
        if artifacts is None:
            return
        if sys.platform != "linux":
            raise RuntimeError("the native agent wheel must be built on Linux")
        path = Path(artifacts).resolve(strict=True)
        if any(
            not (path / item).is_file()
            for item in ("controller", "journal", "schemas/manifest.json")
        ):
            raise RuntimeError("incomplete native agent artifacts")
        build_data["force_include"][str(path)] = "fleetdoctor/_agent_artifacts"
        build_data["pure_python"] = False
        build_data["tag"] = "py3-none-" + sysconfig.get_platform().replace("-", "_").replace(
            ".", "_"
        )
