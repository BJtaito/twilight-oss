from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Mapping


def default_plugin_roots(
    *,
    executable: str | None = None,
    bundle_root: str | Path | None = None,
    working_directory: str | Path | None = None,
    home: str | Path | None = None,
    environment: Mapping[str, str] | None = None,
) -> list[Path]:
    """Return source, packaged, and user plugin roots without duplicates."""

    env = os.environ if environment is None else environment
    candidates = [Path(__file__).resolve().parents[2] / "plugins"]
    executable_value = (
        getattr(sys, "executable", "") if executable is None else executable
    )
    if executable_value:
        executable_directory = Path(executable_value).expanduser().resolve().parent
        candidates.extend(
            (
                executable_directory / "plugins",
                executable_directory.parent / "plugins",
            )
        )
    bundle_value = (
        getattr(sys, "_MEIPASS", None) if bundle_root is None else bundle_root
    )
    if bundle_value:
        bundle = Path(bundle_value).expanduser().resolve()
        candidates.extend((bundle / "plugins", bundle.parent / "plugins"))
    cwd = Path.cwd() if working_directory is None else Path(working_directory)
    home_path = Path.home() if home is None else Path(home)
    candidates.extend((cwd / "plugins", home_path / ".twilight" / "plugins"))
    extra = env.get("TWILIGHT_PLUGIN_PATH")
    if extra:
        candidates.extend(Path(item) for item in extra.split(os.pathsep) if item)

    roots: list[Path] = []
    seen: set[str] = set()
    for candidate in candidates:
        resolved = candidate.expanduser().resolve()
        key = os.path.normcase(str(resolved))
        if key in seen:
            continue
        seen.add(key)
        roots.append(resolved)
    return roots
