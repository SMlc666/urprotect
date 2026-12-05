#!/usr/bin/env python3
"""Safely return root-dropped handoff output files to their runner owner."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


EVIDENCE_FILES = ("handoff.json", "target.stdout", "target.stderr")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--child-uid", required=True, type=int)
    parser.add_argument("--child-gid", required=True, type=int)
    return parser.parse_args()


def reclaim(root: Path, *, child_uid: int, child_gid: int) -> None:
    root_info = root.lstat()
    if not stat.S_ISDIR(root_info.st_mode) or stat.S_ISLNK(root_info.st_mode):
        raise ValueError("handoff evidence root is not a regular directory")
    if root_info.st_uid != os.getuid():
        raise ValueError("handoff evidence root is not owned by the runner")

    # The dropped child had write/traverse access so it could create outputs.
    # Close that directory before inspecting or changing any child-owned file.
    os.chmod(root, 0o700)
    runner_uid = os.getuid()
    runner_gid = os.getgid()
    sudo = shutil.which("sudo") if os.geteuid() != 0 else None

    for name in EVIDENCE_FILES:
        path = root / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            raise ValueError(f"handoff evidence output is not a regular file: {name}")
        if (info.st_uid, info.st_gid) != (child_uid, child_gid):
            raise ValueError(f"handoff evidence output has unexpected child ownership: {name}")

        if os.geteuid() == 0:
            os.chown(path, runner_uid, runner_gid, follow_symlinks=False)
        else:
            if sudo is None:
                raise ValueError("passwordless sudo is unavailable to reclaim root-mode evidence")
            changed = subprocess.run(
                [
                    sudo,
                    "-n",
                    "chown",
                    "--no-dereference",
                    f"{runner_uid}:{runner_gid}",
                    "--",
                    str(path),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            if changed.returncode != 0:
                diagnostic = (changed.stderr or changed.stdout).strip()
                raise ValueError(f"could not reclaim handoff evidence output {name}: {diagnostic}")

        # Keep each output private to the runner after ownership is restored.
        os.chmod(path, 0o600, follow_symlinks=False)
        reclaimed = path.lstat()
        if (reclaimed.st_uid, reclaimed.st_gid) != (runner_uid, runner_gid):
            raise ValueError(f"handoff evidence ownership did not return to the runner: {name}")


def main() -> int:
    arguments = parse_args()
    if arguments.child_uid <= 0 or arguments.child_gid <= 0:
        print("child uid/gid must be positive non-root identities", file=sys.stderr)
        return 2
    try:
        reclaim(arguments.root, child_uid=arguments.child_uid, child_gid=arguments.child_gid)
    except (OSError, ValueError) as error:
        print(f"root-isolated evidence reclaim failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
