#!/usr/bin/env python3
"""Materialize the current definition schema from an immutable Git commit.

This is a read-only preparation primitive, not a build or publication entrypoint.
The expected digest must come from trusted release state.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import lock


def git(repo, *args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"},
    )


def materialize(repo, commit, expected, destination):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("expected a full Git commit SHA")
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("expected a SHA-256 definition digest")
    if git(repo, "cat-file", "-t", commit).strip() != b"commit":
        raise ValueError("definition reference is not a commit")
    destination = Path(destination).absolute()
    if os.path.lexists(destination):
        raise ValueError("destination must not exist")
    with tempfile.TemporaryDirectory(dir=destination.parent) as temporary:
        context = Path(temporary) / "context"
        context.mkdir()
        for name in lock.BUILD_DEFINITION_FILES:
            entry = git(repo, "ls-tree", "-z", commit, "--", name)
            metadata, separator, path = entry.partition(b"\t")
            fields = metadata.split()
            if (not separator or path != name.encode() + b"\0"
                    or len(fields) != 3 or fields[0] not in (b"100644", b"100755")
                    or fields[1] != b"blob"):
                raise ValueError(f"missing or non-regular definition file: {name}")
            target = context / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(git(repo, "cat-file", "blob", fields[2].decode("ascii")))
            # The legacy definition hash covers bytes, not executable modes.
            # Normalize modes instead of importing unauthenticated mode changes.
            target.chmod(0o644)
        if lock.build_definition_hash(context) != expected:
            raise ValueError("build definition digest mismatch")
        if os.path.lexists(destination):
            raise ValueError("destination must not exist")
        # Create exclusively; never overwrite an existing destination.
        destination.mkdir()
        try:
            for child in context.iterdir():
                shutil.move(str(child), destination / child.name)
        except BaseException:
            shutil.rmtree(destination)
            raise
    return destination


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=lock.REPO_ROOT)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    try:
        materialize(args.repo, args.commit, args.sha256, args.out)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"definition context: {error}\n")


if __name__ == "__main__":
    main()
