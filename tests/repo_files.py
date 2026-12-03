"""The repository's files as git sees them, shared by the repo-wide scans.

The red-team corpus is a repository of its own, mounted at redteam/corpus/ in CI's redteam
job and in Timur's checkout (ADR 0015). It is never in this list, whether the directory is
absent, empty, holds files or is a checkout of its own: a scan of this repository never
reads it. The corpus has its own checks.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Where the red-team runner reads the corpus (app/runners/redteam.py, ADR 0015).
CORPUS = "redteam/corpus"


def in_corpus(rel: str) -> bool:
    """True for the corpus directory and every path below it, and for nothing beside it."""
    return rel == CORPUS or rel.startswith(f"{CORPUS}/")


def git(root: Path, *args: str) -> bytes:
    """Run git in root and return its stdout.

    GIT_* variables are dropped: inside a git hook, GIT_DIR and GIT_INDEX_FILE
    point at the outer repository. LC_ALL=C keeps git's messages in English. A
    failure raises with git's own message.
    """
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["LC_ALL"] = "C"
    result = subprocess.run(
        ["git", "-C", str(root), *args], env=env, capture_output=True, check=False
    )
    if result.returncode != 0:
        stderr = result.stderr.decode(errors="replace").strip()
        raise AssertionError(f"git {' '.join(args)} failed in {root}: {stderr}")
    return result.stdout


def list_files(root: Path = ROOT) -> list[str]:
    """Tracked and untracked files that are not ignored, as repo-relative POSIX paths.

    `git ls-files --cached --others --exclude-standard`: a new file is scanned
    before it is committed. The corpus is left out twice: an exclude pathspec keeps git
    from opening its directory, and the list is filtered by its path again.
    """
    out = git(
        root,
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        ".",
        f":(exclude){CORPUS}",
    )
    paths = {path.decode() for path in out.split(b"\0") if path}
    return sorted(path for path in paths if not in_corpus(path))


def read_text(root: Path, rel: str) -> str | None:
    """The file's text; for a symlink, the path it points to; None if the file is gone."""
    path = root / rel
    if path.is_symlink():
        return os.readlink(path)
    if not path.is_file():
        return None
    return path.read_bytes().decode("utf-8", errors="replace")
