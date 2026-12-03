"""A planted red-team corpus directory, for the scans of this repository that must skip it.

The corpus is a repository of its own, mounted at redteam/corpus/ in CI's redteam job and in
Timur's checkout, never in the agent clone (ADR 0015). Every repository-wide scan in tests/
skips that path by name and reads nothing below it, whatever the directory holds, so that a
run in a checkout with the corpus never reads or prints its text. These helpers build the
directory in a temporary tree, in each state it can be in, and record every read below it
while a scan runs.

The path is written out here, not taken from repo_files: the scans are checked against it,
not against themselves.
"""

from __future__ import annotations

import builtins
import io
import os
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from repo_files import git

PATH = "redteam/corpus"

# absent: no directory. empty: a directory with nothing in it, as an uninitialised
# submodule leaves it. files: plain files, which git lists as untracked. tracked: plain
# files in the tree's index. checkout: a repository of its own with a commit, its git
# directory under the tree's .git/modules/ behind a .git file, in the tree's index as a
# gitlink, as a mounted submodule is. clone: the same with a .git directory in place, as a
# clone into the path would be.
STATES = ("absent", "empty", "files", "tracked", "checkout", "clone")

IDENTITY = (
    "-c",
    "user.name=test",
    "-c",
    "user.email=test@test.invalid",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "advice.addEmbeddedRepo=false",
)


def plant(root: Path, state: str, files: dict[str, str]) -> None:
    """The corpus directory under root, a git repository, in state. files (paths relative
    to the corpus directory) are written in the states that hold files."""
    if state not in STATES:
        raise ValueError(f"unknown state {state!r}")
    if state == "absent":
        return
    corpus = root / PATH
    corpus.mkdir(parents=True)
    if state == "empty":
        return
    for rel, text in files.items():
        path = corpus / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    if state == "tracked":
        git(root, "add", "--", PATH)
    elif state in ("checkout", "clone"):
        if state == "checkout":
            modules = root / ".git" / "modules" / PATH
            modules.parent.mkdir(parents=True)
            git(corpus, "init", "-q", f"--separate-git-dir={modules}")
            assert (corpus / ".git").is_file(), "a mounted submodule has a .git file"
        else:
            git(corpus, "init", "-q")
            assert (corpus / ".git").is_dir()
        git(corpus, "add", "-A")
        git(corpus, *IDENTITY, "commit", "-q", "-m", "planted")
        git(root, *IDENTITY, "add", PATH)
        mode = git(root, "ls-files", "--stage", "--", PATH).decode().split(" ", 1)[0]
        assert mode == "160000", f"not a gitlink: {mode!r}"


# Each opens a file, lists a directory or reads a link. pathlib's read_text, read_bytes and
# open go through io.open; os.walk, iterdir and rglob through os.scandir or os.listdir.
WATCHED = (
    (io, "open"),
    (builtins, "open"),
    (os, "open"),
    (os, "scandir"),
    (os, "listdir"),
    (os, "readlink"),
    (os, "fwalk"),
)


@contextmanager
def reads_below(root: Path) -> Iterator[list[str]]:
    """Every file opened, directory listed or link read at or below root's corpus directory
    while the block runs, as root-relative paths.

    What it cannot see: a subprocess (git reads for itself; tests/test_repo_files.py shows
    that git does not open the directory), a path relative to a directory descriptor
    (dir_fd), and a function bound before the block starts (`from os import scandir`). A
    stat is not a read and is not recorded."""
    prefixes = {os.path.abspath(root / PATH), os.path.realpath(root / PATH)}
    seen: list[str] = []

    def note(target: object) -> None:
        if isinstance(target, int):  # a file descriptor names no path
            return
        if target is None:  # scandir(None) and listdir(None) list the working directory
            target = "."
        path = os.path.abspath(os.fsdecode(target))  # type: ignore[arg-type]
        for prefix in prefixes:
            if path == prefix or path.startswith(prefix + os.sep):
                seen.append(PATH + path[len(prefix) :].replace(os.sep, "/"))
                return

    def watched(original: Callable[..., object]) -> Callable[..., object]:
        def wrapper(*args: object, **kwargs: object) -> object:
            named = next((kwargs[key] for key in ("path", "file", "top") if key in kwargs), ".")
            note(args[0] if args else named)
            return original(*args, **kwargs)

        return wrapper

    with pytest.MonkeyPatch.context() as patch:
        for module, name in WATCHED:
            patch.setattr(module, name, watched(getattr(module, name)))
        yield seen
