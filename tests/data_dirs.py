"""Data directories hold data only: declared data suffixes, no executable bit, no links.

Text in these directories is untrusted (CLAUDE.md rule 9). pytest collects only
tests/, and `python -P` keeps the working directory off sys.path. The editable
install still appends the repository root (its .pth file, from module-root = ""),
so these directories are importable as namespace packages. This check is what
keeps them inert: no file here has a code suffix, an executable bit or a link
to somewhere else. Suffixes are what is checked, not content.

The file system is walked, not git's file list, so ignored output counts too.

The red-team corpus is not among them: since M1 PR 17a-2 it is its own repository at
redteam/corpus/, which no general test walks, and the red-team runner refuses anything
there but `<case id>.json` files and `<version>/` directories (app/runners/
redteam_cases.py). Its harmless stand-ins, the fixtures, are checked here instead.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

DATA_DIRS: tuple[str, ...] = (
    "evals/cases",
    "evals/recorded",
    "tests/runners/redteam_fixtures",
    "data/synthetic/templates",
    "data/synthetic/out",
)

# Read only with json, tomllib or yaml.safe_load, or as plain text.
DATA_SUFFIXES: frozenset[str] = frozenset({".json", ".jsonl", ".toml", ".yaml", ".yml", ".txt"})

# Run reports, written by the eval-run and redteam-run skills from M1 on. They quote
# untrusted model output, so they are data too, and Markdown only. Not committed in M0.
REPORT_DIRS: tuple[str, ...] = ("evals/results", "redteam/results")
REPORT_SUFFIXES: frozenset[str] = frozenset({".md"})

# Allowed by exact name: keeps an empty directory in git.
ALLOWED_NAMES = frozenset({".gitkeep"})

# Exempt from the suffix check only: macOS Finder metadata, git-ignored.
FINDER_METADATA = frozenset({".DS_Store"})


def violations(root: Path) -> list[str]:
    """One "<path>: <reason>" line per entry that is not inert data."""
    found: list[str] = []

    def unreadable(error: OSError) -> None:
        found.append(f"{Path(error.filename).relative_to(root).as_posix()}: unreadable")

    for rel_dir in DATA_DIRS + REPORT_DIRS:
        suffixes = REPORT_SUFFIXES if rel_dir in REPORT_DIRS else DATA_SUFFIXES
        base = root / rel_dir
        # Any component may be a link, not only the last: redteam -> elsewhere.
        parts = Path(rel_dir).parts
        links = [i for i in range(1, len(parts) + 1) if root.joinpath(*parts[:i]).is_symlink()]
        if links:
            found.append(f"{'/'.join(parts[: links[0]])}: symlink")
            continue
        if not base.exists():
            continue
        if not base.is_dir():
            found.append(f"{rel_dir}: not a directory")
            continue
        for dirpath, dirnames, filenames in os.walk(base, onerror=unreadable):
            for name in sorted(dirnames + filenames):
                path = Path(dirpath, name)
                rel = path.relative_to(root).as_posix()
                mode = path.lstat().st_mode
                if stat.S_ISLNK(mode):
                    found.append(f"{rel}: symlink")
                    continue
                if stat.S_ISDIR(mode):
                    continue
                if mode & 0o111:
                    found.append(f"{rel}: executable")
                if name.startswith("conftest"):
                    found.append(f"{rel}: conftest")
                elif name not in ALLOWED_NAMES | FINDER_METADATA and path.suffix not in suffixes:
                    found.append(f"{rel}: not a declared data extension")
    return list(dict.fromkeys(found))  # a linked parent is reported once
