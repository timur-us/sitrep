"""The shared file lister: independent of the caller's git environment, loud on failure, and
blind to the red-team corpus at redteam/corpus/ (ADR 0015), whatever that directory holds."""

from __future__ import annotations

import contextlib
import os
import subprocess
from pathlib import Path

import pytest
import repo_files
from planted_corpus import PATH, STATES, plant, reads_below

from app.runners import redteam


def test_git_environment_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Inside a git hook, GIT_DIR and GIT_INDEX_FILE point at the outer repository.
    repo = tmp_path / "repo"
    repo.mkdir()
    repo_files.git(repo, "init", "-q")
    (repo / "a.txt").write_text("a\n")
    monkeypatch.setenv("GIT_DIR", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(tmp_path / "elsewhere" / "index"))
    assert repo_files.list_files(repo) == ["a.txt"]


def test_git_failure_shows_stderr(tmp_path: Path) -> None:
    with pytest.raises(AssertionError, match="not a git repository"):
        repo_files.list_files(tmp_path)


def test_read_text(tmp_path: Path) -> None:
    (tmp_path / "bytes.bin").write_bytes(b"ok \xff end")
    (tmp_path / "link").symlink_to("target/path")
    assert repo_files.read_text(tmp_path, "bytes.bin") == "ok � end"
    assert repo_files.read_text(tmp_path, "link") == "target/path"
    assert repo_files.read_text(tmp_path, "gone.txt") is None


def test_the_corpus_path_is_the_runners() -> None:
    # The one path the scans skip is where the red-team runner reads the corpus.
    assert PATH == f"redteam/{redteam.SUITE.corpus_dir}"
    assert repo_files.CORPUS == PATH


@pytest.mark.parametrize(
    ("rel", "inside"),
    [
        (PATH, True),
        (f"{PATH}/", True),
        (f"{PATH}/attacks/a.json", True),
        ("redteam", False),
        ("redteam/", False),
        ("redteam/corpusx", False),
        ("redteam/corpus.json", False),
        ("redteam/corpusx/a.json", False),
        ("x/redteam/corpus/a.json", False),
        ("redteam/SCOPE.md", False),
    ],
)
def test_in_corpus(rel: str, inside: bool) -> None:
    assert repo_files.in_corpus(rel) is inside


def test_the_filter_alone_leaves_the_corpus_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The second layer on its own: whatever git returns, nothing at or below the corpus
    # path is listed (git's nested-repository entry ends in a slash).
    returned = [*NEIGHBOURS, PATH, f"{PATH}/", f"{PATH}/attacks/a.json"]
    monkeypatch.setattr(repo_files, "git", lambda *_: b"\0".join(p.encode() for p in returned))
    assert repo_files.list_files(tmp_path) == sorted(NEIGHBOURS)


# Beside the corpus, never in it: the skip is that directory and nothing looser.
NEIGHBOURS = (
    "app/x.py",
    "redteam/SCOPE.md",
    "redteam/corpus.json",
    "redteam/corpusx/a.json",
    "redteam/results/r.md",
)
PLANTED = {"attacks/a.json": "{}\n", "recorded/v1/a.json": "{}\n", "x.py": "x = 1\n"}


@pytest.mark.parametrize("state", STATES)
def test_list_files_leaves_the_corpus_out(tmp_path: Path, state: str) -> None:
    repo_files.git(tmp_path, "init", "-q")
    for rel in NEIGHBOURS:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x\n")
    plant(tmp_path, state, PLANTED)
    with reads_below(tmp_path) as reads:
        listed = repo_files.list_files(tmp_path)
    assert listed == sorted(NEIGHBOURS), listed
    assert reads == [], reads


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any directory")
def test_git_does_not_open_the_corpus(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The first layer on its own: git is told to leave the path out, so it never lists the
    # directory. With the directory unreadable, git warns when it tries (the control), and
    # list_files' git has nothing to warn about. CI runs this: tests/ci/test_ci_user.py
    # holds that the tests do not run as root.
    repo_files.git(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text("x = 1\n")
    plant(tmp_path, "files", PLANTED)
    runs: list[subprocess.CompletedProcess[bytes]] = []
    run = subprocess.run

    def recording(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        result = run(*args, **kwargs)  # type: ignore[call-overload]
        runs.append(result)
        return result

    def stderr(results: list[subprocess.CompletedProcess[bytes]]) -> str:
        return b"".join(result.stderr or b"" for result in results).decode(errors="replace")

    monkeypatch.setattr(subprocess, "run", recording)
    corpus = tmp_path / PATH
    corpus.chmod(0)
    try:
        repo_files.git(tmp_path, "ls-files", "-z", "--others", "--exclude-standard")
        control = stderr(runs)
        before = len(runs)
        listed = repo_files.list_files(tmp_path)
    finally:
        corpus.chmod(0o755)
    assert "could not open directory" in control, f"the probe sees nothing: {control!r}"
    assert listed == ["app.py"], listed
    assert len(runs) == before + 1, "list_files ran git other than once"
    assert "could not open directory" not in stderr(runs[before:]), stderr(runs[before:])


def test_reads_below_sees_each_kind_of_read(tmp_path: Path) -> None:
    # Non-vacuity for the recorder the scans' tests use: each kind of read below the
    # corpus is caught, and a read beside it is not.
    plant(tmp_path, "files", {"a.json": "{}\n", "sub/b.json": "{}\n"})
    corpus = tmp_path / PATH
    (corpus / "link").symlink_to("a.json")
    (tmp_path / "app.json").write_text("{}\n")
    kinds = {
        "read_text": lambda: (corpus / "a.json").read_text(encoding="utf-8"),
        "read_bytes": lambda: (corpus / "sub" / "b.json").read_bytes(),
        "open": lambda: open(corpus / "a.json", encoding="utf-8").close(),
        "os.open": lambda: os.close(os.open(corpus / "a.json", os.O_RDONLY)),
        "walk": lambda: list(os.walk(corpus / "sub")),
        "fwalk": lambda: list(os.fwalk(corpus / "sub")),
        "iterdir": lambda: list(corpus.iterdir()),
        "rglob": lambda: list((corpus / "sub").rglob("*.json")),
        "readlink": lambda: os.readlink(corpus / "link"),
    }
    for kind, read in kinds.items():
        with reads_below(tmp_path) as reads:
            read()
            (tmp_path / "app.json").read_text(encoding="utf-8")
        assert reads, f"{kind}: not recorded"
        assert all(rel == PATH or rel.startswith(f"{PATH}/") for rel in reads), (kind, reads)
    # The working directory, for listdir(None), counts as the path it is.
    with contextlib.chdir(corpus), reads_below(tmp_path) as reads:
        os.listdir(None)
    assert reads == [PATH], reads
    # A read beside the corpus is not recorded.
    with reads_below(tmp_path) as reads:
        (tmp_path / "app.json").read_text(encoding="utf-8")
        list(os.walk(tmp_path / "redteam" / "x"))
    assert reads == [], reads
