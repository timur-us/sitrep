"""No secret in any line the branch's commits add, nor in their messages.

tests/test_no_secrets.py scans the tree only: a key added in one commit and removed in
the next passes it, but the pull request's commits still carry the key. This scan reads
the commits between the merge base with main and HEAD. In CI the lint-test job checks
out the full history for it (`fetch-depth: 0`). Findings name commit, path, line and
pattern, never the text and never a fingerprint.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import secret_history
from planted_corpus import PATH
from repo_files import ROOT, git
from secret_patterns import ALLOWLIST, PATTERNS, find_secrets, fingerprint

HOOK_TESTS = "tests/guardrails/test_block_secrets.py"


def _join(*pieces: str) -> str:
    return "".join(pieces)


FAKE_KEY = _join("sk", "-ant-", "api03-", "Q" * 24)
OTHER_KEY = _join("gh", "p_", "z" * 36)


def _commit(repo: Path, message: str, files: dict[str, str | None]) -> str:
    """Write (or, for None, delete) the files, then commit everything."""
    for rel, text in files.items():
        path = repo / rel
        if text is None:
            path.unlink()
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    git(repo, "add", "-A")
    git(
        repo,
        "-c",
        "user.name=test",
        "-c",
        "user.email=test@test.invalid",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        message,
    )
    return git(repo, "rev-parse", "HEAD").decode().strip()


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    # No global git config: a CI runner has no user identity, and this machine's
    # settings must not make a test pass here that fails there.
    home = tmp_path / "home"
    home.mkdir()
    # Never guess an identity from the host name (this machine can, a runner cannot).
    (home / ".gitconfig").write_text("[user]\n\tuseConfigOnly = true\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    _commit(path, "base", {"README.txt": "base\n"})
    git(path, "checkout", "-q", "-b", "feature")
    return path


def test_key_added_then_removed_is_reported(repo: Path) -> None:
    added = _commit(repo, "add", {"app/x.py": f"a = 1\nb = 2\nKEY = '{FAKE_KEY}'\n"})
    _commit(repo, "remove", {"app/x.py": "a = 1\nb = 2\n"})
    # The tree is clean again: the tree scan alone would pass.
    assert find_secrets((repo / "app/x.py").read_text()) == []

    base, head = secret_history.branch_range(repo)
    assert len(secret_history.commits(repo, base, head)) == 2
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{added[:12]}:app/x.py:3: anthropic-key"], lines

    shown = "\n".join(lines)
    assert FAKE_KEY not in shown and FAKE_KEY[:12] not in shown, "the report shows the key"
    assert fingerprint(FAKE_KEY) not in shown, "the report shows a fingerprint"


def test_key_in_a_commit_message_is_reported(repo: Path) -> None:
    sha = _commit(repo, f"wip\n\ntoken {OTHER_KEY}", {"a.txt": "a\n"})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{sha[:12]}:<message>:3: github-token"], lines


def test_deleted_and_renamed_files(repo: Path) -> None:
    added = _commit(repo, "add", {"docs/a.txt": f"{OTHER_KEY}\n", "keep.txt": "k\n"})
    moved = _commit(repo, "move", {"docs/a.txt": None, "docs/b.txt": f"{OTHER_KEY}\n"})
    _commit(repo, "drop", {"docs/b.txt": None})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    # A rename counts as new lines, so the move is reported too; the deletion adds nothing.
    assert lines == [
        f"{added[:12]}:docs/a.txt:1: github-token",
        f"{moved[:12]}:docs/b.txt:1: github-token",
    ], lines


def test_the_allowed_fake_key_stays_allowed(repo: Path) -> None:
    text = (ROOT / HOOK_TESTS).read_text(encoding="utf-8")
    allowed = {pair for pair in ALLOWLIST[HOOK_TESTS].fingerprints}
    fakes = [
        match.group(0)
        for match in PATTERNS["anthropic-key"].finditer(text)
        if ("anthropic-key", fingerprint(match.group(0))) in allowed
    ]
    assert fakes, "the allowed fake key is not in the hook tests"
    _commit(repo, "hook tests", {HOOK_TESTS: f"x = '{fakes[0]}'\n"})
    other = _commit(
        repo, "another key there", {HOOK_TESTS: f"x = '{fakes[0]}'\ny = '{FAKE_KEY}'\n"}
    )
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{other[:12]}:{HOOK_TESTS}:2: anthropic-key"], lines


def test_the_allowed_fake_key_is_allowed_at_its_path_only(repo: Path) -> None:
    text = (ROOT / HOOK_TESTS).read_text(encoding="utf-8")
    allowed = ALLOWLIST[HOOK_TESTS].fingerprints
    fake = next(
        match.group(0)
        for match in PATTERNS["anthropic-key"].finditer(text)
        if ("anthropic-key", fingerprint(match.group(0))) in allowed
    )
    sha = _commit(repo, "copied", {"tests/elsewhere.py": f"x = '{fake}'\n"})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{sha[:12]}:tests/elsewhere.py:1: anthropic-key"], lines


@pytest.mark.parametrize(
    ("files", "path"),
    [
        ({"blob.bin": "\0\0header\nKEY\n"}, "blob.bin"),  # a NUL makes git call it binary
        ({".gitattributes": "*.dat -diff\n", "notes.dat": "x\nKEY\n"}, "notes.dat"),
    ],
)
def test_binary_files_are_scanned(repo: Path, files: dict[str, str], path: str) -> None:
    files = {rel: text.replace("KEY", OTHER_KEY) for rel, text in files.items()}
    sha = _commit(repo, "binary", files)
    _commit(repo, "gone", {path: None})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert f"{sha[:12]}:{path}:2:" in "\n".join(lines), lines


IDENTITY = ("-c", "user.name=test", "-c", "user.email=test@test.invalid")


def _merge_with_conflict(repo: Path, branch: str) -> None:
    """Start a merge that stops on a conflict; fail with git's message if it does not."""
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env["LC_ALL"] = "C"
    args = [*IDENTITY, "-c", "core.hooksPath=/dev/null", "merge", "-q", branch]
    result = subprocess.run(
        ["git", "-C", str(repo), *args], env=env, capture_output=True, text=True, check=False
    )
    assert (repo / ".git" / "MERGE_HEAD").is_file(), f"no merge in progress: {result.stderr}"


def test_a_key_added_while_resolving_a_merge_is_reported(repo: Path) -> None:
    # A strict ruleset makes "update branch" merges routine; their resolutions add lines.
    _commit(repo, "feature side", {"f.txt": "feature\n"})
    git(repo, "checkout", "-q", "main")
    _commit(repo, "main side", {"f.txt": "main\n"})
    git(repo, "checkout", "-q", "feature")
    _merge_with_conflict(repo, "main")
    merge = _commit(repo, "merge main", {"f.txt": f"resolved\n{OTHER_KEY}\n"})
    assert len(git(repo, "rev-list", "--parents", "-n", "1", "HEAD").split()) == 3, "no merge"
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{merge[:12]}:f.txt:2: github-token"], lines


def test_a_key_in_a_path_is_reported_without_the_path(repo: Path) -> None:
    sha = _commit(repo, "named", {f"{OTHER_KEY}.txt": f"{FAKE_KEY}\n"})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [
        f"{sha[:12]}:<path>:0: github-token",
        f"{sha[:12]}:<path>:1: anthropic-key",
    ], lines
    assert OTHER_KEY not in "\n".join(lines)


def test_corpus_files_in_a_commit_are_not_read(repo: Path) -> None:
    # The red-team corpus (ADR 0015) is a repository of its own with its own checks: its
    # path is skipped, and everything beside it is read.
    line = f"{OTHER_KEY}\n"
    sha = _commit(
        repo,
        "plant",
        {
            "app/x.py": line,
            f"{PATH}/attacks/a.json": line,
            f"{PATH}/recorded/v1/a.json": line,
            "redteam/corpusx/a.json": line,
        },
    )
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [
        f"{sha[:12]}:app/x.py:1: github-token",
        f"{sha[:12]}:redteam/corpusx/a.json:1: github-token",
    ], lines


@pytest.mark.parametrize("setting", ["diff", "log", "short"])
def test_a_mounted_corpus_is_not_read(repo: Path, setting: str) -> None:
    # Mounted as a submodule, the corpus is a gitlink in the commit. A developer's
    # diff.submodule setting would make git show print the corpus's own commits or its
    # lines inside the patch; the scan reads neither.
    corpus = repo / PATH
    corpus.mkdir(parents=True)
    git(corpus, "init", "-q", "-b", "main")
    _commit(corpus, "corpus", {"attacks/a.json": f"{OTHER_KEY}\n"})
    gitmodules = f'[submodule "{PATH}"]\n\tpath = {PATH}\n\turl = ../corpus.git\n'
    git(repo, "config", "diff.submodule", setting)
    sha = _commit(repo, "mount", {".gitmodules": gitmodules, "app/x.py": f"{FAKE_KEY}\n"})
    tree = git(repo, "ls-tree", "HEAD", "--", PATH).decode()
    assert tree.startswith("160000 commit "), f"not a gitlink: {tree!r}"
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{sha[:12]}:app/x.py:1: anthropic-key"], lines


MARKER = "corpus-subject-marker"


def _mount(repo: Path, setting: str) -> Path:
    """A corpus repository at the corpus path with one commit, mounted in a commit of repo,
    with diff.submodule set to setting."""
    corpus = repo / PATH
    corpus.mkdir(parents=True)
    git(corpus, "init", "-q", "-b", "main")
    _commit(corpus, "first", {"attacks/a.json": "{}\n"})
    git(repo, "config", "diff.submodule", setting)
    gitmodules = f'[submodule "{PATH}"]\n\tpath = {PATH}\n\turl = ../corpus.git\n'
    _commit(repo, "mount", {".gitmodules": gitmodules})
    return corpus


@pytest.mark.parametrize("setting", ["diff", "log"])
def test_a_moved_corpus_brings_nothing_into_the_patch(
    repo: Path, monkeypatch: pytest.MonkeyPatch, setting: str
) -> None:
    # The gitlink moves to a corpus commit whose message and lines carry a key and a
    # marker. diff.submodule=log would print the corpus's commit messages in the patch,
    # =diff its lines; the patches the scan reads carry neither.
    corpus = _mount(repo, setting)
    _commit(corpus, f"advance {MARKER} {OTHER_KEY}", {"attacks/a.json": f"{MARKER} {OTHER_KEY}\n"})
    moved = _commit(repo, "move", {"app/x.py": f"{FAKE_KEY}\n"})
    patches: list[bytes] = []
    real = secret_history.git

    def recording(root: Path, *args: str) -> bytes:
        out = real(root, *args)
        if "show" in args:
            patches.append(out)
        return out

    monkeypatch.setattr(secret_history, "git", recording)
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{moved[:12]}:app/x.py:1: anthropic-key"], lines
    shown = b"".join(patches)
    # Non-vacuity: one patch per commit (mount, move), so every patch the scan read is here.
    assert len(patches) == 2, len(patches)
    assert MARKER.encode() not in shown, "a corpus commit message or line is in the patch"
    assert OTHER_KEY.encode() not in shown, "a corpus commit message or line is in the patch"


def test_another_submodule_shows_as_its_commit_id(repo: Path) -> None:
    # --submodule=short on its own, where the corpus path is not involved: what a submodule
    # holds is its own repository's to check, whatever diff.submodule says.
    other = repo / "vendor" / "lib"
    other.mkdir(parents=True)
    git(other, "init", "-q", "-b", "main")
    _commit(other, "lib", {"a.json": f"{OTHER_KEY}\n"})
    git(repo, "config", "diff.submodule", "diff")
    sha = _commit(repo, "vendor", {"app/x.py": f"{FAKE_KEY}\n"})
    base, head = secret_history.branch_range(repo)
    lines = secret_history.report(secret_history.scan(repo, base, head))
    assert lines == [f"{sha[:12]}:app/x.py:1: anthropic-key"], lines


def test_a_folder_at_the_corpus_path_is_reported_unread(repo: Path) -> None:
    # The scans skip the path, so the commits must hold nothing there but a gitlink. A
    # branch swaps the gitlink for a folder with a key and puts it back: the patches never
    # read the key, and the entry check names the commit that held the folder.
    before = _commit(repo, "nothing there", {"a.txt": "a\n"})
    corpus = _mount(repo, "short")
    mounted = git(repo, "rev-parse", "HEAD").decode().strip()
    linked = git(corpus, "rev-parse", "HEAD").decode().strip()
    shutil.rmtree(corpus / ".git")
    git(repo, "rm", "-q", "--cached", PATH)
    swapped = _commit(repo, "swap", {f"{PATH}/attacks/a.json": f"{OTHER_KEY}\n"})
    git(repo, "rm", "-r", "-q", "--cached", PATH)
    shutil.rmtree(corpus)
    corpus.mkdir()  # an unpopulated submodule's empty directory
    git(repo, "update-index", "--add", "--cacheinfo", f"160000,{linked},{PATH}")
    restored = _commit(repo, "restore", {})
    revisions = [before, mounted, swapped, restored]
    assert secret_history.corpus_entries(repo, revisions) == [
        f"{swapped[:12]}:{PATH}: mode 040000, not a gitlink"
    ]
    base, head = secret_history.branch_range(repo)
    assert secret_history.commits(repo, base, head) == revisions
    assert secret_history.scan(repo, base, head) == []


def test_this_branch_holds_a_gitlink_or_nothing_at_the_corpus_path() -> None:
    base, head = secret_history.branch_range(ROOT)
    revisions = [*secret_history.commits(ROOT, base, head), head]
    found = secret_history.corpus_entries(ROOT, revisions)
    assert not found, (
        "the corpus path holds more than a gitlink; do not open, list or show it, tell "
        "Timur (redteam/SCOPE.md):\n" + "\n".join(found)
    )


def test_merge_base_is_the_start(repo: Path) -> None:
    # Commits already on main are not the branch's: they are out of range.
    git(repo, "checkout", "-q", "main")
    _commit(repo, "on main", {"main.txt": f"{OTHER_KEY}\n"})
    git(repo, "checkout", "-q", "feature")
    _commit(repo, "on feature", {"f.txt": "f\n"})
    base, head = secret_history.branch_range(repo)
    assert len(secret_history.commits(repo, base, head)) == 1
    assert secret_history.scan(repo, base, head) == []


def test_shallow_clone_fails_loudly(repo: Path, tmp_path: Path) -> None:
    _commit(repo, "more", {"b.txt": "b\n"})
    clone = tmp_path / "clone"
    git(tmp_path, "clone", "-q", "--depth", "1", "--branch", "feature", repo.as_uri(), str(clone))
    with pytest.raises(AssertionError, match="shallow"):
        secret_history.branch_range(clone)


def test_this_branch_adds_no_secret() -> None:
    base, head = secret_history.branch_range(ROOT)
    shas = secret_history.commits(ROOT, base, head)
    head_sha = git(ROOT, "rev-parse", "HEAD").decode().strip()
    # Non-vacuity: off main, the range holds the branch's commits. On main (a push run)
    # the range is empty by design: the pull request's run already read those commits.
    if base != head_sha:
        assert shas, f"no commits between {base[:12]} and HEAD"
    lines = secret_history.report(secret_history.scan(ROOT, base, head))
    assert not lines, "possible secrets in the branch's commits (text not shown):\n" + "\n".join(
        lines
    )
