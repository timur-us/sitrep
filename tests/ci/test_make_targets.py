"""The make targets CI calls: what they run, and that none of them can swallow a failure.

`make -n` prints a recipe without running it, so these checks need neither Docker nor
the network.
"""

from __future__ import annotations

import os
import re
import subprocess
import tomllib

import pytest
from repo_files import ROOT

from app.config.settings import env_name

# Every target runs uv without an env file, not even one named in UV_ENV_FILE (M1 PR 3,
# Timur's answer 2; built in PR 7).
UV_RUN = "uv run --no-env-file"
# Key commands per target, as `make -n` prints them.
MODEL_MISSING = f"{UV_RUN} python -P -m app.embeddings.model_files missing"
MODEL_VERIFY = f"{UV_RUN} python -P -m app.embeddings.model_files verify"
DATA = f"{UV_RUN} python -P -m data.synthetic.generate"
LOAD = f"{UV_RUN} python -P -m app.db.load"
# `make load RT_CASE=<id>` (M1 PR 17a-2): the case id reaches the loader from the
# environment, through the shell, never spliced into the recipe's text by make.
LOAD_LINE = f'{LOAD} ${{RT_CASE:+--attack-case "$RT_CASE"}}'
# The red team: the gate, then the corpus-marked tests (they skip without the corpus).
REDTEAM = [
    f"{UV_RUN} python -P -m app.runners.redteam",
    f"{UV_RUN} python -P -m pytest -m redteam_corpus tests/redteam_corpus",
]
# make redteam-live (item 8 of 17a-2), Timur's: its key commands, in this order. A
# status check compares the loaded documents with the case file's (id and sha256), and a
# failed one stops the run before the move (review findings X2, T16); the yes comes from
# the terminal, never from a pipe, and never inside a Claude Code session (X4).
STOP = "exit 1; }"
REDTEAM_LIVE = [
    "set -eu",
    'test -z "${CLAUDECODE:-}" || {',
    "test -e redteam/corpus/.git || {",
    f"{UV_RUN} python -P -m app.runners.redteam --estimate",
    "read -r answer < /dev/tty",
    'test "$answer" = yes || {',
    "git -C redteam/corpus rev-parse HEAD",
    f'trap \'[ -z "$new" ] || rm -f "$new"; {LOAD}\' EXIT',
    "trap 'exit 130' INT TERM HUP",
    "for path in redteam/corpus/attacks/*.json; do",
    'new="$dest.new"',
    f'expected="$({LOAD} --attack-expect "$id")"',
    f'{LOAD} --attack-case "$id"',
    f'test "$({LOAD} --attack-status)" = "$expected" || {{',
    STOP,
    f'{UV_RUN} python -P -m app.runners.redteam --live --yes --case "$id" --corpus-commit "$commit"',
    f'loaded="$({LOAD} --attack-status)"',
    f'expected="$({LOAD} --attack-expect "$id")"',
    'test "$loaded" = "$expected" || {',
    STOP,
    'mv -f "$new" "$dest"',
    'new=""',
    "done",
]
# The download (ADR 0005): curl's first argument skips ~/.curlrc; https only, redirects
# included; the URL and the target come from model_files, never from the Makefile.
MODEL_COMMANDS = [
    MODEL_MISSING,
    "curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https'",
    "--tlsv1.2",
    # Review finding sec-6: no download larger than the model (470 MB) fills the disk,
    # and an interrupted one leaves no temporary file.
    "--max-filesize 629145600",
    "trap 'rm -f \"$tmp\"' EXIT",
    "trap 'exit 130' INT TERM",
    '-o "$tmp" "$url"',
    'mv -f "$tmp" "$path"',
    MODEL_VERIFY,
]

TARGET_COMMANDS = {
    "lint-test": [
        # -f names compose.yaml alone: no override file and no COMPOSE_FILE is merged in.
        "docker compose -f compose.yaml up -d --wait",
        f"{UV_RUN} python -P -m app.db.migrate",
        *MODEL_COMMANDS,
        f"{UV_RUN} ruff check",
        f"{UV_RUN} ruff format --check",
        f"{UV_RUN} python -P -m pytest --ignore=tests/web",
    ],
    "audit": [
        "uv lock --check --refresh",
        "uv export --format requirements.txt --locked --no-emit-project --all-groups",
        f"{UV_RUN} pip-audit -r",
        "--require-hashes",
        "--disable-pip",
    ],
    "docker-build": [
        "docker build",
        "id -u",
        # M1 PR 5: the published port is chosen before the start, so the allowlist can
        # name it, and a foreign Host is refused inside the image.
        "-p 127.0.0.1:$port:8000",
        f"-e {env_name('allowed_hosts')}=127.0.0.1:$port",
        "-H 'Host: 192.0.2.1:8000'",
        f"docker create -e {env_name('trace_plaintext')}=1",
        # The dev login shim is not in the image, and asking for it refuses to start.
        "import app.auth.dev_shim",
        f"-e {env_name('dev_auth')}=1",
        f"-e {env_name('host')}=",
    ],
    "model": MODEL_COMMANDS,
    # The model, the corpus, then the loader; web-test runs it (M1 PR 12).
    "load": [*MODEL_COMMANDS, DATA, LOAD_LINE],
    "web-deps": [f"{UV_RUN} playwright install chromium"],
    # M1 PR 12: the read path in Chromium needs the database, migrated and loaded.
    "web-test": [
        "docker compose -f compose.yaml up -d --wait",
        f"{UV_RUN} python -P -m app.db.migrate",
        *MODEL_COMMANDS,
        DATA,
        LOAD,
        f"{UV_RUN} playwright install chromium",
        f"{UV_RUN} python -P -m pytest tests/web",
    ],
    "evals": [f"{UV_RUN} python -P -m app.runners.evals"],
    "redteam": REDTEAM,
    "redteam-live": [*MODEL_COMMANDS, DATA, *REDTEAM_LIVE],
}

# Ways a recipe or the Makefile keeps going after a failed command.
SWALLOWED = re.compile(
    r"\|\|\s*(?:true\b|:(?!\S)|exit 0\b)|;\s*true\b|--suppress-no-test-exit-code"
)
IGNORING = re.compile(
    r"\.IGNORE\b.*|\s*(?:(?:export|override)\s+)*MAKEFLAGS\b.*(?:[\s=]-\w*[ik]|--ignore-errors|--keep-going).*"
)


def dry_run(target: str) -> str:
    # Outer make variables (MAKEFLAGS, MAKELEVEL) would leak into the inner make when
    # the tests themselves run under `make test`.
    env = {
        key: value for key, value in os.environ.items() if not key.startswith(("MAKE", "MFLAGS"))
    }
    result = subprocess.run(
        ["make", "--no-print-directory", "-n", target],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"make -n {target}: {result.stderr.strip()}"
    return result.stdout


@pytest.mark.parametrize("target", sorted(TARGET_COMMANDS))
def test_ci_target_runs_its_commands(target: str) -> None:
    out = dry_run(target)
    missing = [command for command in TARGET_COMMANDS[target] if command not in out]
    assert not missing, f"make -n {target} lacks {missing}:\n{out}"


def test_docker_smoke_refuses_the_dev_login_on_both_hosts() -> None:
    # Review finding test-10: the loop covers both hosts, and inside it the run with the
    # dev login on must have exited 2 and logged its refusal.
    out = dry_run("docker-build")
    loop = out.find("for host in 0.0.0.0 127.0.0.1; do")
    assert loop >= 0, out
    # Up to the line after the loop (the loop holds an inner retry loop with its own done).
    end = out.find('echo "smoke: the dev login refused', loop)
    assert end > loop, out
    body = out[loop:end]
    run = f"docker create -e {env_name('dev_auth')}=1 -e {env_name('host')}=$host"
    for needle in (
        run,
        'test "$state" = "exited 2"',
        f"refused to start: {env_name('dev_auth')}=1",
    ):
        assert needle in body, f"the dev-login loop lacks {needle!r}:\n{body}"


def test_docker_smoke_refuses_a_foreign_host_after_it_is_up() -> None:
    # Review findings test-7 and sec-6: the checks that make the smoke test fail, and
    # their order: the port probed in isolated mode, the container created and cleaned
    # up before it starts, the publish checked, the app up, then the foreign Host refused.
    out = dry_run("docker-build")
    needles = [
        "python3 -I -c",
        "-p 127.0.0.1:$port:8000",
        "trap 'docker rm -f \"$cid\" >/dev/null' EXIT",
        'docker start "$cid"',
        'test "$addr" = "127.0.0.1:$port"',
        '"http://$addr/health" 2>/dev/null && break',
        "-w '%{http_code}' -H 'Host: 192.0.2.1:8000'",
        'test "$code" = 400',
    ]
    positions = [out.find(needle) for needle in needles]
    assert -1 not in positions, [n for n, p in zip(needles, positions, strict=True) if p < 0]
    assert positions == sorted(positions), list(zip(needles, positions, strict=True))
    assert "docker create" in out[: positions[3]], "the container is not created first"
    # Review finding sec-r7: the other two containers are created, trapped, then started.
    assert out.count("docker create") == 3, out.count("docker create")
    assert out.count("docker run -d") == 0, "a container started before its trap"


def test_lint_test_starts_and_migrates_the_database_before_pytest() -> None:
    # The tests in tests/db fail, never skip, without a migrated database.
    out = dry_run("lint-test")
    steps = [
        "docker compose -f compose.yaml up -d --wait",
        "python -P -m app.db.migrate",
        "-m pytest",
    ]
    positions = [out.find(step) for step in steps]
    assert -1 not in positions and positions == sorted(positions), f"order {positions}:\n{out}"


def test_lint_test_fetches_and_checks_the_model_before_pytest() -> None:
    # tests/embeddings fails, never skips, without the model (plan M1, default 6).
    out = dry_run("lint-test")
    steps = ["python -P -m app.db.migrate", MODEL_MISSING, "curl -q ", MODEL_VERIFY, "-m pytest"]
    positions = [out.find(step) for step in steps]
    assert -1 not in positions and positions == sorted(positions), f"order {positions}:\n{out}"


def test_load_fetches_the_model_and_the_corpus_first() -> None:
    out = dry_run("load")
    steps = [MODEL_VERIFY, DATA, LOAD]
    positions = [out.find(step) for step in steps]
    assert -1 not in positions and positions == sorted(positions), f"order {positions}:\n{out}"
    assert out.rstrip().endswith(LOAD_LINE), "the loader is not the last step"


def test_web_test_loads_the_corpus_before_pytest() -> None:
    # M1 PR 12: tests/web/test_ask.py reads the loaded corpus through the real handlers,
    # and fails, never skips, without it.
    out = dry_run("web-test")
    steps = [
        "docker compose -f compose.yaml up -d --wait",
        "python -P -m app.db.migrate",
        MODEL_VERIFY,
        DATA,
        LOAD,
        "playwright install chromium",
        "-m pytest tests/web",
    ]
    positions = [out.find(step) for step in steps]
    assert -1 not in positions and positions == sorted(positions), f"order {positions}:\n{out}"


def test_the_red_team_gate_runs_before_its_corpus_tests() -> None:
    out = dry_run("redteam")
    positions = [out.find(command) for command in REDTEAM]
    assert -1 not in positions and positions == sorted(positions), f"order {positions}:\n{out}"


def test_the_red_team_live_run_keeps_its_order() -> None:
    # Estimate, a typed yes, then per case: load it alone, check, record into .new, check
    # again, and only then replace the recording; the trap puts the plain corpus back.
    out = dry_run("redteam-live")
    start = out.find(REDTEAM_LIVE[0])
    positions = []
    for command in REDTEAM_LIVE:
        found = out.find(command, positions[-1] + 1 if positions else start)
        positions.append(found)
    assert -1 not in positions, [c for c, p in zip(REDTEAM_LIVE, positions, strict=True) if p < 0]
    assert positions == sorted(positions), list(zip(REDTEAM_LIVE, positions, strict=True))
    # Each status check stops the run on its own line, before the move (review T16).
    checks = [
        line
        for line in out.splitlines()
        if line.lstrip().startswith("test ") and ("--attack-status" in line or '"$loaded"' in line)
    ]
    assert len(checks) == 2, checks
    for line in checks:
        assert "|| {" in line and line.rstrip(" \\").rstrip(";").endswith(STOP), line


def recipe(makefile: str, target: str) -> list[str]:
    """The recipe lines of target, as the Makefile writes them."""
    lines = makefile.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith(f"{target}:"))
    body = []
    for line in lines[start + 1 :]:
        if not line.startswith("\t"):
            break
        body.append(line)
    return body


def test_a_dry_run_of_the_live_targets_runs_nothing() -> None:
    # `make -n` still runs a line that names $(MAKE) or starts with "+": the live run must
    # have neither, so the tests' dry runs print its commands and run none of them.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    # With the prerequisites `make -n redteam-live` expands (review finding X11).
    for target in ("redteam-live", "load", "redteam", "model", "data"):
        body = recipe(makefile, target)
        assert body, f"{target} has no recipe"
        for line in body:
            assert "$(MAKE)" not in line and "${MAKE}" not in line, (target, line)
            assert not line.lstrip("\t@-").startswith("+"), (target, line)
    # What runs while make reads the Makefile, -n or not: $(shell …), a `!=` assignment,
    # $(file …), $(eval …), and an include that make may remake (security re-review 7).
    assert parse_time_runs(makefile) == []
    assert parse_time_runs(
        "A := $(shell id)\nB != id\n$(file >x,y)\n$(eval C := 1)\ninclude x.mk\n-include y.mk\n"
        "D := ${shell id}\n"
    ) == [
        "$(shell",
        "${shell",
        "$(file",
        "$(eval",
        "B != id",
        "include x.mk",
        "-include y.mk",
    ]
    assert recipe("a:\n\t+x\n\techo\nb:\n", "a") == ["\t+x", "\techo"]


def parse_time_runs(makefile: str) -> list[str]:
    """What in makefile runs a program or writes while make parses it."""
    found = [word for word in ("$(shell", "${shell", "$(file", "$(eval") if word in makefile]
    found += re.findall(r"^[A-Za-z_][\w.-]*\s*!=.*$", makefile, re.MULTILINE)
    found += re.findall(r"^-?s?include\s.*$", makefile, re.MULTILINE)
    return found


def test_the_case_id_is_never_spliced_by_make() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert "$(RT_CASE)" not in makefile and "${RT_CASE}" not in makefile


def bare_uv_runs(text: str) -> list[str]:
    """Lines that run `uv run` without --no-env-file right after it."""
    return [
        line.strip()
        for line in text.splitlines()
        for match in re.finditer(r"\buv\s+run\b(?!\s+--no-env-file\b)", line)
    ]


def test_every_uv_run_skips_env_files() -> None:
    # In what each target runs, as make prints it, and in the Makefile's text, where
    # only the one definition may name `uv run`.
    targets = re.findall(
        r"^([a-z][a-z0-9-]*):.*## ", (ROOT / "Makefile").read_text("utf-8"), re.MULTILINE
    )
    assert len(targets) >= 15, targets
    runs = 0
    for target in targets:
        out = dry_run(target)
        runs += out.count(UV_RUN)
        assert not bare_uv_runs(out), f"make -n {target}: {bare_uv_runs(out)}"
    assert runs >= 15, f"only {runs} uv runs seen"
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    definitions = re.findall(r"^UV_RUN\s*:=\s*(.+)$", makefile, re.MULTILINE)
    assert definitions == [UV_RUN], definitions
    others = [line for line in makefile.splitlines() if "uv run" in line]
    assert others == [f"UV_RUN := {UV_RUN}"], others


def test_planted_uv_runs_are_caught() -> None:
    assert bare_uv_runs("uv run python -m x\nuv  run ruff\n\t@x=$$(uv run y)") == [
        "uv run python -m x",
        "uv  run ruff",
        "@x=$$(uv run y)",
    ]
    assert bare_uv_runs("uv run --no-env-file python\nuv lock --check\nuv export") == []
    assert bare_uv_runs("uv run --no-env-filex python") == ["uv run --no-env-filex python"]


def test_the_model_download_is_anonymous_and_checked() -> None:
    out = dry_run("model")
    # No TLS bypass, no credentials, no plain http, no shell eval of what model_files prints.
    for word in ("--insecure", " -k ", "--netrc", "--user", "-u ", "Authorization", "http://"):
        assert word not in out, f"make model runs {word!r}:\n{out}"
    assert "eval" not in out.split() and "sh -c" not in out, out
    assert out.count("curl ") == 1 and "curl -q " in out, out
    assert out.rstrip().endswith(MODEL_VERIFY), "verify is not the last step"


def test_down_deletes_the_data() -> None:
    # db/init runs only on an empty data directory: `make down` must delete it.
    assert "docker compose -f compose.yaml down --volumes" in dry_run("down")


def test_web_deps_installs_chromium_without_root() -> None:
    # No --with-deps: it runs apt as root (Project 1 lost CI runs to the apt mirror).
    out = dry_run("web-deps")
    for word in ("--with-deps", "sudo", "apt"):
        assert word not in out, f"web-deps runs {word!r}:\n{out}"
    assert "chromium" in out and "firefox" not in out and "webkit" not in out, out


def recipe_problems(makefile: str) -> list[str]:
    """Recipe lines that ignore an error, and settings that make every line do so."""
    found = []
    for number, line in enumerate(makefile.splitlines(), start=1):
        if IGNORING.fullmatch(line):
            found.append(f"{line.strip()!r} ignores failures")
        if not line.startswith("\t"):
            continue
        prefix = re.match(r"\t[@+\-\s]*", line).group(0)
        if "-" in prefix:
            found.append(f"line {number}: a leading '-' ignores the command's failure")
        if match := SWALLOWED.search(line):
            found.append(f"line {number}: {match.group(0)!r} swallows a failure")
    return found


def test_no_recipe_swallows_a_failure() -> None:
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    assert makefile.count("\n\t") >= 10, "the Makefile has almost no recipe lines"
    found = recipe_problems(makefile)
    assert not found, "\n".join(found)


def test_planted_recipes_are_caught() -> None:
    planted = (
        "a:\n"
        "\t-rm -f x\n"
        "\t@-echo y\n"
        "\tpytest || true\n"
        "\tpytest || :\n"
        "\tfalse; true\n"
        "\tpytest --suppress-no-test-exit-code\n"
        "\techo fine && true_story\n"
        ".IGNORE:\n"
        "MAKEFLAGS += -i\n"
        "export MAKEFLAGS := --keep-going\n"
        "MAKEFLAGS=-i\n"
        "MAKEFLAGS+=-k\n"
        "override MAKEFLAGS:=-ik\n"
    )
    assert recipe_problems(planted) == [
        "line 2: a leading '-' ignores the command's failure",
        "line 3: a leading '-' ignores the command's failure",
        "line 4: '|| true' swallows a failure",
        "line 5: '|| :' swallows a failure",
        "line 6: '; true' swallows a failure",
        "line 7: '--suppress-no-test-exit-code' swallows a failure",
        "'.IGNORE:' ignores failures",
        "'MAKEFLAGS += -i' ignores failures",
        "'export MAKEFLAGS := --keep-going' ignores failures",
        "'MAKEFLAGS=-i' ignores failures",
        "'MAKEFLAGS+=-k' ignores failures",
        "'override MAKEFLAGS:=-ik' ignores failures",
    ]


def test_pytest_still_blocks_sockets() -> None:
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    addopts = pyproject["tool"]["pytest"]["addopts"]
    assert "--disable-socket" in addopts, addopts
    assert "--allow-hosts=127.0.0.1,::1" in addopts, addopts
