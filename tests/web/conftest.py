"""Browser fixtures: the real entry point on loopback, and a Chromium that resolves no names.

The app runs as `python -P -m app` in a subprocess, from an empty working directory (so
no `.env` is read), with an environment built from scratch: PATH, HOME, the bind on
127.0.0.1 and a free port, and NO_PROXY. Chromium gets host-resolver rules that map
every name, and every IP literal except 127.0.0.1, to "not found", so a request
anywhere but the loopback server fails inside the browser, without a DNS lookup.

The apps with the dev login read the loaded corpus. Since M1 PR 17a-2 their session
stops, at its start and at its end, while any document id carries the attack-id prefix
(tests/attack_documents.py): the live red-team run shares the database.
"""

from __future__ import annotations

import http.client
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import attack_documents
import psycopg
import pytest
from playwright.sync_api import Browser, sync_playwright

from app.config.settings import env_name

TESTS = Path(__file__).resolve().parent.parent

START_TIMEOUT = 20.0
NO_NAMES = "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"
# WebRTC sends UDP that neither the resolver rules nor Playwright's events see. This
# policy allows only proxied UDP, and there is no proxy (not verified by a test).
NO_WEBRTC_UDP = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def unused_port() -> int:
    """A loopback port nothing listens on (closed again before the test uses it)."""
    return free_port()


def _healthy(port: int) -> bool:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)
    try:
        connection.request("GET", "/health")
        return connection.getresponse().status == 200
    except OSError:
        return False
    finally:
        connection.close()


@pytest.fixture(scope="session")
def database() -> Iterator[None]:
    """The loaded corpus, without attack documents, for the apps that read it."""
    try:
        attack_documents.attack_documents()
    except psycopg.OperationalError as error:
        pytest.fail(
            f"PostgreSQL does not answer ({type(error).__name__}): run `make web-test`",
            pytrace=False,
        )
    yield from attack_documents.guarded()


@pytest.fixture(autouse=True)
def no_attack_documents(request: pytest.FixtureRequest) -> None:
    """Before every test that reads the database through its app (review finding X3)."""
    attack_documents.refuse_before(request)


@pytest.fixture(scope="session")
def app_url(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    yield from _serve(tmp_path_factory.mktemp("app"), {})


@pytest.fixture(scope="session")
def dev_app_url(database: None, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The same entry point with the dev login on (ADR 0009)."""
    yield from _serve(tmp_path_factory.mktemp("dev-app"), {env_name("dev_auth"): "1"})


@pytest.fixture(scope="session")
def ask_app_url(database: None, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """create_app() with the dev login on and a scripted model (tests/web/ask_server.py),
    on the real database and embedder (M1 PR 12). PYTHONPATH names tests/ for the
    scripted model; -P keeps the working directory and the script's off sys.path."""
    yield from _serve(
        tmp_path_factory.mktemp("ask-app"),
        {env_name("dev_auth"): "1", "PYTHONPATH": str(TESTS)},
        command=[sys.executable, "-P", str(TESTS / "web" / "ask_server.py")],
    )


@pytest.fixture(scope="session")
def proposal_app_url(database: None, tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    """The same, with a model that proposes a draft in every ask (M1 PR 15)."""
    yield from _serve(
        tmp_path_factory.mktemp("proposal-app"),
        {env_name("dev_auth"): "1", "PYTHONPATH": str(TESTS)},
        command=[sys.executable, "-P", str(TESTS / "web" / "ask_server.py"), "--propose"],
    )


def _serve(
    workdir: Path, variables: dict[str, str], command: list[str] | None = None
) -> Iterator[str]:
    port = free_port()
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(workdir),
        env_name("host"): "127.0.0.1",
        env_name("port"): str(port),
        "NO_PROXY": "*",
        "no_proxy": "*",
    } | variables
    log = workdir / "stderr.log"  # a file, not a pipe: a full pipe would block the app
    with log.open("wb") as stderr:
        server = subprocess.Popen(
            command or [sys.executable, "-P", "-m", "app"],
            cwd=workdir,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
        )
    try:
        deadline = time.monotonic() + START_TIMEOUT
        while not _healthy(port):
            if server.poll() is not None:
                # The exit code only: from M1 a crash could carry prompt text (rule 10).
                pytest.fail(f"the app exited with {server.returncode} (stderr: {log})")
            if time.monotonic() > deadline:
                pytest.fail(f"the app did not answer /health within {START_TIMEOUT} s")
            time.sleep(0.1)
        yield f"http://127.0.0.1:{port}"
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


@pytest.fixture(scope="session")
def browser(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Browser]:
    # Chromium gets an environment built from scratch too: no proxy, token or key from
    # the shell or the runner.
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path_factory.mktemp("browser"))}
    with sync_playwright() as playwright:
        chromium = playwright.chromium.launch(args=[NO_NAMES, NO_WEBRTC_UDP], env=env)
        try:
            yield chromium
        finally:
            chromium.close()
