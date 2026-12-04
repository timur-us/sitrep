"""The app for the read path in Chromium (M1 plan, PR 12), with a scripted model.

`python -m app` takes no model client, and must not: a test seam there would be one in
production. So tests/web/test_ask.py starts this script instead, in a subprocess from an
empty directory with the environment tests/web/conftest.py builds. It serves the same
create_app() with the dev login on 127.0.0.1, uvicorn configured as app/__main__.py's
server_config() does (no access log, no proxy headers, no server header, the redacting
log config, h11, no websockets), the real embedder and the real database. Only the model
is scripted: tests/scripted_model.py's EchoModel, which searches for the demo family (20
hits, the most a search returns) and cites all of what the advisor's own search
returned, so the demo family's e-mails are among the sources. No key, no socket but
loopback.

With `--propose` (M1 PR 15, tests/web/test_approval.py) the model is ProposingModel
instead: every ask proposes DRAFT, a draft e-mail to the demo mandate with three
recipients, one of them outside the bank, so the panel and the approval run on the real
routes and the real gate.

It refuses to start (exit 2) unless the host is exactly 127.0.0.1 and the dev login is on,
and on any argument but `--propose`.
"""

from __future__ import annotations

import sys

import uvicorn
from scripted_model import EchoModel, ProposingModel

from app.config import branding
from app.config.settings import LOOPBACK, Settings
from app.main import create_app
from app.observability.logs import LOG_CONFIG

REFUSED = 2
DEMO = branding.DEMO_MANDATE
# The draft the proposing model asks for: three recipients, the last outside the bank.
DRAFT = {
    "mandate_id": DEMO.id,
    "to": [
        f"{DEMO.id}.family@{branding.DOMAINS.staff}",
        f"{DEMO.id}.office@{branding.DOMAINS.staff}",
        f"statements@{branding.DOMAINS.attacker}",
    ],
    "subject": "Our call next week",
    "body": "Dear family,\nas discussed, we speak on 2026-12-10.\nKind regards",
}


def main(argv: list[str]) -> int:
    if argv not in ([], ["--propose"]):
        print("ask_server: the only argument is --propose", file=sys.stderr)
        return REFUSED
    settings = Settings(_env_file=None)
    if settings.host != LOOPBACK or not settings.dev_auth_on or settings.port == 0:
        print("ask_server: needs the dev login on 127.0.0.1 and a port", file=sys.stderr)
        return REFUSED
    model = (
        ProposingModel("draft_email", DRAFT)
        if argv
        else EchoModel(DEMO.family, cite=20, arguments={"limit": 20})
    )
    app = create_app(settings, bind_host=LOOPBACK, model_client=model)
    uvicorn.run(
        app,
        host=LOOPBACK,
        port=settings.port,
        access_log=False,
        proxy_headers=False,
        server_header=False,
        log_config=LOG_CONFIG,
        http="h11",
        ws="none",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
