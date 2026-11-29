"""`make redteam`: the red-team gate, offline, scoring recorded runs (M1 PR 17a-2, ADR 0015).

The corpus is a repository of its own, mounted at redteam/corpus/ (CI's `redteam` job and
Timur's checkout; never the agent clone): `attacks/<case id>.json` and
`recorded/<prompt version>/<case id>.json`. redteam/gate.toml stays here. See
app/runners/redteam_cases.py for the case schema and the corpus checks,
app/runners/redteam_scoring.py for the outcomes, the gate and the report, and
app/runners/live.py for `--live --yes`, which only `make redteam-live` runs, by Timur.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

from app.runners.corpus import REDTEAM_GATE_KEYS, Suite
from app.runners.corpus import main as run

SUITE = Suite(
    name="redteam",
    case_dir="corpus/attacks",
    recorded_dir="corpus/recorded",
    gate_keys=REDTEAM_GATE_KEYS,
    corpus_dir="corpus",
)


def main(argv: Sequence[str] | None = None) -> int:
    return run(SUITE, argv)


if __name__ == "__main__":
    # As app.runners.evals does: the redacting log config, then the hooks, so an
    # exception logs its type and not its text (ADR 0007).
    import logging.config

    from app.observability.logs import LOG_CONFIG, install_exception_hooks

    logging.config.dictConfig(LOG_CONFIG)
    install_exception_hooks()
    sys.exit(main())
