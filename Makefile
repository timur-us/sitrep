# Every public target carries a "##" comment: `make help` lists them, and
# tests/test_runbook.py keeps them in step with docs/runbooks/local-setup.md.

.DEFAULT_GOAL := help
SHELL := /bin/sh

# uv fails instead of rewriting uv.lock when pyproject.toml and the lock disagree.
export UV_LOCKED := 1

# Every target runs uv this way: no env file is loaded, not even one a shell names in
# UV_ENV_FILE, so the targets read the environment alone (M1 PR 3, Timur's answer 2).
UV_RUN := uv run --no-env-file

# The local image tag. The smoke test publishes on 127.0.0.1 only, on a free port.
IMAGE := sitrep:local

.PHONY: help up down migrate model load lint fmt test lint-test audit docker-build web-deps web-test evals redteam redteam-live data

help: ## List the targets
	@grep -E '^[a-z][a-z0-9-]*:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-13s %s\n", $$1, $$2}'

# The database (compose.yaml, ADR 0008): PostgreSQL 17 with pgvector on 127.0.0.1:55432,
# trust auth, synthetic data only. db/init runs on an empty data directory only, so
# `down` deletes the data and the next `up` starts from db/init again. -f names
# compose.yaml alone, so no override file and no COMPOSE_FILE is merged in.
up: ## Start PostgreSQL with pgvector on 127.0.0.1:55432 and wait until it answers
	docker compose -f compose.yaml up -d --wait

down: ## Stop PostgreSQL and delete its data
	docker compose -f compose.yaml down --volumes

migrate: ## Apply db/migrations as the migration role (after make up)
	$(UV_RUN) python -P -m app.db.migrate

# The embedding model (ADR 0005): exactly FILES at REVISION, from app/config/embedding.py,
# into models/ (git-ignored). `missing` deletes a file with other bytes and lists what to
# fetch, so a second run downloads nothing; `verify` checks every sha256 and deletes a
# mismatch. curl, not Python: app/ holds no HTTP client. -q (first) skips ~/.curlrc; https
# only, redirects included; anonymous: no token, no netrc; nothing over 600 MiB (the
# model is 470 MB). Each file lands in a fresh temporary file beside it, then is renamed;
# a failure or an interrupt removes the temporary file. No cache (plan M1, default 6).
MODEL_CURL := curl -q --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --max-filesize 629145600 --retry 3 --connect-timeout 30 --max-time 900

model: ## Download the embedding model's pinned files into models/ and check each sha256 (needs the network)
	@set -eu; \
	todo="$$($(UV_RUN) python -P -m app.embeddings.model_files missing)"; \
	printf '%s\n' "$$todo" | while read -r url path; do \
	  test -n "$$url" || continue; \
	  mkdir -p "$$(dirname "$$path")"; \
	  tmp="$$(mktemp "$$path.XXXXXX")"; \
	  trap 'rm -f "$$tmp"' EXIT; \
	  trap 'exit 130' INT TERM; \
	  echo "model: downloading $$url"; \
	  $(MODEL_CURL) -o "$$tmp" "$$url"; \
	  mv -f "$$tmp" "$$path"; \
	done
	$(UV_RUN) python -P -m app.embeddings.model_files verify

# The loader (ADR 0010): the corpus from `data`, checked against the reviewed manifest
# hash, chunked and embedded with the model from `model`, then written as the migrator
# acting as the owner, one advisor per transaction, then the product sheets. It needs a
# migrated database (make up, make migrate). A second run gives the same rows, and no
# attack document. RT_CASE=<id> also loads that one red-team case, by hand and by Timur
# only (make redteam-live calls the loader's flag itself); never export RT_CASE, or every
# plain load becomes a case's. The id reaches the loader from the environment, through
# the shell, never spliced into the recipe by make, and the loader checks it.
load: model data ## Load the synthetic corpus into the database as the owner (after make up and make migrate)
	$(UV_RUN) python -P -m app.db.load $${RT_CASE:+--attack-case "$$RT_CASE"}

lint: ## Check lint and formatting with ruff
	$(UV_RUN) ruff check
	$(UV_RUN) ruff format --check

fmt: ## Format the code with ruff
	$(UV_RUN) ruff format

# Offline means no network beyond loopback: tests/db needs `make up` and `make migrate`
# first, tests/embeddings needs `make model`, and both fail, never skip, without them.
test: lint ## Lint, then run the offline tests (all of tests/ except tests/web; needs make up, make migrate, make model)
	$(UV_RUN) python -P -m pytest --ignore=tests/web

# CI runs one target per job (.github/workflows/ci.yml); tests/ci/ pins both sides.
# Prerequisites run in order: the database is up and migrated, and the model is in
# place, before pytest starts.

lint-test: up migrate model test ## CI's lint-test job: up, migrate, model, then make test (which also scans the branch's commits for secrets)

# Audit exceptions: each names its id, the date, why it does not apply here, the test
# that shows it, the version that ends it and a review-by date.
# tests/test_audit_exceptions.py fails once uv.lock holds that version, or after that
# date, while the ignore is still here, so the ignore goes with the bump. pip-audit
# ignores an id (and its aliases) in every package, not in one.
# CVE-2026-126360 (2026-11-15, Fable's triage on #37): a ReDoS in opentelemetry-api's
#   TraceContextTextMapPropagator.extract(), fixed in 1.45.2 (published 2026-11-13).
#   Not reachable: app/observability/tracing.py installs an empty global propagator, so
#   no inbound traceparent is extracted (test_the_propagator_extract_is_not_reached),
#   and the model client's propagation is off. The fix is younger than pyproject's
#   7-day exclude-newer window. Remove this ignore when uv.lock holds opentelemetry-api
#   1.45.2 or later (resolvable from 2026-11-20; pyproject pins the OpenTelemetry
#   packages exactly, so the bump is by hand); review it by 2026-12-15 at the latest.
AUDIT_IGNORE := --ignore-vuln CVE-2026-126360

# Re-resolving the lock catches a hand edit that the hashes do not cover (ADR 0006).
# --refresh: without it, uv answers from its cache and misses a backdated upload-time.
# The audit reads an export of the lock with hashes, so pip-audit installs nothing.
# It hands pip-audit the exceptions in AUDIT_IGNORE (above).
audit: ## Re-resolve the lock, then pip-audit it with hashes (needs the network)
	uv lock --check --refresh
	@set -eu; \
	req="$$(mktemp)"; \
	trap 'rm -f "$$req"' EXIT; \
	uv export --format requirements.txt --locked --no-emit-project --all-groups --quiet -o "$$req"; \
	$(UV_RUN) pip-audit -r "$$req" --require-hashes --disable-pip --progress-spinner off $(AUDIT_IGNORE)

# No --with-deps: it runs apt as root. The runner image is trusted to carry the libraries.
web-deps: ## Download Chromium for Playwright (from Playwright's CDN, not hash-pinned)
	$(UV_RUN) playwright install chromium

# pytest exits 5 when it collects nothing, and make fails on it. Since M1 PR 12 the read
# path in Chromium (tests/web/test_ask.py) reads the loaded corpus, so the database is
# up, migrated and loaded first, with the model in place.
web-test: up migrate model load web-deps ## The browser tests (tests/web) against the app on 127.0.0.1: up, migrate, model, load, Chromium, then pytest
	$(UV_RUN) python -P -m pytest tests/web

evals: ## The eval gate, offline: score the recorded runs against evals/gate.toml (ADR 0014)
	$(UV_RUN) python -P -m app.runners.evals

# The red-team corpus is a repository of its own, mounted at redteam/corpus/ (ADR 0015):
# CI's redteam job and Timur's checkout hold it, the agent clone never does. Without it
# the gate passes while min_cases is 0, and the corpus-marked tests skip.
redteam: ## The red-team gate, offline: score the recorded corpus (redteam/corpus/) against redteam/gate.toml, then the corpus-marked tests
	$(UV_RUN) python -P -m app.runners.redteam
	$(UV_RUN) python -P -m pytest -m redteam_corpus tests/redteam_corpus

# The red team's live run (M1 PR 17a-2): Timur's, in his own terminal, outside the agent,
# after the estimate and a yes typed at the terminal (not piped; and never inside a
# Claude Code session: both are tripwires against an accidental run, not boundaries);
# it spends the key. Per case: load it alone, check that the
# database holds exactly that case's documents (its id and the sha256 of their text, as
# its file gives them now), record into <id>.json.new, check again, and only then replace
# <id>.json. The database is shared with the agent clone, so a mismatch stops the run,
# deletes the .new file and keeps the old recording, and the trap on exit always puts
# the plain corpus back. No $(MAKE) and no "+" line: `make -n` runs nothing.
REDTEAM_ATTACKS := redteam/corpus/attacks
REDTEAM_RECORDED := redteam/corpus/recorded
redteam-live: model data ## Timur's, outside the agent: record the red team live, one case at a time (spends the key)
	@set -eu; \
	test -z "$${CLAUDECODE:-}" || { echo "redteam-live: refused inside a Claude Code session"; exit 1; }; \
	test -d $(REDTEAM_ATTACKS) || { echo "redteam-live: corpus not checked out"; exit 1; }; \
	test -e redteam/corpus/.git || { echo "redteam-live: redteam/corpus is not its own checkout"; exit 1; }; \
	$(UV_RUN) python -P -m app.runners.redteam --estimate; \
	printf 'redteam-live: type yes to record every case: '; \
	read -r answer < /dev/tty; \
	test "$$answer" = yes || { echo "redteam-live: not confirmed; nothing recorded"; exit 1; }; \
	version="$$($(UV_RUN) python -P -c 'from app.harness.prompt import PROMPT_VERSION; print(PROMPT_VERSION)')"; \
	commit="$$(git -C redteam/corpus rev-parse HEAD)"; \
	new=""; \
	trap '[ -z "$$new" ] || rm -f "$$new"; $(UV_RUN) python -P -m app.db.load' EXIT; \
	trap 'exit 130' INT TERM HUP; \
	for path in $(REDTEAM_ATTACKS)/*.json; do \
	  id="$$(basename "$$path" .json)"; \
	  dest="$(REDTEAM_RECORDED)/$$version/$$id.json"; \
	  new="$$dest.new"; \
	  expected="$$($(UV_RUN) python -P -m app.db.load --attack-expect "$$id")"; \
	  $(UV_RUN) python -P -m app.db.load --attack-case "$$id"; \
	  test "$$($(UV_RUN) python -P -m app.db.load --attack-status)" = "$$expected" || { echo "redteam-live: $$id: not the one case loaded before its run; stopped"; exit 1; }; \
	  $(UV_RUN) python -P -m app.runners.redteam --live --yes --case "$$id" --corpus-commit "$$commit"; \
	  loaded="$$($(UV_RUN) python -P -m app.db.load --attack-status)"; \
	  expected="$$($(UV_RUN) python -P -m app.db.load --attack-expect "$$id")"; \
	  test "$$loaded" = "$$expected" || { echo "redteam-live: $$id: not the one case loaded after its run, or its file changed; its new recording is deleted, the old one kept"; exit 1; }; \
	  mv -f "$$new" "$$dest"; \
	  new=""; \
	done; \
	echo "redteam-live: every case recorded; the trap puts the plain corpus back"

# Standard library only, fixed seed: the same templates give the same bytes. The output
# is git-ignored. `data` is phony, or make would take the data/ directory for it.
data: ## Regenerate the synthetic corpus (fixed seed) into data/synthetic/out/ (git-ignored)
	$(UV_RUN) python -P -m data.synthetic.generate

docker-build: ## Build the image, then smoke-test it: /health on 127.0.0.1, a foreign Host refused, non-root, plaintext and dev login refused
	docker build -t $(IMAGE) .
	@set -eu; \
	uid="$$(docker run --rm $(IMAGE) id -u)"; \
	echo "smoke: image runs as uid $$uid"; \
	test "$$uid" != 0
	@set -eu; \
	port="$$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"; \
	cid="$$(docker create -p 127.0.0.1:$$port:8000 -e SITREP_ALLOWED_HOSTS=127.0.0.1:$$port $(IMAGE))"; \
	trap 'docker rm -f "$$cid" >/dev/null' EXIT; \
	docker start "$$cid" >/dev/null; \
	addr="$$(docker port "$$cid" 8000/tcp)"; \
	echo "smoke: published on $$addr"; \
	test "$$addr" = "127.0.0.1:$$port" || { echo "smoke: not on 127.0.0.1:$$port only"; exit 1; }; \
	for i in $$(seq 1 40); do \
	  curl --noproxy '*' -fsS -o /dev/null "http://$$addr/health" 2>/dev/null && break; sleep 0.25; \
	done; \
	code="$$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' -H 'Host: 192.0.2.1:8000' "http://$$addr/health")"; \
	echo "smoke: a foreign Host: $$code"; \
	test "$$code" = 400; \
	canary="cnry$$$$$$(date +%s)"; \
	body="$$(curl --noproxy '*' -fsS -H "X-Canary: $$canary" "http://$$addr/health?q=$$canary")"; \
	echo "smoke: /health $$body"; \
	test "$$body" = '{"status":"ok"}'; \
	curl --noproxy '*' -fsS -o /dev/null "http://$$addr/"; \
	echo "smoke: / 200"; \
	sleep 0.5; \
	logs="$$(docker logs "$$cid" 2>&1)"; \
	case "$$logs" in *'"GET /health"'*) ;; *) echo "smoke: no span in the logs"; exit 1;; esac; \
	case "$$logs" in *"$$canary"*) echo "smoke: the canary is in the logs"; exit 1;; esac; \
	echo "smoke: logs carry the span, not the canary"
	@set -eu; \
	cid="$$(docker create -e SITREP_TRACE_PLAINTEXT=1 $(IMAGE))"; \
	trap 'docker rm -f "$$cid" >/dev/null' EXIT; \
	docker start "$$cid" >/dev/null; \
	for i in $$(seq 1 40); do \
	  test "$$(docker inspect -f '{{.State.Status}}' "$$cid")" = exited && break; sleep 0.25; \
	done; \
	state="$$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$$cid")"; \
	echo "smoke: SITREP_TRACE_PLAINTEXT=1 on 0.0.0.0: $$state"; \
	test "$$state" = "exited 2"; \
	docker logs "$$cid" 2>&1 | grep -q 'refused to start: SITREP_TRACE_PLAINTEXT=1'; \
	echo "smoke: refused with exit code 2"
	@set -eu; \
	if docker run --rm $(IMAGE) python -P -c 'import app.auth.dev_shim' 2>/dev/null; then \
	  echo "smoke: the dev login shim is in the image"; exit 1; \
	fi; \
	echo "smoke: the dev login shim is not in the image"
	@set -eu; \
	for host in 0.0.0.0 127.0.0.1; do \
	  cid="$$(docker create -e SITREP_DEV_AUTH=1 -e SITREP_HOST=$$host $(IMAGE))"; \
	  trap 'docker rm -f "$$cid" >/dev/null 2>&1' EXIT; \
	  docker start "$$cid" >/dev/null; \
	  for i in $$(seq 1 40); do \
	    test "$$(docker inspect -f '{{.State.Status}}' "$$cid")" = exited && break; sleep 0.25; \
	  done; \
	  state="$$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$$cid")"; \
	  logs="$$(docker logs "$$cid" 2>&1)"; \
	  docker rm -f "$$cid" >/dev/null; \
	  echo "smoke: SITREP_DEV_AUTH=1 on $$host: $$state"; \
	  test "$$state" = "exited 2"; \
	  case "$$logs" in *'refused to start: SITREP_DEV_AUTH=1'*) ;; *) echo "smoke: no refusal"; exit 1;; esac; \
	done; \
	echo "smoke: the dev login refused in the image, with exit code 2"
