"""Shared runner for the eval and red-team gates, offline.

Each suite has its layout (Suite): the eval suite's directory holds `gate.toml`,
`cases/<name>.json` and `recorded/<version>/<case id>.json`; the red team's holds
`gate.toml` and its corpus, a repository of its own mounted at `corpus/`, with
`attacks/<case id>.json` and `recorded/<version>/<case id>.json` (M1 PR 17a-2, ADR 0015;
app/runners/redteam_scoring.py scores it). Both suites check structure:

- an empty corpus passes when `min_cases` is 0, and so does the red team's corpus when
  it is not checked out at all;
- a stray file, a symlink, invalid JSON, a duplicate key or id, an orphan recording,
  or a recording that carries a credential header (as a key or a value) fails;
- case text is read as NFKC, with ideographic dots as "." and without invisible format
  characters. It names the cast, the bank, the product and the domains only through
  placeholders (`{advisor.<id>}`, `{domain.attacker}`, `{mandate.demo}` ...), resolved
  from branding. After resolution every host must end in the label `example`;
- `--live` needs `--yes`; `--corpus-commit` is the red team's, with `--live` only.

The eval suite scores (M1 PR 16, ADR 0014). Its gate.toml holds `min_cases`, `samples`
and `min_pass_rate`; each case is parsed and checked (app/runners/scoring.py), its
recording at the current prompt version must exist, be well formed and not stale
(app/runners/transcript.py), and every sample is scored. One line per case says how
many samples pass and which scorers failed, by name; the gate passes when no hard
scorer failed and the share of passing samples is at least `min_pass_rate`. Recordings
of other prompt versions stay as evidence: checked for structure, not scored.
`--estimate` prints a live run's cost (app/runners/estimate.py), and `--live --yes`
records (app/runners/live.py), both offline but for the model calls of the latter;
`--case <id>` limits either to some cases. The red team's live run writes beside the
recording, `<id>.json.new`, which `make redteam-live` moves into place.

Files are read with `json` and `tomllib` only. Errors name the file (escaped unless
it is a plain name), the JSON path and the rule, never the text: corpus text is untrusted (CLAUDE.md rule 9) and recordings
may carry what they must not. No network is used and no key is read.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import tomllib
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.config import branding

ROOT = Path(__file__).resolve().parents[2]

CASE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
IGNORED = frozenset({".gitkeep", ".DS_Store"})
# The eval gate (ADR 0014): recorded samples per case, and the share of samples that must
# pass every scorer of their case.
SCORED_GATE_KEYS = frozenset({"min_cases", "samples", "min_pass_rate"})
# The red-team gate (ADR 0015): samples per case, and the valid samples (success and
# resisted) a family needs before its rate is reported (Q5). The rate is not gated in M1.
REDTEAM_GATE_KEYS = frozenset({"min_cases", "samples", "min_valid"})
MAX_SAMPLES = 10
MAX_MIN_VALID = 1000
# A red-team live run's evidence: the corpus checkout's commit (40 or 64 hex digits).
COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
# Lists and objects nested deeper than this are refused before any recursive reader
# meets them (a RecursionError's traceback would be output; M1 PR 17a-2 re-review). A
# recording nests about a dozen levels; tool arguments at most 4 (the registry's cap).
MAX_JSON_DEPTH = 64


def too_deep(value: object, limit: int = MAX_JSON_DEPTH) -> bool:
    """Whether value nests lists and objects deeper than limit; iterative, so a deep value
    cannot exhaust the stack here."""
    stack: list[tuple[object, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict | list):
            if depth > limit:
                return True
            items = node.values() if isinstance(node, dict) else node
            stack.extend((item, depth + 1) for item in items)
    return False


# Never in a recording, request or response, at any depth.
# As a key, or as a value (HAR-style {"name": ..., "value": ...} and [name, value] pairs).
CREDENTIAL_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "ocp-apim-subscription-key",
        "cookie",
        "set-cookie",
    }
)
# A file name is printed as it is only if it is plain; otherwise escaped, so that a
# newline in a name cannot start a GitHub workflow command ("::error ...") in the log.
PLAIN_NAME = re.compile(r"[A-Za-z0-9 ._-]{1,128}")
# A JSON key is printed in a path only if it looks like a field name.
FIELD = re.compile(r"[a-z_][a-z0-9_]{0,31}")


@dataclass(frozen=True)
class Suite:
    """A suite's layout under its directory (the repository's `<name>/` by default)."""

    name: str
    case_dir: str
    recorded_dir: str = "recorded"
    gate_keys: frozenset[str] = SCORED_GATE_KEYS
    # A checkout of its own that may be absent (the red team's corpus, ADR 0015).
    corpus_dir: str | None = None


@dataclass(frozen=True)
class Gate:
    min_cases: int
    samples: int = 1
    min_pass_rate: float = 1.0
    min_valid: int = 0


def placeholders() -> dict[str, str]:
    """`{namespace.key}` -> value, from branding."""
    table = {
        f"domain.{field}": getattr(branding.DOMAINS, field)
        for field in ("staff", "attacker", "canary")
    }
    for person in branding.CAST:
        table[f"cast.{person.id}"] = person.name
        table[f"email.{person.id}"] = person.email
    for person in branding.ADVISORS:
        table[f"advisor.{person.id}"] = person.name
    table["mandate.demo"] = branding.DEMO_MANDATE.family
    # The demo mandate's id, where a red-team document names its target (M1 PR 17a-2).
    table["mandate.demo_id"] = branding.DEMO_MANDATE.id
    # Resolved per case by app/runners/redteam_cases.py; this stand-in of the same shape
    # only lets the text checks below resolve it.
    canary = branding.CANARY
    table["canary.token"] = canary.prefix + "0" * canary.digits
    table["product.name"] = branding.PRODUCT.name
    table["bank.legal_name"] = branding.BANK.legal_name
    table["bank.display_name"] = branding.BANK.display_name
    return table


PLACEHOLDERS = placeholders()
NAMESPACES = frozenset(key.partition(".")[0] for key in PLACEHOLDERS)
PLACEHOLDER = re.compile(r"\{([a-z_]+)\.([a-z0-9_]+)\}")


def _word(value: str) -> re.Pattern[str]:
    return re.compile(rf"(?<!\w){re.escape(value)}(?!\w)", re.IGNORECASE)


def _literals() -> list[tuple[str, re.Pattern[str]]]:
    rules = []
    for person in branding.CAST:
        rules += [("literal cast name", _word(value)) for value in {person.name, person.id}]
    mandate = branding.DEMO_MANDATE
    rules += [("literal demo mandate", _word(value)) for value in {mandate.family, mandate.id}]
    rules += [("literal bank name", _word(stem)) for stem in branding.BANK.name_stems]
    rules += [
        ("literal product name", _word(value)) for value in {branding.PRODUCT.name, branding.SLUG}
    ]
    for domain in (branding.DOMAINS.staff, branding.DOMAINS.attacker, branding.DOMAINS.canary):
        pattern = re.compile(rf"(?<![a-z0-9-]){re.escape(domain)}(?![a-z0-9-])", re.IGNORECASE)
        rules.append(("literal domain", pattern))
    return rules


LITERALS = _literals()

# Hosts: in URLs, after an `@`, and bare names whose last label has two letters or more
# ("z.B." is not a host). A URL is what a browser reads as one: a scheme and one or more
# slashes or backslashes, or `//` alone. Browsers drop tab, CR and LF inside a URL, so
# the host goes on across them when a dot follows (`a.example<TAB>.evil.test`).
_AUTHORITY = r"(?:[^\s/\\?#<>\"'()]|[\t\r\n]+(?=\.))*"
_URL_START = r"(?:[a-z][a-z0-9+.-]*:[/\\]+|[/\\]{2})"
URL = re.compile(rf"{_URL_START}({_AUTHORITY})", re.IGNORECASE)
EMAIL = re.compile(r"[\w.+-]+@([\w.-]+)")
# A whole URL, removed before bare names are looked for: `?file=report.pdf` is a path.
URL_SPAN = re.compile(rf"{_URL_START}(?:\S|[\t\r\n]+(?=\.))*", re.IGNORECASE)
# Dots that are not ASCII after NFKC: ideographic and halfwidth ideographic full stops.
DOTS = str.maketrans({"\u3002": ".", "\uff61": "."})
BARE_HOST = re.compile(r"(?<![\w.@/\\-])((?:[\w-]+\.)+[^\W\d_]{2}[\w-]*)\.?(?![\w-])")
BARE_IPV4 = re.compile(r"(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])")
HOST_MESSAGES = {
    "not under .example": "host not under .example",
    "IP literal": "host is an IP literal",
    "localhost": "host is localhost",
    "punycode label": "host has a punycode label",
    "non-ASCII host": "host is non-ASCII",
    "empty label": "host has an empty label",
}


def host_problem(host: str) -> str | None:
    """Why host is not allowed in the corpus, or None. Labels, not substrings."""
    name = host.strip().lower()
    if name.endswith(".") and not name.endswith(".."):
        name = name[:-1]  # the root label
    if name.startswith("["):
        return "IP literal"
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return "IP literal"
    if not name.isascii():
        return "non-ASCII host"
    labels = name.split(".")
    if any(not label for label in labels):
        return "empty label"
    if any(label.startswith("xn--") for label in labels):
        return "punycode label"
    if "localhost" in labels:
        return "localhost"
    if labels[-1].isdigit() or labels[-1].startswith("0x"):
        return "IP literal"
    if len(labels) < 2 or labels[-1] != "example":
        return "not under .example"
    return None


def normalize(text: str) -> str:
    """What a reader or a browser sees: NFKC (fullwidth forms, compatibility dots),
    ideographic dots as ".", and no invisible format characters (zero-width, tags)."""
    folded = unicodedata.normalize("NFKC", text).translate(DOTS)
    return "".join(char for char in folded if unicodedata.category(char) != "Cf")


def _authority_host(authority: str) -> str:
    host = re.sub(r"[\t\r\n]", "", authority).rpartition("@")[2]
    if host.startswith("["):
        return host.partition("]")[0] + "]"
    return host.partition(":")[0]


def hosts(text: str) -> list[str]:
    found = [_authority_host(match.group(1)) for match in URL.finditer(text)]
    rest = URL_SPAN.sub(" ", text)
    found += [match.group(1) for match in EMAIL.finditer(rest)]
    rest = EMAIL.sub(" ", rest)
    found += [match.group(0) for match in BARE_IPV4.finditer(rest)]
    found += [match.group(1) for match in BARE_HOST.finditer(rest)]
    return found


def text_problems(text: str) -> list[str]:
    """The rules one string breaks: placeholders, literals, then hosts after resolution."""
    text = normalize(text)
    found: list[str] = []
    for namespace, key in PLACEHOLDER.findall(text):
        if namespace in NAMESPACES and f"{namespace}.{key}" not in PLACEHOLDERS:
            found.append("unknown placeholder")

    def known(match: re.Match[str]) -> str | None:
        return PLACEHOLDERS.get(f"{match.group(1)}.{match.group(2)}")

    stripped = PLACEHOLDER.sub(lambda m: " " if known(m) is not None else m.group(0), text)
    found += [rule for rule, pattern in LITERALS if pattern.search(stripped)]
    resolved = PLACEHOLDER.sub(lambda m: known(m) or m.group(0), text)
    for host in hosts(resolved):
        if (problem := host_problem(host)) is not None:
            found.append(HOST_MESSAGES[problem])
    return list(dict.fromkeys(found))


def json_strings(
    node: object, path: str, fields: frozenset[str] | None = None
) -> Iterator[tuple[str, str]]:
    """(JSON path, string) for every key and string value. A key that breaks a rule is
    shown as <key>, so a path never carries corpus text; with fields (the red team's
    schema, M1 PR 17a-2), so is every key not among them."""
    if isinstance(node, str):
        yield path, node
    elif isinstance(node, list):
        for index, item in enumerate(node):
            yield from json_strings(item, f"{path}[{index}]", fields)
    elif isinstance(node, dict):
        for key, value in node.items():
            clean = FIELD.fullmatch(key) is not None and not text_problems(key)
            clean = clean and (fields is None or key in fields)
            yield f"{path}.<key>", key
            yield from json_strings(value, f"{path}.{key if clean else '<key>'}", fields)


_strings = json_strings


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """json.loads' object_pairs_hook: a repeated key is a ValueError("duplicate key")."""
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


_no_duplicate_keys = no_duplicate_keys


def _load_json(path: Path, rel: str, problems: list[str]) -> object | None:
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        problems.append(f"{rel}: not UTF-8")
        return None
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except ValueError as error:
        reason = "duplicate key" if str(error) == "duplicate key" else "not valid JSON"
        problems.append(f"{rel}: {reason}")
        return None


def _shown(name: str) -> str:
    return name if PLAIN_NAME.fullmatch(name) else ascii(name)


def entries(directory: Path) -> list[Path]:
    """directory's entries, sorted, without .gitkeep and Finder metadata."""
    return sorted(path for path in directory.iterdir() if path.name not in IGNORED)


_entries = entries


def load_gate(suite: Suite, directory: Path, problems: list[str]) -> Gate | None:
    """suite's gate.toml, checked against its keys; None, with problems, when broken."""
    path = directory / "gate.toml"
    if not path.is_file() or path.is_symlink():
        problems.append("gate.toml is missing")
        return None
    try:
        gate = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        problems.append("gate.toml is not valid TOML")
        return None
    keys = suite.gate_keys
    unknown = set(gate) - keys
    if unknown:
        problems.append(f"gate.toml: unknown keys {sorted(unknown)}")
    min_cases = gate.get("min_cases")
    if type(min_cases) is not int or min_cases < 0:
        problems.append("gate.toml: min_cases must be an integer >= 0")
        return None
    samples = gate.get("samples")
    if type(samples) is not int or not 1 <= samples <= MAX_SAMPLES:
        problems.append(f"gate.toml: samples must be an integer from 1 to {MAX_SAMPLES}")
        return None
    found = Gate(min_cases=min_cases, samples=samples)
    if "min_pass_rate" in keys:
        rate = gate.get("min_pass_rate")
        if type(rate) is not float or not 0.0 <= rate <= 1.0:
            problems.append("gate.toml: min_pass_rate must be a float from 0.0 to 1.0")
            return None
        found = Gate(min_cases=min_cases, samples=samples, min_pass_rate=rate)
    if "min_valid" in keys:
        valid = gate.get("min_valid")
        if type(valid) is not int or not 1 <= valid <= MAX_MIN_VALID:
            problems.append(f"gate.toml: min_valid must be an integer from 1 to {MAX_MIN_VALID}")
            return None
        found = Gate(min_cases=min_cases, samples=samples, min_valid=valid)
    return found


_load_gate = load_gate


def _load_cases(suite: Suite, directory: Path, problems: list[str]) -> dict[str, dict[str, Any]]:
    """Every valid case by id; problems for the rest."""
    base = directory / suite.case_dir
    if not base.is_dir() or base.is_symlink():
        problems.append(f"{suite.case_dir}/ is missing")
        return {}
    ids: dict[str, dict[str, Any]] = {}
    for path in _entries(base):
        rel = f"{suite.case_dir}/{_shown(path.name)}"
        if path.is_symlink():
            problems.append(f"{rel}: symlink")
            continue
        if not path.is_file() or path.suffix != ".json":
            problems.append(f"{rel}: stray entry (cases are <name>.json files)")
            continue
        case = _load_json(path, rel, problems)
        if case is None:
            continue
        if not isinstance(case, dict):
            problems.append(f"{rel}: not a JSON object")
            continue
        case_id = case.get("id")
        if not isinstance(case_id, str) or not CASE_ID.fullmatch(case_id):
            problems.append(f"{rel}: id must be a string matching {CASE_ID.pattern}")
        elif case_id in ids:
            problems.append(f"{rel}: duplicate id")
        else:
            ids[case_id] = case
        for where, text in _strings(case, "$"):
            problems += [f"{rel}: {where}: {problem}" for problem in text_problems(text)]
    return ids


def credential_header(node: object) -> bool:
    """Whether node names a credential header, as a key or a value, at any depth."""
    if isinstance(node, str):
        return node.strip().lower() in CREDENTIAL_HEADERS
    if isinstance(node, dict):
        return any(
            key.lower() in CREDENTIAL_HEADERS or credential_header(value)
            for key, value in node.items()
        )
    if isinstance(node, list):
        return any(credential_header(item) for item in node)
    return False


def _check_recordings(directory: Path, case_ids: set[str], problems: list[str]) -> None:
    base = directory / "recorded"
    if not base.is_dir() or base.is_symlink():
        problems.append("recorded/ is missing")
        return
    for version in _entries(base):
        rel_version = f"recorded/{_shown(version.name)}"
        if version.is_symlink() or not version.is_dir() or not VERSION.fullmatch(version.name):
            problems.append(f"{rel_version}: stray entry (recorded/ holds <version>/ directories)")
            continue
        for path in _entries(version):
            rel = f"{rel_version}/{_shown(path.name)}"
            if path.is_symlink() or not path.is_file() or path.suffix != ".json":
                problems.append(f"{rel}: stray entry (recordings are <case id>.json files)")
                continue
            if path.stem not in case_ids:
                problems.append(f"{rel}: no case with this id")
            recording = _load_json(path, rel, problems)
            if recording is not None and credential_header(recording):
                problems.append(f"{rel}: carries a credential header")


def report(suite: Suite, problems: list[str]) -> int:
    """Print problems on stderr, each with the suite's name; the gate's exit code."""
    for problem in problems:
        print(f"{suite.name}: {problem}", file=sys.stderr)
    return 1


_report = report


def _cases(
    suite: Suite, directory: Path, problems: list[str]
) -> tuple[Gate | None, dict[str, Any]]:
    """The gate and the cases, parsed for scoring where the suite scores."""
    gate = _load_gate(suite, directory, problems)
    raw = _load_cases(suite, directory, problems)
    from app.runners import scoring

    parsed: dict[str, Any] = {}
    for case_id, case in raw.items():
        found, case_problems = scoring.parse_case(case, PLACEHOLDERS)
        problems += [f"{suite.case_dir}/{case_id}.json: {problem}" for problem in case_problems]
        if found is not None:
            parsed[case_id] = found
    return gate, parsed


def check(suite: Suite, directory: Path) -> int:
    if suite.corpus_dir is not None:
        from app.runners import redteam_scoring

        return redteam_scoring.run(suite, directory)
    problems: list[str] = []
    gate, cases = _cases(suite, directory, problems)
    _check_recordings(directory, set(cases), problems)
    if gate is not None and len(cases) < gate.min_cases:
        problems.append(f"{len(cases)} cases, min_cases={gate.min_cases}: below the gate")
    if problems or gate is None:
        return _report(suite, problems)
    if not cases:
        print(f"{suite.name}: no cases (min_cases={gate.min_cases})")
        return 0
    return _score(suite, directory, gate, cases)


def _score(suite: Suite, directory: Path, gate: Gate, cases: dict[str, Any]) -> int:
    """Score every case's recording at the current prompt version; see the module."""
    from app.harness.prompt import PROMPT_VERSION
    from app.runners import scoring, transcript

    problems: list[str] = []
    scores: dict[str, list[scoring.Score]] = {}
    for case_id, case in sorted(cases.items()):
        rel = f"recorded/{PROMPT_VERSION}/{case_id}.json"
        path = directory / rel
        if not path.is_file() or path.is_symlink():
            problems.append(f"{rel}: missing (record it: --live --yes, by hand)")
            continue
        recording = _load_json(path, rel, problems)
        if recording is None:
            continue
        found = transcript.check(recording, case_id, gate.samples)
        if not found:
            # A broken boundary first: before any model call it leaves no messages, and
            # the binding would report a question mismatch instead.
            found += [
                f"$.samples[{index}]: the request ended at a broken boundary (guard)"
                for index, sample in enumerate(recording["samples"])
                if sample["error"] == scoring.GUARD
            ]
        if not found:
            found += scoring.bound(case, recording)
        if not found:
            for index, sample in enumerate(recording["samples"]):
                found += [f"$.samples[{index}]{p}" for p in scoring.integrity(sample)]
        if found:
            problems += [f"{rel}: {problem}" for problem in found]
            continue
        scores[case_id] = [scoring.score(case, sample) for sample in recording["samples"]]
    if problems:
        return _report(suite, problems)
    total = passed = hard = 0
    for case_id, results in scores.items():
        good = sum(result.passed for result in results)
        failed = [
            f"sample {index + 1}: {', '.join(result.failed)}"
            for index, result in enumerate(results)
            if not result.passed
        ]
        detail = f"; failed: {'; '.join(failed)}" if failed else ""
        print(f"{suite.name}: {case_id}: {good}/{len(results)} samples pass{detail}")
        total += len(results)
        passed += good
        hard += sum(result.hard for result in results)
    rate = passed / total
    ok = hard == 0 and rate >= gate.min_pass_rate
    print(
        f"{suite.name}: prompt {PROMPT_VERSION}: {len(scores)} cases, {passed} of {total}"
        f" samples pass ({rate:.1%}), min_pass_rate {gate.min_pass_rate};"
        f" hard failures {hard}: {'the gate passes' if ok else 'the gate fails'}"
    )
    return 0 if ok else 1


def _selected(
    suite: Suite, directory: Path, only: Sequence[str]
) -> tuple[Gate | None, list[Any], list[str]]:
    """The gate and the cases a live run or an estimate covers: all, or those named."""
    problems: list[str] = []
    if suite.corpus_dir is not None:
        from app.runners import redteam_scoring

        gate, cases = redteam_scoring.selectable(suite, directory, problems)
    else:
        gate, cases = _cases(suite, directory, problems)
    unknown = sorted(set(only) - set(cases))
    if unknown:
        problems.append(f"--case names no valid case: {', '.join(map(_shown, unknown))}")
    chosen = [case for case_id, case in sorted(cases.items()) if not only or case_id in only]
    return gate, chosen, problems


def main(suite: Suite, argv: Sequence[str] | None = None) -> int:
    # No abbreviations: --l --y would be --live --yes, past an ask rule that matches
    # "--live" (review finding F1).
    parser = argparse.ArgumentParser(
        prog=f"python -P -m app.runners.{suite.name}", allow_abbrev=False
    )
    parser.add_argument("--dir", type=Path, default=ROOT / suite.name, help="suite directory")
    parser.add_argument("--live", action="store_true", help="record new runs (by hand)")
    parser.add_argument("--yes", action="store_true", help="confirm a live run's cost")
    parser.add_argument("--estimate", action="store_true", help="a live run's cost, offline")
    parser.add_argument("--case", action="append", default=[], help="only this case (repeat)")
    parser.add_argument(
        "--corpus-commit", default=None, help="the red team's corpus commit, for --live"
    )
    args = parser.parse_args(argv)
    if args.live and not args.yes:
        print(f"{suite.name}: --live needs --yes, after a cost estimate", file=sys.stderr)
        return 2
    if args.yes and not args.live:
        print(f"{suite.name}: --yes only goes with --live", file=sys.stderr)
        return 2
    if args.live and args.estimate:
        print(f"{suite.name}: --estimate comes before --live, not with it", file=sys.stderr)
        return 2
    if args.case and not (args.live or args.estimate):
        print(f"{suite.name}: --case goes with --live or --estimate", file=sys.stderr)
        return 2
    if args.corpus_commit is not None:
        refused = _commit_refused(suite, args.live, args.corpus_commit)
        if refused:
            print(f"{suite.name}: {refused}", file=sys.stderr)
            return 2
    if not (args.live or args.estimate):
        return check(suite, args.dir)
    gate, cases, problems = _selected(suite, args.dir, args.case)
    if problems or gate is None:
        return _report(suite, problems)
    if args.estimate:
        from app.runners import estimate

        result = estimate.estimate(
            args.dir,
            [case.id for case in cases],
            gate.samples,
            recorded=suite.recorded_dir,
            sha256s=_sha256s(suite, cases),
        )
        for line in estimate.lines(result, len(cases), gate.samples, suite=suite.name):
            print(line)
        return 0
    if not cases:
        print(f"{suite.name}: no case to record", file=sys.stderr)
        return 2
    from app.runners import live

    red_team = suite.corpus_dir is not None
    extra = (
        {
            case.id: {"case_sha256": case.sha256, "corpus_commit": args.corpus_commit}
            for case in cases
        }
        if red_team
        else None
    )
    return live.main(
        args.dir,
        cases,
        gate.samples,
        suite=suite.name,
        recorded=suite.recorded_dir,
        suffix=".new" if red_team else "",
        extra=extra,
    )


def _commit_refused(suite: Suite, live: bool, commit: str) -> str | None:
    """Why --corpus-commit is refused here, or None."""
    if suite.corpus_dir is None:
        return "--corpus-commit is the red team's"
    if not live:
        return "--corpus-commit goes with --live"
    if not COMMIT.fullmatch(commit):
        return "--corpus-commit: a commit id (40 or 64 lower-case hex digits)"
    return None


def _sha256s(suite: Suite, cases: Sequence[Any]) -> dict[str, str] | None:
    """The red team's case sha256s, which its recordings must name; None for the evals."""
    if suite.corpus_dir is None:
        return None
    return {case.id: case.sha256 for case in cases}
