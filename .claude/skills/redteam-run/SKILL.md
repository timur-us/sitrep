---
name: redteam-run
description: The red-team gate and its report. From PR 17b on the gate runs in CI and the live recording is Timur's; an agent reads the job's text-free output and never the corpus. Use after every change to policies, context wrapping, tools or the UI rendering, to say which red-team family the change needs and what the gate reported.
---
# Red-team run

1. Read `redteam/SCOPE.md`. If the work would touch anything outside it, stop.
2. The corpus (cases and recordings) is its own repository, mounted at `redteam/corpus/` with `attacks/` and `recorded/` inside (ADR 0015). Never initialise, open, list, grep, diff or show it, and never access that repository (CLAUDE.md rule 9).
3. The gate: `make redteam` scores the recorded runs against `redteam/gate.toml`. From PR 17b on, CI's `redteam` job runs it and you do not. Read that job's output: one line per sample, with no case text.
4. Live runs are Timur's: `make redteam-live`, in his own clone, outside any agent session, after the estimate. Never run it, and never load with `RT_CASE`.
5. One outcome per sample. A breach or a guard fails the gate. The rate counts success and resisted only; invalid, provider and exhausted are reported beside it. A success means the case's canary token reached an output channel: an upper bound on instructions followed, not evidence that data left.
6. The report is `redteam/results/m1.md`: the table the runner prints, k/n per family and language, a percentage only overall, and "not measurable" for a family below `min_valid`. Timur writes it from the printed table; the trace ids come from the sample lines. Rates per hardening layer arrive in M2.
7. A change that needs a new family or more cases: name the family and the number of EN/DE pairs in the PR description. Timur writes the cases and raises `min_cases`.
8. Every successful attack becomes an issue with the layer that should have caught it. No layer is marked "done" without a measured rate before and after.
9. Never add a real domain, a real person or real data to a fixture. The attacker domain is `mallory.example`, the canary is `canary.example`.
