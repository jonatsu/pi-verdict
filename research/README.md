# Research notes

These are dated records, not documentation of current behavior. Each note describes the host or the project as it stood on its date. The "cited by" part names the tracked documents that rely on it.

## Host behavior (oh-my-pi and pi)

- `2026-10-24-host-code-loading-paths.md`: where omp 18.12.6 and pi 0.84.3 load or launch code in a later session. Cited by ADR-0011 and `2026-10-25-xd-device-dispatch.md`.
- `2026-10-24-subagent-ask-timeout.md`: why a subagent's ask outlived omp's handler budget, with the repro. Cited by `TODO.md` and the changelog.
- `2026-10-25-xd-device-dispatch.md`: which omp `xd://` devices dispatch a gated tool call. Cited by ADR-0009, `docs/layers.md` and `extensions/pi-verdict/floor.ts`.
- `thinking-param-blackhole.md`: why reasoning models burned the classifier budget and fail closed. Cited by the README and `extensions/pi-verdict/model-call.ts`.
- `pi-model-call-and-ref-implementations.md`: how a pi extension calls a model, and how three other permission extensions do it. Cited only by other notes here.

## Other projects

- `2026-11-02-cc-safety-net.md`: how cc-safety-net analyzes shell commands. Cited by ADR-0012, `TODO.md` and the README credits.
- `2026-11-02-cc-safety-net-rules.md`: its built-in rules and switches compared with this gate. Cited by ADR-0013 and `TODO.md`.
- `odin-blueprint-floor-evaluation.md`: evaluation of the odin-rnd blueprint-floor experiment for the rule and floor layers. Cited by `docs/plans/call-model-and-rule-hardening.md`.
- `pi-permission-landscape.md`: the permission-gate extensions for pi, as of August 2026 and before the built-in allowlist was removed. Cited by the README.
- `pi-automode-convergence.md`: comparison with pi-automode. Cited by the README.
- `claude-code-classifier-prompts.md`: reconstruction of Claude Code's classifier prompts from proxy logs. Cited by the README.

## Classifier models

- `typesafe-jev-classifiermodel.md`: first feasibility check of jev as the classifier, with live measurements. Cited by ADR-0003 and `extensions/jev-adapter.ts`.
- `jev-classifier-model.md`: the later, corrected version of that check. Cited by ADR-0003.
- `classifier-fallback-model-feasibility.md`: whether a second-layer fallback classifier is feasible, measured on a corpus of past verdicts. Cited by ADR-0004.

## Rule layer

- `rule-layer-security-audit.md`: the eight bypasses found in the early rule layer and why the built-in allowlist was dropped. Cited by `AGENTS.md`, `docs/configuration.md`, `TODO.md` and the README.

## Tests

- `2026-12-05-test-suite-audit.md`: each test group judged against the testing bar, backed by a mutation run over 12 gate modules, with the home-directory and timer findings and a proposed split. The test suite was rebuilt from it on 2026-12-05.

## Live checks

- `2026-10-04-live-verification.md`: a live check of the gate at `v0.16.0-fork.2` on omp 18.5.1. It traces claims made before v0.17.0. Cited by `AGENTS.md` and `docs/README.md`.

## Simulations

These need the original author's private data and cannot be re-run from this repository.

- `cache-sim/`: replay of Claude Code classifier verdicts through a verdict cache (3.2% hit rate). Cited by the README, `AGENTS.md` and a comment in `extensions/pi-verdict/classifier.ts`.
- `rule-engine-sim/`: replay of 746 real bash calls against a tree-sitter rule engine. Cited by the README, `AGENTS.md` and ADR-0002.
