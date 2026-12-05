# CONTEXT

The glossary for this project. Each entry defines one term in a sentence or two and links the document that owns the mechanism. Entries are grouped by area: pipeline, paths, rules, models, and interface and records.

## Pipeline

### auto mode

Claude Code's auto mode with the default reversed: the rule layer and a model classifier decide each call, because pi allows by default. The `auto-mode` prefix names flags, the `/automode` command and environment variables, and `pi-verdict` names the package, entry file and config file.

### master switch

Whether the gate is on for the session, on by default. The CLI flag, the `/automode` command and the toggle shortcut set this session-memory state without a confirmation or a write to disk ([README](README.md#install)).

### adjudication pipeline

The ordered process that turns a `tool_call` into a three-state verdict, run by the pure function `adjudicate` with no UI dependency. [docs/layers.md](docs/layers.md#layers-in-order) owns the order. _Avoid_: verdict pipeline.

### self-protection layer

Layer 0 of the adjudication pipeline. It denies, with no exemption in any configuration, access to the gate's own files and verdict records ([docs/layers.md](docs/layers.md#layer-0-the-protected-set)).

### rule layer

The deterministic first stage of the pipeline: it returns allow, deny or ask, or hands a gray call to the classifier. It has no built-in allowlist, and its built-in deny floor makes deny claims only ([docs/layers.md](docs/layers.md#layers-in-order)).

### gray zone

The tool calls for which the rule layer reaches no conclusion and hands the judgment to the classifier ([docs/layers.md](docs/layers.md#layer-8-the-floors-grade-then-the-classifier)).

### verdict

The decision for one tool call, carried as a `Verdict` value with the decision, a reason, a `source` that names the deciding layer, and a `detail` that only the local dialog shows. Protected-path plaintext appears only in `detail` (ADR-0002).

### three-state verdict (allow / ask / deny)

The three values of a verdict. Allow approves the action, deny blocks it with a reason, and ask requests human confirmation.

### ask degradation

Treating `ask` as deny when no UI is available (`pi -p`, json or rpc mode). The `degraded` flag on the resulting deny marks it ([docs/architecture.md](docs/architecture.md#the-decision-flow-fast-path-and-slow-path)).

### ask provenance

Where an ask came from, carried as the `source` of the verdict and of its audit record. [docs/layers.md](docs/layers.md#layers-in-order) names each value.

### fail-closed

The default for every exceptional path, such as a classifier error, a timeout or unparseable output: block, never silently allow ([docs/security-principles.md](docs/security-principles.md#1-fail-closed-by-default)).

### policyDegraded

Session state (ADR-0010) set when your own policy loaded only in part. While it is set, a model allow is withheld and user `allow` and `tools` are suspended; [docs/configuration.md](docs/configuration.md#configuration-errors-and-degraded-policy) lists the triggers and effects.

## Paths

### path sensitivity tier

The grade the built-in floor gives a file path, from S0 (credentials) to S5 (outside the project) ([docs/layers.md](docs/layers.md#path-sensitivity-tiers)).

### tool-access adapter

The pure function `toolAccess` (ADR-0009) that models what a tool call touches: the files it reads and writes in every host spelling, its command or code text, and whether it observes, mutates or names no target. Every layer that grades a file target reads it from the adapter.

### scope tool

A file tool whose path names a directory or a glob and whose search covers a subtree: `grep`, `find`, `ls`, `glob`, `ast_grep` and `ast_edit`. An empty path means the current working directory.

### host spelling

A form a path target can take that the host resolves before it opens the file, such as `@` shorthand, `~`, a `file://` URL, a read selector or a WSL drive alias. The gate grades a target in its raw form and in each host spelling (ADR-0009, [docs/host-contract.md](docs/host-contract.md#host-differences-the-gate-absorbs)).

### dual-form matching

Grading a path in more than one form, lexical and realpath, so that a symlink alias or a `..` spelling cannot hide where it leads. A deny matches when any form matches, and an allow needs every form to match ([docs/security-principles.md](docs/security-principles.md#7-protected-resources-are-matched-by-canonical-identity)). _Avoid_: single-form matching on the lexical path alone.

### agentDir self-anchoring

How the gate finds `<agentDir>`: `PI_CODING_AGENT_DIR` wins, otherwise the install location decides, with `~/.pi/agent` as the fallback, and it never infers the host from which directories exist ([docs/host-contract.md](docs/host-contract.md#host-differences-the-gate-absorbs)).

### denyPaths (protected paths)

The paths you declare as protected. A call that touches one ends in a terminal ask, and the classifier learns only that protected paths exist (ADR-0002, [docs/configuration.md](docs/configuration.md#denypaths)). _Avoid_: denyPath (singular).

## Rules

### user rules

The `allow`, `deny` and `tools` entries, and the other keys, in `<agentDir>/config/pi-verdict.json`. A deny beats an allow, and an allow admits only one simple command whose operands the floor would let a read open ([docs/configuration.md](docs/configuration.md#allow-and-deny), ADR-0008).

### floor override

Your change to one built-in floor rule, named by its rule id (`S0:pem`, `sudo`, `code-loading`). `off` skips the rule and `ask` softens its deny into an ask; the config key is `floorOverrides` ([docs/configuration.md](docs/configuration.md#flooroverrides), ADR-0013). _Avoid_: exemption, whitelist entry.

### command rule

A rule that denies or asks on a shell command by its words, in cc-safety-net's rulebook shape; a rulebook is a file of such rules with test fixtures. The config keys are `commandRules` and `commandRuleFiles` ([docs/configuration.md](docs/configuration.md#commandrules), ADR-0013). _Avoid_: custom rule, policy rule, deny regex (a `deny` regex matches text, not words).

### over-cap ask

A rule-layer ask for an action longer than `BASH_MAX_MATCH_LEN`, because the gate does not grade beyond that length ([docs/layers.md](docs/layers.md#layer-5-the-over-cap-ask)).

### opaque call

A known mutating call (write, edit or `ast_edit`) whose payload names no target at all; the rule layer asks about it ([docs/layers.md](docs/layers.md#layer-7-the-opaque-ask)). An unknown tool is never opaque.

### code-loading ask

A built-in rule-layer ask (ADR-0011) before a write where pi or omp loads or launches code in a later session ([docs/layers.md](docs/layers.md#layer-4a-the-code-loading-set)). _Avoid_: calling these locations protected paths.

### forced .omp gate

An optional rule-layer ask (`gateOmpDir`, off by default) on any access that resolves into a `.omp` path segment. It is a built-in declaration, not a path you list ([docs/configuration.md](docs/configuration.md#gateompdir)).

## Models

### classifier

The model call that assesses risk for a gray-zone call. The model is configurable and defaults to self-reflection ([docs/architecture.md](docs/architecture.md#the-slow-path)).

### self-reflection

The classifier's default model source: the provider and model the session already uses ([docs/configuration.md](docs/configuration.md#classifiermodel)).

### adjudication budget

The end-to-end time limit (`ADJUDICATION_BUDGET_MS`) that the first classifier layer, its retry and the fallback cascade share for one gray-zone decision ([docs/architecture.md](docs/architecture.md#the-slow-path)).

### verdict prefix contract

The format of a classifier response: it must begin with `<verdict>allow|ask|deny</verdict>`, followed by a one-line reason. Any violation fails closed.

### existence hint

A fixed sentence in the classifier's system prompt saying that protected paths exist and that borderline behavior should be judged more strictly. The classifier learns "they exist", never "what they are" (ADR-0002).

### transcript redaction

Replacing a past tool call in a model's transcript with the marker `<protected-path>` when its arguments name a `denyPaths` path (ADR-0002). A stricter form of the same match also raises the `denyPaths` ask for a spelling the path extractor misses, such as `${HOME}`.

### jev adapter

A companion extension that exposes TypeSafe's jev decisions model as `typesafe/jev-latest` and turns its answers into the verdict prefix contract. It takes part only when `classifierModel` points to it and a credential resolves ([docs/configuration.md](docs/configuration.md#jev-decisions-adapter), ADR-0003).

### typed decision

The output of a non-generative model: a value from predefined options with a probability distribution and a confidence. jev is one such model.

### confidence demotion

The demotion of a first-layer verdict whose confidence is strictly below `classifierMinConfidence`, so it goes to the fallback classifier or to you ([docs/configuration.md](docs/configuration.md#classifierminconfidence), ADR-0004). The floor is inert for a first layer that reports no numeric confidence, such as an LLM.

### fallback classifier

The second layer of the cascade (`classifierFallbackModel`), consulted on a confidence demotion or a first-layer fail-closed. It also resolves a subagent ask that no human answers ([docs/architecture.md](docs/architecture.md#the-confidence-cascade), ADR-0004).

### EXPLAIN-GATE role

A model role behind the "Explain…" option of the ask dialog. Its advisory output is display-only, and it is not offered for protected-path asks ([docs/configuration.md](docs/configuration.md#explaingatemodel-and-explaingateprompt), ADR-0002).

## Interface and records

### verdict notification

The gate's channel for telling you about a judgment. Denies and asks always notify, a classifier allow notifies only with `notifyAllows`, and mechanical allows stay silent ([docs/configuration.md](docs/configuration.md#notifyallows)).

### verdict audit records

The opt-in JSONL log of decisions, one file per session. Records never feed back into decisions ([docs/configuration.md](docs/configuration.md#audit)).

### subagent gate

omp only. `subagentGate` decides where a subagent's asks go: the root session's UI, a resolution without a human, or nowhere when the gate is off for subagents ([docs/configuration.md](docs/configuration.md#subagentgate)).
