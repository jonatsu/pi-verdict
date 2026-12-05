# CONTEXT

The domain glossary for this project. It contains only term definitions. Behavior is in [docs/layers.md](docs/layers.md) and [docs/configuration.md](docs/configuration.md), and decisions are in [docs/adr/](docs/adr/README.md).

## Terms

### Auto Mode

The permission mode pi-verdict implements. A human does not approve each tool call one at a time, and Pi's default of allowing everything does not apply either: the rule layer and a model classifier decide. It follows Claude Code's Auto Mode with the default reversed. Claude Code prompts by default and its classifier auto-approves; Pi allows by default and this gate blocks. The product name pi-verdict names the package, the entry file and the configuration file. The `auto-mode` prefix names runtime interfaces: flags, the `/automode` command and environment variables.

### master switch

Whether the gate is on for the session, on by default. It is session-memory state: setting it asks for no confirmation and writes nothing back to disk. The CLI flag, the `/automode` command and the toggle shortcut set the same state and differ only in feedback; the footer always shows it.

### adjudication pipeline

The ordered process that turns a `tool_call` into a three-state verdict: self-protection, then the rule layer, then the classifier for the gray zone, then the withholding of a model allow while the policy is degraded. [docs/layers.md](docs/layers.md) owns the order of every step. It runs in `adjudicate`, a pure function with no UI dependency; presentation is separate. _Avoid_: verdict pipeline.

### self-protection layer

Layer 0 of the adjudication pipeline. It denies, with no exemption in any configuration, access to the gate's own files and verdict records.

### verdict

The decision for one tool call: allow, deny or ask. It is carried as a `Verdict` value with the verdict, a reason, a `source` that names the deciding layer, and a `detail` that only the local dialog shows. Protected-path plaintext appears only in `detail` (ADR-0002). The `degraded` flag marks an ask that became a deny because no UI was available.

### verdict notification

The gate's channel for telling you about a judgment. Denies and asks always notify, a classifier allow notifies only with `notifyAllows`, and mechanical allows stay silent. Notifications communicate judgments; the audit log records the details.

### verdict audit records

The opt-in JSONL log of decisions, one file per session. A gray-zone verdict or a rule-layer ask gets a full record, and a rule-layer allow or deny gets a compact record (`kind: "rule"`, with the deciding rule id and no input, path or reason). Records never feed back into decisions. Fields and settings are under `audit` in [docs/configuration.md](docs/configuration.md).

### rule layer

The deterministic first stage of the pipeline. It returns allow, deny or ask, or hands a gray call to the classifier. It has three parts: the built-in deny floor, your user rules and your command rules. The floor only makes deny claims, so its false positives err on the safe side, and the built-in layer has no allowlist.

### path sensitivity tier

The grade the built-in floor gives a file path, from S0 (credentials) to S5 (outside the project). The tiers are defined in [docs/layers.md](docs/layers.md#path-sensitivity-tiers).

### tool-access adapter

The pure function `toolAccess` (ADR-0009) that models what a tool call touches: the files it reads and writes in every host spelling, the command or code text it carries, whether it observes or mutates, and whether it names no target. Every layer that grades a file target reads it from the adapter.

### scope tool

A file tool whose path names a directory or a glob and whose search covers a subtree: `grep`, `find`, `ls`, `glob`, `ast_grep` and `ast_edit`. An empty path means the current working directory.

### host spelling

A form a path target can take that the host resolves before it opens the file, such as `@` shorthand, `~`, a `file://` URL, a read selector or a WSL drive alias. The gate grades a target in its raw form and in each host spelling (ADR-0009).

### over-cap ask

A rule-layer ask for an action longer than `BASH_MAX_MATCH_LEN`, because the gate does not grade beyond that length. It runs before user allow, so no rule can allow an unread tail.

### opaque call

A known mutating call (write, edit or `ast_edit`) whose payload names no target at all. The rule layer asks about it. An unknown tool is never opaque.

### dual-form matching

Grading a path in more than one form so that a symlink alias or a `..` spelling cannot hide where the path leads. The base tier is the lexical absolute path plus its realpath when the path resolves. The ancestor-rebuild tier adds, for a target that does not exist yet, the real path rebuilt step by step from its nearest existing ancestor. The kernel-true tier adds the spelling the kernel would open, with symlinks resolved as the path descends and `..` applied to the already-resolved parent; a loop or unreadable link is unresolved, and a write then fails closed. The path-sensitivity floor and self-protection use the ancestor-rebuild and kernel-true tiers. `denyPaths` and user-rule path targets use the base tier, plus the kernel-true tier for `..` spellings, and never the ancestor rebuild; a test pins that (ADR-0002). A deny matches when any form matches; an allow needs every form to match. _Avoid_: single-form matching on the lexical path alone.

### user rules

The `allow`, `deny` and `tools` entries, and the other keys, in `<agentDir>/config/pi-verdict.json`. A deny beats an allow. An allow admits only one simple command whose operands the floor would let a read open (ADR-0008). `builtinDenyFloor: false` turns off the built-in protections, never self-protection.

### floor override

Your change to one built-in floor rule, named by its rule id (`S0:pem`, `sudo`, `code-loading`). `off` skips the rule, and `ask` turns its deny into a softened ask raised before user allow. A scope of directories limits the entry. Config key `floorOverrides` (ADR-0013). _Avoid_: exemption, whitelist entry.

### command rule

A rule that denies or asks on a shell command by its words: the command name, the subcommand words after it and the argument words that trigger it, in cc-safety-net's rulebook shape. A rulebook is a file of such rules with test fixtures. Config keys `commandRules` and `commandRuleFiles` (ADR-0013). _Avoid_: custom rule, policy rule, deny regex (a `deny` regex matches text, not words).

### agentDir self-anchoring

How the gate finds `<agentDir>`. `PI_CODING_AGENT_DIR` wins. Otherwise the gate derives the directory from where the extension is installed (`~/.pi/agent` for pi, `~/.omp/agent` for omp) and falls back to `~/.pi/agent`. It never infers the host from which directories exist.

### denyPaths (protected paths)

The paths you declare as protected. A tool call that touches one ends in a terminal ask, which becomes a deny when no UI is available. The gate matches paths locally and the classifier learns only that protected paths exist (ADR-0002). _Avoid_: denyPath (singular).

### existence hint

A fixed sentence in the classifier's system prompt saying that protected paths exist and that borderline behavior should be judged more strictly. The classifier learns "they exist", never "what they are".

### forced .omp gate

An optional rule-layer ask (`gateOmpDir`, off by default) on any access that resolves into a `.omp` path segment. It is a built-in declaration, not a path you list, and it leaves no existence hint.

### code-loading ask

A built-in rule-layer ask (ADR-0011) before a write where omp or pi loads or launches code in a later session. [docs/layers.md](docs/layers.md#layer-4a-the-code-loading-set) lists the locations. A read does not ask. `builtinDenyFloor: false` turns it off. _Avoid_: calling these locations protected paths.

### transcript redaction

Replacing a past tool call in a model's transcript with the marker `<protected-path>` when its arguments name a `denyPaths` path, so no protected-path plaintext reaches a model. A stricter form of the same match also raises the `denyPaths` ask for a spelling the path extractor misses, such as `${HOME}`.

### gray zone

The tool calls for which the rule layer reaches no conclusion and hands the judgment to the classifier.

### classifier

The model call that assesses risk for a gray-zone call. The model is configurable and defaults to self-reflection. Typed-decision backends such as jev connect through the same call interface.

### adjudication budget

The end-to-end time limit (`ADJUDICATION_BUDGET_MS`) for one gray-zone decision. The first classifier layer, its retry and the fallback cascade share it, and it sits below omp's default per-call handler timeout.

### self-reflection

The classifier's default model source: the provider and model the session already uses.

### EXPLAIN-GATE role

A model role behind the "Explain…" option of the ask dialog. It writes an advisory explanation of the held action for you. Its output is display-only and never reaches the agent, the verdict, the audit log or the classifier. It is not offered for protected-path asks (ADR-0002).

### jev adapter

A companion extension in the package. jev is TypeSafe's decisions model: it answers a multiple-choice question with a chosen value, a probability distribution and a confidence, and generates no text. The adapter exposes it as the model `typesafe/jev-latest` and turns its answers into the verdict prefix contract. It takes part only when `classifierModel` points to it and a credential resolves (ADR-0003).

### typed decision

The output of a non-generative model: a value from predefined options with a probability distribution and a confidence. jev is one such model.

### verdict prefix contract

The format of a classifier response: it must begin with `<verdict>allow|ask|deny</verdict>`, followed by a one-line reason. Any violation fails closed.

### three-state verdict (allow / ask / deny)

The three values of a verdict. Allow approves the action, deny blocks it with a reason, and ask requests human confirmation.

### ask degradation

Treating `ask` as deny when no UI is available (`pi -p`, json or rpc mode).

### ask provenance

Where an ask came from, carried as the `source` of the verdict and of its audit record. `protected-path` marks `denyPaths` and `gateOmpDir` asks, and any rule-layer ask that names no source. `rule` marks the other rule-layer asks: code-loading, softened floor, command rule, over-cap and opaque. `classifier` marks a model ask, and `degraded-policy` marks a model allow withheld under ADR-0010. Presentation, notifications and the audit log key on this source. [docs/layers.md](docs/layers.md) names each value.

### fail-closed

The default for every exceptional path, such as a classifier error, a timeout or unparseable output: block, never silently allow.

### policyDegraded

Session state (ADR-0010) set when your own policy loaded only in part. The triggers are a config file that cannot be parsed or loaded, a trusted project config that fails to parse or has the wrong shape, a skipped `deny` or `denyPaths` entry, and a skipped command rule or `commandRuleFiles` entry. While it is set, a model allow is withheld and user `allow` and `tools` are suspended, so a partly loaded policy is never more permissive than a healthy one. [docs/configuration.md](docs/configuration.md#configuration-errors-and-degraded-policy) lists the triggers and the effects.

### confidence demotion

The demotion of a first-layer verdict whose confidence is strictly below `classifierMinConfidence`, the confidence floor (ADR-0004). A demoted verdict goes to the fallback classifier when one is configured, otherwise to you. The floor is inert for a first layer that reports no numeric confidence, such as an LLM.

### fallback classifier

The second layer of the cascade (`classifierFallbackModel`). It is consulted on a confidence demotion or a first-layer fail-closed, and it also resolves a subagent ask that no human answers. In `enforce` mode (the default) it re-adjudicates. In `shadow` mode it only records its opinion. A second-model allow never turns a demoted ask or deny into an allow; the result becomes a human ask (ADR-0004).

### subagent gate

omp only. A subagent session has no UI, so `subagentGate` decides where its asks go: `normal` (default) shows them on the root session's UI, `auto` resolves them without a human, and `off` skips the gate for subagents. Without a human, only an explicit allow from the second model permits an ask raised by the classifier, and every other ask is denied.
