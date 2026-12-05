# Architecture

How pi-verdict decides a tool call: where it sits in the host, the order its checks run in, and which modules own
which concern. The goals it serves are in [AGENTS.md](../AGENTS.md) ("Goals"). The exact layer contract the probe
asserts is in [layers.md](layers.md), and the reasons behind each layer are in
[security-principles.md](security-principles.md) and the [ADRs](adr/README.md). Keep this document current when a
change moves a box or an arrow below.

## Where the gate sits

The host (omp or pi) emits a `tool_call` event before it runs any tool. pi-verdict's handler answers with nothing
(run the tool) or with a block and a reason (the agent sees the reason as the tool's error). Everything the gate
decides happens inside that one handler call, and the host waits for it.

```mermaid
sequenceDiagram
  participant Agent as Agent (model)
  participant Host as Host (omp / pi)
  participant Handler as tool_call handler (tool-call.ts)
  participant Core as adjudicate (pure, no UI)
  participant Model as Classifier model
  participant User as User (dialog)
  Agent->>Host: tool call
  Host->>Handler: tool_call event
  Handler->>Core: adjudicate(state, call, env)
  opt gray zone only (slow path)
    Core->>Model: redacted transcript + action line
    Model-->>Core: <verdict>allow|ask|deny</verdict>
  end
  Core-->>Handler: Verdict
  opt verdict is ask
    Handler->>User: dialog (root UI)
    User-->>Handler: yes / no / no with explanation
    Note over Handler,User: rich dialog through ui.custom; plain confirm when it is unavailable or breaks
  end
  Handler-->>Host: undefined (run) or { block, reason }
  Host-->>Agent: tool result or block reason
```

The split between the handler and `adjudicate` is the main structural rule. `adjudicate` is pure decision code:
it gets everything host-specific through `AdjudicateEnv` (model lookup, completion, UI presence, host kind, the
session transcript), so tests and the probe drive it without a host. The host-facing modules own everything that
touches the user: the handler and the subagent bridge (`tool-call.ts`), presentation (`present.ts`), the footer
and the status widget, and the commands.

## The decision flow: fast path and slow path

Every call first goes through the rule layer, which is plain code: path grading, regexes over commands, set
lookups. When the rule layer decides, no model is called; that is the fast path. Only a call the rule layer
cannot decide, the gray zone, goes to the classifier model; that is the slow path.

```mermaid
flowchart TD
  Call[tool call] --> Rules["Rule layer<br/>classifyByRules (rules.ts)"]
  Rules -->|allow| Allow[allow, source rule]
  Rules -->|deny| Deny[deny, source rule]
  Rules -->|ask| RuleAsk["ask, source rule or protected-path<br/>never sent to a model (ADR-0002)"]
  Rules -->|gray| HasModel{classifier model<br/>configured?}
  HasModel -->|no| NoModel["fallback model if configured,<br/>else deny (fail-closed)"]
  HasModel -->|yes| Classifier["Classifier<br/>classifyWithModel (classifier.ts)"]
  Classifier --> Low{"failed, or confidence<br/>below the floor?"}
  Low -->|no| Degraded
  Low -->|yes| Cascade["Confidence cascade<br/>second model (ADR-0004)"]
  Cascade --> Degraded
  NoModel --> Degraded{policyDegraded?}
  Degraded -->|"yes: a model allow<br/>becomes an ask (ADR-0010)"| Settle
  Degraded -->|no| Settle["settle (adjudicate.ts)"]
  Settle --> UI{interactive UI?}
  UI -->|yes| Present[ask stays an ask]
  UI -->|no| Headless["ask becomes deny,<br/>marked degraded"]

  subgraph fast [fast path: code only]
    Rules
    Allow
    Deny
    RuleAsk
  end
  subgraph slow [slow path: model judgement]
    HasModel
    NoModel
    Classifier
    Low
    Cascade
  end
```

The cutoff between the two paths is soundness. The rule layer may allow a call only when code can show the call
is harmless, and it may deny or ask only on a pattern it can match reliably. Today the fast path allows a file
read the path floor grades safe, a write inside the project, a user `allow` rule or `tools` entry, and an omp
`xd://` device call; it allows no bash command on its own (no built-in command allowlist), so every command that
the floor does not deny and no user rule covers takes the slow path. A user `allow` rule admits a command only
when the rule layer can grade every operand as a safe read. [TODO.md](../TODO.md) tracks a read-only command fast
path that builds on that operand grading.

Every exit fails closed. A missing model, a timeout, an unparseable model reply or a failed config load ends in
deny or ask, never allow. One deadline (`ADJUDICATION_BUDGET_MS`) covers the whole slow path, inside which
each classifier attempt has its own cap (`CLASSIFIER_TIMEOUT_MS`) and time is held back for the second
model when one is configured (`FALLBACK_TIMEOUT_MS`).

## The rule layer

`adjudicate` first works out the command cwd, the directory the call runs in (`resolveCommandCwd`): the session
cwd, or the `cwd` argument of omp's `bash`. It is `RuleContext.commandCwd`, so every step resolves the call's
relative paths from it, while `RuleContext.sessionCwd` stays the project a git allow must not leave. A `cwd` the
gate cannot resolve withholds the allow steps. `classifyByRules` reads the call once into a `RuleCall`
(`readCall`), then runs a chain of steps. Each step returns a result or `null` for "not mine", and the first
result wins. The order encodes "deny beats allow": every
deny-side step runs before any allow step. The numbers match the layer table in [layers.md](layers.md). Layer 8
there is the fall-through: a call no step decided takes the floor's grade from step 1, and a gray grade goes to the
classifier.

```mermaid
flowchart TD
  Read["readCall: toolAccess(tool, input)<br/>targets, direction, glob / opaque / internal-URL flags,<br/>matching command rules"] --> Self
  Self["0 Self-protection (ADR-0005)<br/>hard deny, no config exempts it"] -->|deny| D0[deny]
  Self -->|null| Floor
  Floor["1 Built-in floor: gradeBase<br/>bash danger rules, path sensitivity S0-S5"] -->|deny| D1[deny]
  Floor -->|"any other grade,<br/>kept for layer 8"| UDeny
  subgraph denyside [deny-side steps: each can only narrow]
    UDeny["2 User deny regexes,<br/>then deny command rules (ADR-0013)"] --> Omp["3 Forced .omp gate"]
    Omp --> DP["4 denyPaths ask,<br/>then the strict redactor's ask"]
    DP --> Code["4a Code-loading ask (ADR-0011)"]
    Code --> Soft["4a (end) Softened floor ask (floorOverrides)"]
    Soft --> CRAsk["4b Ask command rules (ADR-0013)"]
    CRAsk --> Cap["5 Over-cap ask"]
  end
  subgraph allowside [allow steps: only for a call the rules can read in full]
    UAllow["6 User allow regexes<br/>(one simple command, operands graded,<br/>ADR-0008), then the tools exemption"]
  end
  Cap --> UAllow
  UAllow --> Opaque["7 Opaque ask<br/>(mutating call with no target)"]
  Opaque --> Grade["8 fall-through: the floor's grade from step 1,<br/>allow, or gray for the classifier"]
```

The allow steps may admit a call only when no target is a glob, an internal URL, a relocatable read or opaque, and
the user's policy loaded in full. The floor's allow is also turned gray for those same target shapes
(`withholdFloorAllow`), so a call the rules cannot read as a literal path reaches the classifier instead of a
silent allow.

A user `allow` regex admits a bash or powershell command only after two checks that run once the regex matches.
`allowAdmits` (`allow-guard.ts`) checks the shape, and `allowOperandsAdmit` (`allow-operands.ts`) checks what the operands
touch. `git-reach.ts` adds the checks that keep an allowed `git` call inside the project. A refusal only sends the
call on to the classifier. [layers.md](layers.md#layer-6-allow-admission) states what admission requires, and
[ADR-0008](adr/0008-simple-command-allow.md) and its amendments hold the option and operand lists.

omp runs a session's bash calls in one persistent shell, so the shell state is session state.
`SessionState.shellStates` (a `ShellStateLedger` from `shell-state.ts`) keeps, per host session id, flags for the
constructs the session's commands ran: a `PATH`, loader or `PS4` variable, a function, an alias or a sourced file
voids every command, `HOME` and `IFS` void home-relative operands, a `GIT_*` variable or a `git config` write
voids `git`. `adjudicate` records each call's command before its first await, and `handleToolCall` records an
ungated call too. The first call of a session reads in its past entries once (`getEntries`, else `getBranch`);
when neither is readable, every allow is voided. A command is read once through `shellWords`, and an
assignment prefix voids only its own call.

### Known structural weakness

`readCall` reads the targets once, but it is not the only reader. Several steps read the raw input again in their
own way: self-protection, the `denyPaths` and `.omp` matchers, the strict redactor, the code-loading matcher and
the over-cap check each tokenize paths or command text themselves. Every such re-reading can disagree with the
others about what the call touches, and review rounds have repeatedly found path spellings that one step reads
and another misses. Host path spellings already go through one function (`hostPathForms`, ADR-0009), which closed
the largest class. A single shared reading of each call, tracked in [TODO.md](../TODO.md), would close the rest.

## The slow path

The classifier sees a condensed, redacted transcript: the last few genuine user messages and tool calls, then the
action under review as the last line. Every model payload passes the wide redactor first, so a user-declared
protected path reaches a model only as a marker (ADR-0002). The model must answer with a
`<verdict>allow|ask|deny</verdict>` prefix; anything else fails closed.

The confidence cascade (ADR-0004) runs when the first model fails or, with the jev backend, reports a confidence
below `classifierMinConfidence`. A second model (`classifierFallbackModel`) then rules, in `enforce` mode, or is
only recorded, in `shadow` mode. It may never relax a demoted deny or ask straight to an allow: that case asks the
human.

## Presentation and the subagent bridge

`settle` turns the ruling into a `Verdict` (`allow | deny | ask`, with the deciding layer as `source`). After
adjudication the handler (`handleToolCall` in `tool-call.ts`) reads the call into a `PresentedCall`: the action
line, the form a notification may show, the UI the call's notifications and dialogs go to, the subagent label, and
the session redactor. That redactor is rebuilt after adjudication and kept wider than the one adjudication used, so
a `denyPaths` entry a `/verdict` edit added during the call is still redacted; Explain widens it again when the user
asks. `presentVerdict` (`present.ts`) is the single place that turns a verdict into user-visible text: a block
reason for the agent, a notification, or a dialog. The degraded-policy texts of those surfaces sit together in
`POLICY_DEGRADED` (`state.ts`).

An ask's audit record is appended exactly once, after the answer: with the user's answer, with the subagent
resolution, or without an answer when the presentation throws.

```mermaid
flowchart TD
  V[Verdict] --> Kind{verdict}
  Kind -->|allow| Run[run the tool]
  Kind -->|deny| Block[block with reason, notify]
  Kind -->|ask| Who{whose call?}
  Who -->|"root session: handleRootCall"| Dialog["dialog on its own UI<br/>Yes / No / No with explanation / Explain<br/>(plain confirm when the dialog fails)"]
  Who -->|"subagent (omp): handleSubagentAsk"| Gate{subagentGate}
  Gate -->|off| Run
  Gate -->|auto, or no root UI| Second["finishWithoutHuman → resolveAskWithoutHuman:<br/>second model, only an explicit allow runs"]
  Gate -->|"normal: askOnRootUi"| RootDialog["dialog on the root UI, closed before<br/>omp's handler budget ends"]
  RootDialog -->|answered| Answer[user's answer]
  RootDialog -->|"timed out (ask window)"| Second
  RootDialog -->|host budget nearly over| Expired[block: subagent-expired]
  RootDialog -->|subagent run cancelled| Cancelled[block: subagent-cancelled]
  Dialog --> Answer
```

### The ask dialog

`ui/dialog.ts` (`confirmAsk`) runs one ask. It opens the rich dialog through `ui.custom`, and the dialog is a plain
object with `render(width)`, `handleInput(data)` and `invalidate()`, which pi's `Component` and omp 19's
`ExtensionRows` both accept, so no module imports a host UI package (`docs/host-contract.md`). Each concern has a module
of its own under `ui/`:

```mermaid
flowchart LR
  Confirm["dialog.ts<br/>confirmAsk: queue, fallback chain, follow-up prompts"] --> Component["dialog-component.ts<br/>state: selection, clicks, error guard"]
  Component --> View["dialog-view.ts<br/>rows from spec and selection"]
  Component --> Keys["dialog-keys.ts<br/>host keybindings, fixed keys, hints"]
  Component --> Mouse["dialog-mouse.ts<br/>pi click mapping"]
  View --> Code["code-view.ts<br/>fenced code, size caps"]
  View --> Jev["jev-bar.ts<br/>probability and confidence bars"]
  View --> Wrap["text-wrap.ts<br/>wrap plain text, then style"]
  View --> Safe["display-safe.ts<br/>control and bidi escapes"]
  Code --> Safe
```

The dialog wraps plain text before it styles it, so a row never carries a split style code and never exceeds the
width. Every string that is not a fixed label goes through `displaySafe` first. The fallback chain fails closed: when
the host has no `ui.custom`, runs no component (RPC mode) or rejects, or when drawing or input handling throws, the
ask goes to the host's `ui.confirm`, and a failure that is not the host's own mode warns once with the error class
only. When there is no `ui.confirm` either, the ask is denied. An aborted signal closes a shown dialog through its
`done` callback.

A subagent has no UI of its own, so its asks go to the root session's UI. `ui/root-ui.ts` holds that UI and the
dialog queue at module level, the one place shared by every session in the process: the host builds one extension
instance per session, so everything else lives on that instance's `GateRuntime`. omp stops a subagent's handler
after `extensionHandlers.toolCallTimeoutMs` and does not pause that clock for a dialog on another UI, so the gate
reads the enforced value and closes the dialog first (`docs/host-contract.md`, `subagentAskWindow`). An ask that
ends without a human answer denies unless the second model explicitly allows it in enforce mode.

## Module map

Each arrow points from a group to a group that imports it, and an arrow stands for the import chain through the
groups between them. No module imports `index.ts`, which registers the flags, wires each host hook to the module
that owns it and re-exports the public names. Leaves at the bottom:

```mermaid
flowchart BT
  subgraph knowledge [path, command and policy knowledge]
    shellscan[shell-scan: the single-pass shell tokenizer]
    shellwords[shell-words: command segments, git and sh -c invocations]
    shell[shell: danger rules]
    pycells[py-cells: the shell lines of a Python eval cell]
    paths[paths: canonical forms, containment]
    agentdir[agent-dir: install anchor, paths of the gate's own files]
    untyped[untyped: error message, plain-object check, JSON-object reading]
    cleantext[clean-text: zero-width and private-key cleaning, line-break escaping, length cap]
    globmatch[glob-match: one-segment glob matcher, linear time]
    overrides[floor-overrides: per-rule floor overrides and their scope]
    commandrules[command-rules: rulebook loader and word matcher]
    toggleshortcut[toggle-shortcut: validation of the toggle key]
    config[config + trust: user policy, project trust]
    floorroots[floor-roots: XDG config roots and temp bases the floor anchors to, with test seams]
    floor[floor: path sensitivity S0-S5]
    targetgrade[target-grade: omp xd:// devices by device, other targets by floor, host kind]
    hostpaths[host-paths: the forms a path can take before the host opens it]
    commandcall[command-call: command tools, command text, command cwd]
    patchtargets[patch-targets: paths in a hashline or apply-patch payload]
    access[access: tool-access adapter]
    toolcoverage[tool-coverage: session-start check of host tools against the adapter]
    actionline[action-line: a call as a transcript line]
  end
  subgraph layers [rule steps]
    self[self-protection]
    denyp[deny-paths]
    codeload[code-loading]
    redaction[redaction]
    gitreach[git-reach: whether an allowed git call stays in the project]
    allowguard[allow-guard: which commands a user allow may admit]
    allowops[allow-operands: what a user allow may admit]
    deletes[delete-grade: recursive deletes graded by target]
    secretreaders[secret-readers: the operands each reading command reads as files]
    secretreads[secret-reads: shell commands that read a secret file]
    shellstate[shell-state: which allows the session's shell state voids]
    rules[rules: the step chain]
  end
  subgraph model [model calls]
    completion[completion]
    modelcall[model-call]
    classifier[classifier]
    explain[explain: the Explain button]
  end
  subgraph core [decision core]
    audit[audit log]
    state[state: SessionState]
    adjudicate[adjudicate]
  end
  subgraph host [host and user]
    subagent[subagent: identity, host budget, ask window]
    clock[clock: time source of the ask window]
    notify[ui/notify: every notification, prefixed with the shield]
    rootui[ui/root-ui: shared root UI, dialog queue, abort race]
    roles[model-roles: classifier, fallback, EXPLAIN-GATE models]
    runtime[runtime: GateRuntime]
    ui[ui: ask dialog, footer and status line, /verdict editor]
    present[present: block reasons, notifications, dialogs]
    toolcall[tool-call: the tool_call handler]
    session[session-start + master-switch: session hooks, /automode]
  end
  index[index.ts: flags and hook wiring]
  knowledge --> layers
  knowledge --> model
  layers --> model
  layers --> core
  model --> core
  core --> host
  model --> host
  host --> index
```

Inside a group, modules also import each other in order (for example `shell-words` imports `shell-scan`, `shell` imports `shell-words`, `floor` imports `shell`, and `rules` imports
the other rule steps). In the host group, `runtime` builds the `GateRuntime` that every later module takes: the
session state, the master switch, the debug flag and the host seams. Two seams are replaceable by a test: the
handler budget reader, and the `clock` that times a subagent ask's window. `present` builds on `runtime`,
`model-roles` and the dialog, and `tool-call` builds on `present`.

`floor` keeps path sensitivity only. The process-level directories it anchors to (the XDG config roots, the macOS temp
bases) live in `floor-roots`, the one place tests swap them. `target-grade` sits above `floor` and decides which grader a
target takes: an omp `xd://` device URL is graded by its device, any other target by `floor`, and it also names the host
kind. Every notification goes through `notify`, which adds the `🛡️` prefix, so no call reaches `ui.notify` directly.

`toggle-shortcut` validates the `toggleShortcut` value and names its default. It sits below `config`, which applies it
while loading, so `master-switch` registers the key without `config` importing a module above it. `allow-guard` reads
the floor's recursive-delete tripwire from `shell`, so it sits above it; `shell` keeps the floor alone.

`jev-adapter.ts` sits beside the gate as a second extension: it registers the jev classifier backend (ADR-0003),
and the gate imports only helpers from it. The host loads every file directly in `extensions/` as an extension, so the
adapter's parts live in `extensions/pi-verdict/jev/`, one concern each: `transport` (endpoints, wire model and key
sources per transport), `questions` (the decisions request body), `verdict-text` (the typed answer as `<verdict>` text,
and back), `stream` (the HTTP call and its event stream) and `provider` (the provider and model records). Inside the
gate directory they fall under the self-protection prefix of every install form; a sibling directory would load into
the gate unprotected on a copy install (`relativeInstallTargets`, ADR-0005). The entry keeps the host wiring and
re-exports the names the gate and the tests import from it.

## Planned changes

[TODO.md](../TODO.md) ranks the open work. Two items reshape this picture.

The first is one shared reading of each call, which replaces the per-step re-reading described under "Known structural
weakness". A single function turns the raw input into a typed description of what the call touches (paths in every
form the host resolves, commands as parsed words, code text), and every step consumes only that. Differential tests
compare it with omp's own path code over generated spellings.

The second is a read-only command fast path. It lets the rule layer allow inspection commands such as `ls` or
`git status` without a model call, behind the same deny-side steps and only for operands the floor grades safe. The
audit replay tool (`bun run replay`) measures how many slow-path calls it absorbs before it is enabled.
