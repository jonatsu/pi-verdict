# Architecture

This page explains how pi-verdict decides a tool call. It covers where the gate sits in the host, how the fast and slow paths divide the work, and how a verdict reaches the user. The goals it serves are in [AGENTS.md](../AGENTS.md) ("Goals"). [layers.md](layers.md) owns the layer order the probe asserts, and [modules.md](modules.md) says what each module does. The reasons are in [security-principles.md](security-principles.md) and the [ADRs](adr/README.md).

## Where the gate sits

The host, pi or oh-my-pi (`omp`), emits a `tool_call` event before it runs any tool. pi-verdict's handler answers with nothing (run the tool) or with a block and a reason. The agent sees the reason as the tool's error. Everything the gate decides happens inside that one handler call, and the host waits for it.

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
    Note over Handler,User: rich dialog through ui.custom, plain confirm when it is unavailable or breaks
  end
  Handler-->>Host: undefined (run) or { block, reason }
  Host-->>Agent: tool result or block reason
```

The split between the handler and `adjudicate` is the main structural rule. `adjudicate` is pure decision code. It gets everything host-specific through `AdjudicateEnv`: model lookup, completion, UI presence, host kind and the session transcript. So tests and the probe drive it without a host. The host-facing modules own everything that touches the user. They are the handler and the subagent bridge (`tool-call.ts`), presentation (`present.ts`), the footer and the status widget, and the commands.

## The decision flow: fast path and slow path

Every call first goes through the rule layer, which is plain code: path grading, regexes over commands, set lookups. When the rule layer decides, no model is called. That is the fast path. Only a call the rule layer cannot decide, the gray zone, goes to the classifier model. That is the slow path.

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

The cutoff between the two paths is soundness. The rule layer may allow a call only when code can show it is harmless. It may deny or ask only on a pattern it can match reliably. For that reason the gate has no built-in command allowlist. A command that the floor does not deny and no user rule covers takes the slow path. [TODO.md](../TODO.md) tracks a read-only command fast path.

Every exit fails closed. A missing model, a timeout, an unparseable model reply or a failed config load ends in deny or ask, never allow. One deadline covers the whole slow path, as [The slow path](#the-slow-path) describes.

## The rule layer

`adjudicate` first works out the directory the call runs in (`resolveCommandCwd`). `RuleContext.commandCwd` is where every step resolves relative paths from, and `RuleContext.sessionCwd` stays the project a git allow must not leave.

`classifyByRules` then reads the call once into a `RuleCall` (`readCall`) and runs a chain of steps. Each step returns a result or `null` for "not mine", and the first result wins. Every deny-side step runs before any allow step, so the order encodes "deny beats allow". [layers.md](layers.md#layers-in-order) owns the order, with a diagram, and says what each step decides.

A user `allow` regex admits a bash or powershell command only after two checks that run once the regex matches. `allowAdmits` (`allow-guard.ts`) checks the shape, and `allowOperandsAdmit` (`allow-operands.ts`) checks what the operands touch. `git-reach.ts` adds the checks that keep an allowed `git` call inside the project. A refusal only sends the call on to the classifier. [layers.md](layers.md#layer-6-allow-admission) states what admission requires.

omp runs a session's bash calls in one persistent shell, so an earlier command can change what an allowed one does. `SessionState.shellStates` records which constructs each session ran, and the allow checks read it. [ADR-0008](adr/0008-simple-command-allow.md#amendment-2026-11-02-the-sessions-shell-state) holds the table and the fail direction.

`readCall` reads the targets once. Several steps still read the raw input again in their own way. They are self-protection, the `denyPaths` and `.omp` matchers, the strict redactor, the code-loading matcher and the over-cap check. Those readings can disagree about what a call touches. Host path spellings already go through one function (`hostPathForms`, ADR-0009), and [TODO.md](../TODO.md) tracks one shared reading of each call.

## The slow path

The classifier sees a condensed transcript: the last few genuine user messages and tool calls, then the action under review as the last line. Every model payload passes the transcript redactor first. It replaces a line that names a user-declared protected path with a marker, so the path reaches a model only as that marker (ADR-0002). The redactor matches loosely, because over-redaction is harmless. The rule layer's protected-path ask uses a strict form of the same redactor, which needs path-word boundaries, so it asks only on a real match. The model must answer with a `<verdict>allow|ask|deny</verdict>` prefix. Anything else fails closed.

The action under review is never truncated the way a past transcript line is. Its counted text is the tool name, every adapter target and the full command or code. It has its own budget, `BASH_MAX_MATCH_LEN` (8192 characters), the floor's reading horizon. A longer action asks at layer 5 before any model runs, so no rule can allow a tail the floor did not read.

A `write` or `edit` action also carries an excerpt of the content or patch text. The raw JSON arguments of an unrecognised tool get the same treatment. The excerpt stops at `EXCERPT_MAX_CHARS` (2000 characters) behind an `[excerpt: N of M chars]` marker. It never counts toward the budget, so the classifier judges the payload and not only the path. [Limits](configuration.md#limits) lists the other caps.

One budget, `ADJUDICATION_BUDGET_MS`, covers the whole gray-zone decision: the first layer, its defensive retry and the fallback cascade. It sits below omp's default `extensionHandlers.toolCallTimeoutMs`, which would otherwise end the handler in the middle of the cascade. Each attempt uses its own cap, `CLASSIFIER_TIMEOUT_MS` for the first layer and `FALLBACK_TIMEOUT_MS` for the fallback, only as far as the deadline allows. A reserve for the fallback comes off that time, and it exists only when `classifierFallbackModel` is configured. Without a fallback the first layer keeps its full cap, and with one the fallback inherits what remains.

A timed-out attempt is not retried, because the retry tier is for unusable answers, not for slow models. A slow first layer therefore cascades to the fallback instead of dying at the host bound. The budget is a constant in the extension, and the root session's pipeline does not read the host's configuration. Raising the host bound helps the subagent ask path ([`subagentAskTimeoutMs`](configuration.md#subagentasktimeoutms)), not this one.

### The confidence cascade

The cascade (ADR-0004) runs when the first model gives no verdict, or when the jev backend reports a confidence below `classifierMinConfidence`. A second model (`classifierFallbackModel`) then rules in `enforce` mode, or only has its opinion recorded in `shadow` mode. It may never relax a demoted deny or ask straight to an allow. That case asks the user instead.

```mermaid
sequenceDiagram
  accTitle: The confidence cascade over time
  accDescr: The first model answers. If its answer stands, adjudicate applies it. If the first model failed, or its confidence is below classifierMinConfidence, the call is demoted. With no second model, a demotion asks the user and a failure stays a deny. In enforce mode the second model rules, except that an allow for a demoted ask or deny, or a failure of the second model, asks the user. In shadow mode the second model's opinion is only recorded, a demotion asks the user, and a failure stays a deny.
  participant Core as adjudicate
  participant First as First model
  participant Second as Second model
  participant User as User (dialog)
  Core->>First: redacted transcript and action line
  First-->>Core: verdict, with a confidence on the jev backend
  alt the answer stands
    Core->>Core: the first-layer verdict applies
  else the first model failed, or confidence is below the floor
    alt no classifierFallbackModel
      Core->>User: a demotion asks, a failure stays a deny
    else mode is enforce
      Core->>Second: same payload, within the time left on the deadline
      Second-->>Core: verdict, or an error
      alt it allows a demoted ask or deny, or it failed
        Core->>User: ask, never an automatic allow
      else otherwise
        Core->>Core: the second model's verdict applies, allow included after a first-layer failure
      end
    else mode is shadow
      Core->>Second: same payload
      Second-->>Core: opinion, recorded only
      Core->>User: a demotion asks, a failure stays a deny
    end
  end
```

## Presentation and the subagent bridge

`settle` turns the ruling into a `Verdict` (`allow | deny | ask`, with the deciding layer as `source`). After adjudication the handler (`handleToolCall` in `tool-call.ts`) reads the call into a `PresentedCall`. That holds the action line, the form a notification may show, the UI for its notifications and dialogs, the subagent label and the session redactor.

That redactor is rebuilt after adjudication and kept broader than the one adjudication used. A `denyPaths` entry that a `/verdict` edit added during the call is therefore still redacted, and Explain widens it again when the user asks. `presentVerdict` (`present.ts`) is the single place that turns a verdict into user-visible text: a block reason for the agent, a notification, or a dialog. The degraded-policy texts of those surfaces sit together in `POLICY_DEGRADED` (`state.ts`).

An ask's audit record is appended exactly once, after the answer. The record carries the user's answer or the subagent resolution, and no answer when the presentation throws.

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

`ui/dialog.ts` (`confirmAsk`) runs one ask. [host-contract.md](host-contract.md#ask-dialogs) describes the dialog, its fallback chain and what it needs from each host.

A subagent has no UI of its own, so its asks go to the root session's UI. `ui/root-ui.ts` holds that UI and the dialog queue at module level, the one place shared by every session in the process. The host builds one extension instance per session, so everything else lives on that instance's `GateRuntime`. omp does not pause a subagent's handler clock for a dialog on another UI. So the gate reads the enforced budget and closes the dialog first ([The handler budget](host-contract.md#the-handler-budget)). An ask that ends without a human answer denies unless the second model explicitly allows it in enforce mode.

## How the modules group

The modules fall into seven groups. [modules.md](modules.md) has a diagram for each group and says what each module may import.

```mermaid
flowchart LR
  accTitle: The seven module groups and their import direction
  accDescr: Shell reading and text helpers feed paths, policy and call reading, which feed the rule steps, which feed the model calls and decision core, which feed the host wiring. The host wiring and the user interface import each other's modules. The jev adapter sits beside the gate, imports the notification module of the user interface, and the gate imports its helpers.
  Shell["Shell reading<br/>and text helpers"] --> Paths["Paths, policy<br/>and call reading"]
  Paths --> Steps["Rule steps"]
  Steps --> Core["Model calls and<br/>the decision core"]
  Core --> Host["Host wiring<br/>(includes index.ts)"]
  Host <--> UI["User interface"]
  UI -->|"ui/notify"| Jev["The jev adapter"]
  Jev -->|"helpers"| Paths
  Jev -->|"helpers"| Core
```

An arrow points from a group to a group that imports from it. A group imports from every group before it in the chain, not only the previous one.
