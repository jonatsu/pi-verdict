# Host contract

pi-verdict runs inside [pi](https://github.com/badlogic/pi-mono) and [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`). This page records what the extensions take from the host. It covers every bare host import and how each host resolves it. It also covers the host behavior the gate depends on: the handler budget, the ask dialogs, the status widget and tool-input rewriting.

It describes omp 19.2.1 and pi 0.84.3. The omp facts come from its source at tag `v19.2.1` (packages `@oh-my-pi/pi-ai`, `@oh-my-pi/pi-coding-agent` and `@oh-my-pi/pi-tui`). pi is the devDependency line `@earendil-works/*@0.84.3`. omp source paths below are relative to `packages/coding-agent/src/`.

## Imports

The two extensions import the host's own packages by their upstream specifiers.

| Specifier | Kind | Used in | Declaration |
|---|---|---|---|
| `@earendil-works/pi-ai` | value (`createAssistantMessageEventStream`, types) | `extensions/jev-adapter.ts` | peer (optional) + dev |
| `@earendil-works/pi-ai/compat` | dynamic import (default `complete` loader) | `extensions/pi-verdict/completion.ts` (`bindCompletion`) | covered by the `pi-ai` peer (subpath remapped on omp) |
| `@earendil-works/pi-coding-agent` | type import (both extensions); dynamic import of `SettingsManager` (`readHostHandlerBudget`, `extensions/pi-verdict/subagent.ts`, omp only) | both extensions | peer (optional) + dev |

Both packages are declared in `peerDependencies` with `peerDependenciesMeta.<pkg>.optional = true`. They appear again in `devDependencies`, pinned to `0.84.3`, so the typecheck graph is intentional and does not rely on transitive hoisting. The peer range `>=0.84.0` expresses the API line the code targets.

They are never real dependencies. The host provides them, and a copy installed beside the extensions would give them a second module instance. The omp compat layer avoids that by routing these specifiers to the host's own copy.

No file under `extensions/` imports `@earendil-works/pi-tui`, and none may: see "pi-tui is refused on omp" below. The ask dialog is a plain object for that reason (see "Ask dialogs").

## Resolution per host

On pi, the specifiers are the host's own packages.

On omp, `extensibility/plugins/legacy-pi-compat.ts` resolves them:

- `PI_SCOPE_ALIASES = [oh-my-pi, mariozechner, earendil-works]` aliases the scopes onto the host's `@oh-my-pi/<name>` packages;
- the `pi-ai` and `pi-coding-agent` roots resolve to shims that re-export the host package and add the legacy helpers. The shims are `extensibility/legacy-pi-ai-shim.ts` and `extensibility/legacy-pi-coding-agent-shim.ts`, with bundled equivalents in a compiled binary;
- `PI_SUBPATH_REMAPS` maps `pi-ai/compat` to the `@oh-my-pi/pi-ai` root.

`@oh-my-pi/pi-ai` exports both `complete` (`ai/src/stream.ts`) and `createAssistantMessageEventStream` (`ai/src/utils/event-stream.ts`), so the pi-ai imports resolve to working values. The `pi-coding-agent` shim exports `SettingsManager`. It does not export `getMarkdownTheme`, so no extension code may depend on that helper.

### pi-tui is refused on omp

omp does not alias `@mariozechner/pi-tui` or `@earendil-works/pi-tui` onto its own `@oh-my-pi/pi-tui`, because that package is a rewrite with a different API. Instead `PI_TUI_SPECIFIER` matches those two scopes, including any subpath, and `assertNoPiTuiImport` throws `PiTuiImportError` for each match.

The check runs on every `import`, `export ... from`, dynamic `import()` and `require`. It covers every module of an extension's source graph, so a type-only import is refused as well. One refused module stops the extension from loading, and omp runs without the gate.

The rule for the extensions is therefore that no file under `extensions/` names the pi-tui package. A test pins it ("loadable on omp" in `tests/repo-checks.test.ts`). The test scans file text, so it also rejects the name in a comment.

## Sibling directories of an installed package

omp treats the directory of an installed extension package as an extension root. That covers an installed plugin, an entry of the `extensions` setting and a `--extension` path (`discovery/omp-extension-roots.ts`, `listOmpExtensionRoots`). `discovery/omp-plugins.ts` then loads these siblings of the package's entry point, each through its own loader (`loadSkills`, `loadHooks`, `loadTools`, `loadSlashCommands`, `loadRules`, `loadPrompts`, `loadMCPServers`):

| Path in the package root | What omp loads it as |
|---|---|
| `tools/` | custom tools: `loadTools` collects every `.ts`, `.js`, `.sh`, `.bash`, `.py`, `.json` and `.md` file and every `tools/<name>/index.ts` |
| `skills/` | skills |
| `hooks/pre/`, `hooks/post/` | hooks |
| `commands/` | slash commands |
| `rules/` | rules |
| `prompts/` | prompts |
| `.mcp.json`, `mcp.json` | MCP servers |

`loadCustomTools` (`extensibility/custom-tools/loader.ts`) imports each collected file other than `.md` and `.json` as a module. It reports an error for one that lacks a default function export.

A git-spec install of pi-verdict holds the whole repository, so a root-level `tools/` directory of development scripts would be loaded as custom tools. The development scripts therefore live in `dev-tools/`, and the repository root holds none of the names in the table. The same test as above pins this.

## Host differences the gate absorbs

Four differences between pi and omp reach the code.

- Install location: the gate anchors itself to the agent tree its own copy sits in (`resolveAgentDir`, `extensions/pi-verdict/agent-dir.ts`). On a machine with both hosts, it follows the location of its extension copy. The presence of `~/.omp` never redirects a pi run, and the reverse holds too.
- omp's npm plugin layout: omp installs npm plugins under `plugins/node_modules/<pkg>/` in its config root. That root is `<agentDir>/` up to omp 18.0 and a sibling of `agent/` since omp 18.1. The user-rules config lives under `<agentDir>/config/` in both layouts.
- Model calls: omp 18's `ModelRegistry` has no `complete` method. The classifier resolves completion through the pi-ai compat module at the first gray-zone verdict (`bindCompletion`, `extensions/pi-verdict/completion.ts`). `omp` rewrites that import to its bundled pi-ai. A resolution or call failure takes the usual fail-closed deny.
- Thinking control: the gate sends both hosts' native dialects, `thinkingEnabled` and `effort` for pi, `reasoning` and `disableReasoning` for omp (`extensions/pi-verdict/model-call.ts`). Each host reads its own fields and ignores the other's.

## The handler budget

omp ends a `tool_call` handler that runs too long, and it does not stop that clock while a subagent's ask waits on the root UI. The gate reads the budget, so that it can close the dialog first.

### What omp enforces

omp ends each `tool_call` handler after `extensionHandlers.toolCallTimeoutMs` (default 30000 ms). It pauses that budget only for dialogs opened through the handler's own `ctx.ui`. A subagent's ask is shown on the root UI, so the budget keeps running while the ask waits.

The enforced value merges the global and project settings, the `--config` overlay and runtime overrides, over an overlay parent's view. A configured `null` counts as unset. Source: `extensibility/extensions/runner.ts` (`emitToolCall`, `raceHandlerWithTimeout`, `createHandlerUIContext`) and `config/settings.ts` (`rawValue`, `configuredValue`, `#mergeOwnLayers`).

### What the gate reads

The gate detects omp by `logger` and `typebox` on the extension API. There it calls the legacy `SettingsManager.create(cwd)` from the pi-coding-agent root (`readHostHandlerBudget`). omp's shim returns the settings of the session whose handler is running (`extensibility/legacy-pi-coding-agent-shim.ts`, `SettingsManager`).

The gate reads `extensionHandlers.toolCallTimeoutMs` through that instance's `rawValue`. It passes the `{ segments, definition }` shape that omp's `configuredValue` reads from a setting handle. That is the merged value omp enforces.

A missing export, a throw, an unset value or an invalid one counts as the 30000 ms default.

### When the two differ

Without `rawValue`, the gate reads `getProjectSettings()`, then `getGlobalSettings()`. Those two miss the overlay, the runtime overrides and the parent's view. When the value read differs from the one omp enforces, the dialog closes at the wrong time:

- A longer enforced budget closes the dialog early.
- A shorter enforced budget lets omp block the call before the dialog closes.

### How a subagent's ask meets the budget

The diagram follows one subagent ask on omp from the start of its handler. Values come from the Limits table in [configuration.md](configuration.md#limits).

```mermaid
sequenceDiagram
  accTitle: A subagent's ask against omp's handler budget
  accDescr: omp starts the subagent's tool_call handler and its budget. The gate reads the budget and queues the ask on the root UI. The dialog closes at the earlier of subagentAskTimeoutMs and the budget less HOST_BUDGET_MARGIN_MS. If you answer first, the call runs or is blocked on your answer. If subagentAskTimeoutMs ends first, the second model decides, and only an explicit allow runs the call. If the budget margin ends first, the call is blocked as subagent-expired and no model is consulted.
  participant Omp as omp runner
  participant Gate as pi-verdict (subagent handler)
  participant Root as Root UI
  Omp->>Gate: tool_call event, handler budget starts
  Gate->>Gate: read the budget (readHostHandlerBudget)
  Gate->>Root: queue the ask, open the dialog
  alt you answer in time
    Root-->>Gate: Yes or No
    Gate-->>Omp: run, or block with your reason
  else subagentAskTimeoutMs ends first
    Gate->>Gate: second model decides, done before the budget less HOST_RETURN_MARGIN_MS
    Gate-->>Omp: run only on an explicit allow, else block
  else the budget less HOST_BUDGET_MARGIN_MS ends first
    Gate->>Root: close the dialog, show the expiry warning
    Gate-->>Omp: block as subagent-expired, no model consulted
  end
```

The ask window is `subagentAskTimeoutMs`, or less when the host budget ends first. The dialog closes `HOST_BUDGET_MARGIN_MS` before the budget ends, counted from the start of the handler. Its title shows the seconds left when the dialog opens, so time spent queued behind another dialog is not counted as left.

Root dialogs are serialized, and the gate measures the window from enqueue, so queue time counts against it. Each end of the wait has its own result:

- When the budget ends the wait, the root UI shows `subagent ask expired before omp's handler timeout` with the value to set. The call is denied as `subagent-expired`, with a reason that names the budget and the setting to raise. The second model is not consulted, because too little of the budget remains for a model call.
- When the remaining window is under `MIN_SUBAGENT_DIALOG_MS`, no dialog opens and the call takes that same path at once.
- When `subagentAskTimeoutMs` ends the wait instead, the ask resolves without a human, as [`subagentGate`](configuration.md#subagentgate) describes. The second model must answer `HOST_RETURN_MARGIN_MS` before the budget ends.

Root-session asks are not bounded this way, because omp pauses the budget for the handler's own dialog. pi has no such budget.

Sources: `subagent.ts` (`readHostHandlerBudget`, `subagentAskWindow`) and `tool-call.ts` (`askOnRootUi`) under `extensions/pi-verdict/`, and `ui/root-ui.ts` for the dialog queue.

## Ask dialogs

Every ask opens a rich dialog through `ui.custom` (`confirmAsk`, `extensions/pi-verdict/ui/dialog.ts`) on pi and on omp. The dialog is a plain object with `render(width)`, `handleInput(data)` and `invalidate()`, so neither host needs a UI package from the extension. pi mounts it as a `Component`, and omp 19 mounts it as `ExtensionRows` (`render`, `handleInput`, `dispose`; `extensibility/extensions/render-types.ts`).

It offers Yes, No, "No, with explanation…" and, when the ask may reach a model, "Explain…". The pieces of the contract the dialog relies on:

| Host fact | pi | omp |
|---|---|---|
| Factory arguments | `(tui, theme, keybindings, done)` | `(ui, theme, keybindings, done)`; `ui` has `requestRender`, `size` and `suspend`, and no layout |
| Theme | `fg(color, text)`, `bold` | `ExtensionTheme`: `fg` throws on an unknown color name, so the dialog uses names every theme declares (`accent`, `border`, `toolTitle`, `muted`, `dim`, `text`, `success`, `warning`, `error`) |
| Key input | raw terminal data to `handleInput` | raw bytes of each key (`key.raw`), and a paste as bracketed bytes |
| Keybindings manager | `matches(rawData, id)`, `getKeys(id)` | `matchesId(keyId, id)`, `keysFor(id)`; `matches` takes a decoded `KeyEvent`, so it never matches raw data |
| A row wider than the terminal | the main-screen TUI writes a crash log and throws (`tui-main-screen.js`) | cut to the width |
| A throw while drawing | not read; the dialog catches its own | one error row, and the view stays open; the dialog catches its own |
| Abort | `custom` takes no signal | `options.signal` closes the view and rejects the promise |
| RPC mode | `custom` returns undefined | `custom` returns undefined |
| Handler budget | none | `ctx.ui.custom` on the handler's own UI pauses the budget once the component exists (`createHandlerUIContext`); a subagent's dialog on the root UI does not |
| Mouse | SGR reports reach `handleInput`; the TUI exposes `children` and `terminal.rows` | no layout, so click mapping (`dialog-mouse.ts`) finds no row and clicks do nothing |

### Width

The dialog wraps plain text to the width before it styles it, so no row is wider than the terminal on either host. The width count assigns two columns to the wide and emoji ranges and one to anything else, and it over-counts combining marks. A character that a terminal draws wide and that lies outside those ranges is the one case that can overflow a row.

The wrap runs before the styling, so a row never carries a split style code.

### Display safety

Every string in the dialog that is not a fixed label goes through `displaySafe` first (`ui/display-safe.ts`). It turns each control, bidi and zero-width character into a visible `\uXXXX` escape. Neither the agent nor a model can then spoof the approval text or move the cursor.

### Keys

The dialog reads its keys through the `keybindings` argument of the factory. It asks the manager in whichever shape the host has. It always honors Enter, Escape, the arrow keys, `k` and `j`, so no rebinding locks a user out.

### Code display

The dialog shows code as plain fenced lines with no syntax highlighting, because pi's markdown renderer and `getMarkdownTheme` are not available on omp.

### The fallback chain

The fallback chain fails closed, and no failure becomes an allow. The diagram shows what happens to one ask.

```mermaid
flowchart TD
  accTitle: The ask dialog's fail-closed fallback chain
  accDescr: An ask first tries the rich dialog through ui.custom. A choice from the dialog is the answer. A missing custom function, an aborted signal, a rejection, no result, a result that is not a choice, or a draw or input error sends the ask to the plain ui.confirm prompt. If the host has no ui.confirm either, the ask is denied and a notice is shown.
  Ask(["An ask needs an answer"]) --> Custom{"ui.custom exists and<br/>the signal is not aborted?"}
  Custom -->|no| Confirm
  Custom -->|yes| Open["Open the rich dialog"]
  Open --> Result{"What came back?"}
  Result -->|"a choice"| Answer(["Your answer"])
  Result -->|"draw or input error:<br/>warn once, class name only"| Confirm
  Result -->|"custom rejected:<br/>warn once"| Confirm
  Result -->|"undefined (RPC mode)<br/>or not a choice"| Confirm
  Confirm{"ui.confirm exists?"} -->|yes| Plain["Plain yes or no prompt"]
  Plain --> Answer
  Confirm -->|no| Deny(["Deny, and show<br/>'no dialog available'"])
```

The dialog catches its own render and input errors, closes with no answer and warns once. The warning names the error class and never its message, because a message can name a protected path (ADR-0002). `confirmAsk` then asks through `ui.confirm` instead.

It does the same when the host has no `custom`, runs no component, rejects, or resolves with something that is not a choice. With no `ui.confirm` either, the ask is denied and the user is told. On omp, a `confirm` opened through the handler's own `ctx.ui` pauses the handler budget (`createHandlerUIContext`, see [The handler budget](#the-handler-budget)).

## The status widget

During a gray-zone model call the `tool_call` handler shows a one-row status widget (`ui.setWidget("verdict", …)`). The UI-free `AdjudicateEnv.onPhase` hook feeds it, and the handler clears it before presenting the verdict. The row carries the phase, the tool name and the model id only, never command or path text (ADR-0002).

## Input rewritten after the gate

The gate adjudicates the input its `tool_call` handler receives and assumes no later handler changes it. Both hosts allow a later change, so an extension can make the executed call differ from the adjudicated one. The gate cannot prevent this.

- On omp a handler may return a replacement `input`. Every handler sees the original input, and when several return one the last wins (`extensibility/shared-events.ts`, `accumulateToolCallResult`), so load order does not help.
- On pi a handler may mutate `event.input`, so a handler that runs after pi-verdict can change it.
