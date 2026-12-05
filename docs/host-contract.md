# Host contract: the packages the extensions import

The two extensions import the host's own packages by their upstream specifiers. This file
records every bare host import, where it is declared, and how each host resolves it, so the
next reader does not have to reverse-engineer the plugin-compatibility path. omp source paths
below are relative to `packages/coding-agent/src/`.

## Imports

| Specifier | Kind | Used in | Declaration |
|---|---|---|---|
| `@earendil-works/pi-ai` | value (`createAssistantMessageEventStream`, types) | `extensions/jev-adapter.ts` | peer (optional) + dev |
| `@earendil-works/pi-ai/compat` | dynamic import (default `complete` loader) | `extensions/pi-verdict/completion.ts` (`bindCompletion`) | covered by the `pi-ai` peer (subpath remapped on omp) |
| `@earendil-works/pi-coding-agent` | type import (both extensions); dynamic import of `SettingsManager` (`readHostHandlerBudget`, `extensions/pi-verdict/subagent.ts`, omp only) | both extensions | peer (optional) + dev |

Both packages are declared in `peerDependencies` with
`peerDependenciesMeta.<pkg>.optional = true`, and again in `devDependencies` (pinned to
`0.84.3`) so the typecheck graph is intentional rather than relying on transitive hoisting.
They are **never** real dependencies: the host provides them, and a copy installed beside the extensions would
give them a second module instance, which the omp compat layer avoids by routing these specifiers to the host's
own copy. The peer range `>=0.84.0` expresses the API line the code targets.

No file under `extensions/` imports `@earendil-works/pi-tui`, and none may: see "pi-tui is refused on omp" below. The ask dialog is a plain object for that reason (see "Ask dialogs").

## Resolution per host

On **pi**, the specifiers are the host's own packages.

On **omp**, `extensibility/plugins/legacy-pi-compat.ts` resolves them:

- `PI_SCOPE_ALIASES = [oh-my-pi, mariozechner, earendil-works]` aliases the scopes onto the host's `@oh-my-pi/<name>`
  packages;
- the `pi-ai` and `pi-coding-agent` roots resolve to shims that re-export the host package and add the legacy
  helpers: `extensibility/legacy-pi-ai-shim.ts` and `extensibility/legacy-pi-coding-agent-shim.ts` (bundled
  equivalents in a compiled binary);
- `PI_SUBPATH_REMAPS` maps `pi-ai/compat` to the `@oh-my-pi/pi-ai` root.

`@oh-my-pi/pi-ai` exports both `complete` (`ai/src/stream.ts`) and `createAssistantMessageEventStream`
(`ai/src/utils/event-stream.ts`), so the pi-ai imports resolve to working values. The `pi-coding-agent` shim exports
`SettingsManager`; it does not export `getMarkdownTheme`, so no extension code may depend on that helper.

### pi-tui is refused on omp

omp does not alias `@mariozechner/pi-tui` or `@earendil-works/pi-tui` onto its own `@oh-my-pi/pi-tui`, because that
package is a rewrite with a different API. Instead `PI_TUI_SPECIFIER` matches those two scopes, including any subpath,
and `assertNoPiTuiImport` throws `PiTuiImportError` for each match. The check runs on every `import`, `export ... from`,
dynamic `import()` and `require` in every module of an extension's source graph, so a type-only import is refused as
well. One refused module stops the extension from loading, and omp runs without the gate.

The rule for the extensions is therefore that no file under `extensions/` names the pi-tui package. A test pins
it ("loadable on omp" in `tests/repo-checks.test.ts`); the test scans file text, so it also rejects the name in a
comment.

## Sibling directories of an installed package

omp treats the directory of an installed extension package as an extension root. That covers an installed plugin, an
entry of the `extensions` setting and a `--extension` path (`discovery/omp-extension-roots.ts`,
`listOmpExtensionRoots`). `discovery/omp-plugins.ts` then loads these siblings of the package's entry point, each
through its own loader (`loadSkills`, `loadHooks`, `loadTools`, `loadSlashCommands`, `loadRules`, `loadPrompts`,
`loadMCPServers`):

| Path in the package root | What omp loads it as |
|---|---|
| `tools/` | custom tools: `loadTools` collects every `.ts`, `.js`, `.sh`, `.bash`, `.py`, `.json` and `.md` file and every `tools/<name>/index.ts` |
| `skills/` | skills |
| `hooks/pre/`, `hooks/post/` | hooks |
| `commands/` | slash commands |
| `rules/` | rules |
| `prompts/` | prompts |
| `.mcp.json`, `mcp.json` | MCP servers |

`loadCustomTools` (`extensibility/custom-tools/loader.ts`) imports each collected file other than `.md` and `.json` as a
module and reports an error for one that lacks a default function export. A git-spec install of pi-verdict holds the whole
repository, so a root-level `tools/` directory of development scripts would be loaded as custom tools. The
development scripts therefore live in `dev-tools/`, and the repository root holds none of the names in the table. The
same test as above pins this.

## Host differences the gate absorbs

pi-verdict runs on [pi](https://github.com/badlogic/pi-mono) and [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`).
Four differences reach the code.

- Install location: the gate anchors itself to the agent tree its own copy sits in (`resolveAgentDir`,
  `extensions/pi-verdict/agent-dir.ts`). On a machine with both hosts, it follows the location of its extension copy.
  The presence of `~/.omp` never redirects a pi run, and the reverse holds too.
- omp's npm plugin layout: omp installs npm plugins under `plugins/node_modules/<pkg>/` in its config root. That root is
  `<agentDir>/` up to omp 18.0 and a sibling of `agent/` since omp 18.1. The user-rules config lives under
  `<agentDir>/config/` in both layouts.
- Model calls: omp 18's `ModelRegistry` has no `complete` method. The classifier resolves completion through the pi-ai
  compat module at the first gray-zone verdict (`bindCompletion`, `extensions/pi-verdict/completion.ts`). `omp` rewrites
  that import to its bundled pi-ai. A resolution or call failure takes the usual fail-closed deny.
- Thinking control: the gate sends both hosts' native dialects, `thinkingEnabled` and `effort` for pi, `reasoning` and
  `disableReasoning` for omp (`extensions/pi-verdict/model-call.ts`). Each host reads its own fields and ignores the
  other's.

## Verified against

omp 19.2.1 (source at tag `v19.2.1`, the version `omp --version` reports; packages `@oh-my-pi/pi-ai`,
`@oh-my-pi/pi-coding-agent` and `@oh-my-pi/pi-tui` at 19.2.1) on Linux, read on 2026-12-05, and the ask dialog run in
omp's interactive TUI on that version through tmux; devDependency line pi
0.84.3 (`@earendil-works/*@0.84.3`).

## The handler budget

omp ends each `tool_call` handler after `extensionHandlers.toolCallTimeoutMs` (default 30000 ms) and pauses that
budget only for dialogs opened through the handler's own `ctx.ui`. A subagent's ask is shown on the root UI, so
pi-verdict reads the budget itself: on omp (detected by `logger` and `typebox` on the extension API) it calls the
legacy `SettingsManager.create(cwd)` from the pi-coding-agent root. omp's shim returns the settings of the session
whose handler is running. pi-verdict reads `extensionHandlers.toolCallTimeoutMs` through that instance's
`rawValue`, passing the `{ segments, definition }` shape omp's `configuredValue` reads from a setting handle. This
is the value omp enforces: global, project, the `--config` overlay and runtime overrides merged, over an overlay
parent's view. A configured `null` is unset there, as in omp. Without `rawValue`, pi-verdict reads
`getProjectSettings()`, then `getGlobalSettings()`, which miss the overlay, the overrides and the parent. A missing
export, a throw, an unset value or an invalid one counts as the 30000 ms default. When the value read differs from
the one omp enforces, a longer enforced budget closes the dialog early, and a shorter one lets omp block the call
before the dialog closes. Source: `extensibility/extensions/runner.ts` (`emitToolCall`, `raceHandlerWithTimeout`,
`createHandlerUIContext`), `config/settings.ts` (`rawValue`, `configuredValue`, `#mergeOwnLayers`) and
`extensibility/legacy-pi-coding-agent-shim.ts` (`SettingsManager`).

## Ask dialogs

Every ask opens a rich dialog through `ui.custom` (`confirmAsk`, `extensions/pi-verdict/ui/dialog.ts`) on pi and on omp.
The dialog is a plain object with `render(width)`, `handleInput(data)` and `invalidate()`, so neither host needs a UI
package from the extension: pi mounts it as a `Component`, and omp 19 mounts it as `ExtensionRows` (`render`,
`handleInput`, `dispose`; `extensibility/extensions/render-types.ts`). It offers Yes, No, "No, with explanation…" and,
when the ask may reach a model, "Explain…". The pieces of the contract the dialog relies on:

| Host fact | pi | omp 19.2.1 |
|---|---|---|
| Factory arguments | `(tui, theme, keybindings, done)` | `(ui, theme, keybindings, done)`; `ui` has `requestRender`, `size` and `suspend`, and no layout |
| Theme | `fg(color, text)`, `bold` | `ExtensionTheme`: `fg` throws on an unknown color name, so the dialog uses names every theme declares (`accent`, `border`, `toolTitle`, `muted`, `dim`, `text`, `success`, `warning`, `error`) |
| Key input | raw terminal data to `handleInput` | raw bytes of each key (`key.raw`), and a paste as bracketed bytes |
| Keybindings manager | `matches(rawData, id)`, `getKeys(id)` | `matchesId(keyId, id)`, `keysFor(id)`; `matches` takes a decoded `KeyEvent`, so it never matches raw data |
| A row wider than the terminal | the main-screen TUI writes a crash log and throws (`tui-main-screen.js`, 0.84.3) | cut to the width |
| A throw while drawing | not read; the dialog catches its own | one error row, and the view stays open; the dialog catches its own |
| Abort | `custom` takes no signal | `options.signal` closes the view and rejects the promise |
| RPC mode | `custom` returns undefined | `custom` returns undefined |
| Handler budget | none | `ctx.ui.custom` on the handler's own UI pauses the budget once the component exists (`createHandlerUIContext`); a subagent's dialog on the root UI does not |
| Mouse | SGR reports reach `handleInput`; the TUI exposes `children` and `terminal.rows` | no layout, so click mapping (`dialog-mouse.ts`) finds no row and clicks do nothing |

The dialog wraps plain text to the width before it styles it, so no row is wider than the terminal on either host. The width count assigns two columns to the wide and emoji ranges and one to anything else, and over-counts combining marks. A character that a terminal draws wide and that lies outside those ranges is the one case that can overflow a row. It
reads its keys through the `keybindings` argument of the factory: it asks the manager in whichever shape the host has,
and always honors Enter, Escape, the arrow keys, `k` and `j`, so no rebinding locks the user out. It shows code as
plain fenced lines with no syntax highlighting, because pi's markdown renderer and `getMarkdownTheme` are not available on omp.

The fallback chain fails closed. The dialog catches its own render and input errors, closes with no answer and warns
once, naming the error class and never its message (a message can name a protected path, ADR-0002). `confirmAsk` then
asks through `ui.confirm` instead. It does the same when the host has no `custom`, runs no component, rejects, or
resolves with something that is not a choice. With no `ui.confirm` either, the ask is denied and the user is told. On
omp a `confirm` opened through the handler's own `ctx.ui` pauses the handler budget (`createHandlerUIContext`, see
"The handler budget").

## The status widget

During a gray-zone model call the `tool_call` handler shows a one-row status widget
(`ui.setWidget("verdict", …)`), fed by the UI-free `AdjudicateEnv.onPhase` hook, and clears it before
presenting the verdict. The row carries the phase, the tool name and the model id only, never command or
path text (ADR-0002).

## Input rewritten after the gate

The gate adjudicates the input its `tool_call` handler receives and assumes no later handler changes it. Both hosts
allow a later change. On omp a handler may return a replacement `input`; every handler sees the original input, and
when several return one the last wins (`extensibility/shared-events.ts`, `accumulateToolCallResult`), so load order
does not help. On pi a handler may mutate `event.input`, so a handler that runs after pi-verdict can change it. Either way an extension
can make the executed call differ from the adjudicated one. The gate cannot prevent this, so install only
extensions that do not rewrite tool input.
