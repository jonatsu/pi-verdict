# Modules

This reference says which module under `extensions/` does what, and which modules each may import. Modules run leaves
first: a module imports only modules earlier in the order, no two modules import each other, and no module imports
`index.ts`.

Each diagram below covers one group of modules, from the leaves up. An arrow points from a module to a module that
imports it. A diagram leaves out an import that a longer path in the same diagram already shows. A group imports from
the groups before it, and the diagrams do not draw those imports.

Three exceptions bend the group order. The host wiring and the user interface import each other's modules: `present`
imports `ui/dialog`, and `ui/status` imports `runtime`. `ui/notify` and `jev-adapter.ts` sit low in the order although
they appear in later groups. The jev adapter imports `ui/notify`, and `target-grade`, `completion` and other gate
modules import the adapter's helpers.

## Shell reading and text helpers

The shell reading chain runs from the tokenizer to the bash floor, and the other four modules import nothing from the gate.

```mermaid
flowchart LR
  accTitle: Imports among the shell reading and text helper modules
  accDescr: The tokenizer feeds the shell-word view, which feeds the bash floor. Four helper modules import no other module of the gate.
  shell_scan["shell-scan<br/>the single-pass shell tokenizer"]
  shell_words["shell-words<br/>command segments, git and sh -c invocations"]
  shell["shell<br/>the bash floor: danger rules"]
  py_cells["py-cells<br/>the shell lines of a Python eval cell"]
  glob_match["glob-match<br/>one-segment glob matcher, linear time"]
  clean_text["clean-text<br/>zero-width and private-key cleaning, line-break escaping, length cap"]
  untyped["untyped<br/>error message, plain-object checks, JSON-object reading"]
  shell_scan --> shell_words
  shell_words --> shell
```

## Paths, policy and call reading

Path forms, the floor and the config load build up to the tool-access adapter and the modules that read a call through it.

```mermaid
flowchart LR
  accTitle: Imports among the path, policy and call-reading modules
  accDescr: Path forms, the floor and the config pieces feed the config load. The tool-access adapter builds on the call-reading modules, and the transcript line and the tool coverage check build on it.
  paths["paths<br/>canonical forms, containment"]
  agent_dir["agent-dir<br/>install anchor, paths of the gate's own files"]
  floor_roots["floor-roots<br/>XDG config roots and temp bases, with test seams"]
  floor_overrides["floor-overrides<br/>per-rule floor overrides and their scope"]
  floor["floor<br/>path sensitivity S0-S5"]
  host_paths["host-paths<br/>the forms a path can take before the host opens it"]
  target_grade["target-grade<br/>omp xd:// devices by device, other targets by floor, host kind"]
  trust["trust<br/>project trust"]
  command_rules["command-rules<br/>rulebook loader and word matcher"]
  toggle_shortcut["toggle-shortcut<br/>toggle key validation and default"]
  config["config<br/>user rules and the config template"]
  patch_targets["patch-targets<br/>paths in a hashline or apply-patch header"]
  command_call["command-call<br/>command tools, command text, command cwd"]
  access["access<br/>tool-access adapter"]
  tool_coverage["tool-coverage<br/>session-start check of host tools against the adapter"]
  action_line["action-line<br/>a call as a transcript line"]
  access --> action_line
  access --> tool_coverage
  agent_dir --> command_rules
  agent_dir --> floor
  agent_dir --> trust
  command_call --> access
  command_rules --> config
  floor --> target_grade
  floor_overrides --> config
  floor_overrides --> floor
  floor_roots --> floor
  host_paths --> command_call
  patch_targets --> access
  paths --> agent_dir
  paths --> floor_overrides
  paths --> host_paths
  target_grade --> command_call
  toggle_shortcut --> config
  trust --> config
```

`floor` imports `shell`. It keeps path sensitivity only. The process-level directories it anchors to (the XDG config
roots, the macOS temp bases) live in `floor-roots`, the one place tests swap them.

`target-grade` sits above `floor` and decides which grader a target takes: an omp `xd://` device URL is graded by its
device, any other target by `floor`, and it also names the host kind.

`toggle-shortcut` validates the `toggleShortcut` value and names its default. It sits below `config`, which applies it
while loading, so `master-switch` registers the key without `config` importing a module above it.

## Rule steps

Each rule step and its helpers feed `rules`, which holds the step chain.

```mermaid
flowchart LR
  accTitle: Imports among the rule step modules
  accDescr: Each rule step and its helpers feed the step chain, which is the last module in the group.
  self_protection["self-protection<br/>hard deny over the gate's own files"]
  deny_paths["deny-paths<br/>user-declared protected paths"]
  code_loading["code-loading<br/>asks on writes that load code at a later session start"]
  redaction["redaction<br/>protected-path redactor"]
  git_reach["git-reach<br/>whether an allowed git call stays in the project"]
  allow_guard["allow-guard<br/>the shape of a command a user allow may admit"]
  allow_operands["allow-operands<br/>what the operands of an allowed command touch"]
  delete_grade["delete-grade<br/>recursive deletes graded by target"]
  secret_readers["secret-readers<br/>the operands each reading command reads as files"]
  secret_reads["secret-reads<br/>shell commands that read a secret file"]
  shell_state["shell-state<br/>which allows the session's shell state voids"]
  rules["rules<br/>classifyByRules: the step chain"]
  allow_guard --> rules
  allow_operands --> delete_grade
  allow_operands --> secret_reads
  code_loading --> rules
  delete_grade --> rules
  deny_paths --> code_loading
  deny_paths --> redaction
  git_reach --> allow_operands
  redaction --> rules
  secret_readers --> secret_reads
  secret_reads --> rules
  self_protection --> rules
  shell_state --> allow_operands
```

`rules` does not import `git-reach` or `secret-readers`, but the steps that use them do. `allow-guard` reads the floor's
recursive-delete tripwire from `shell`, so it sits above `shell`. `shell` keeps the floor alone.

## Model calls and the decision core

The model calls, the session state and the audit log feed `adjudicate`, the pure decision.

```mermaid
flowchart LR
  accTitle: Imports among the model call and decision core modules
  accDescr: The model call modules build up to the decision, which also imports the audit log and the session state.
  completion["completion<br/>host completion binding"]
  model_call["model-call<br/>one model call, sampling and thinking options"]
  classifier["classifier<br/>prompts, transcript, classify loop"]
  explain["explain<br/>the Explain button (EXPLAIN-GATE role)"]
  audit["audit<br/>gray-zone verdict audit log"]
  state["state<br/>SessionState"]
  adjudicate["adjudicate<br/>the pure decision, adjudicate"]
  audit --> state
  classifier --> adjudicate
  classifier --> explain
  completion --> model_call
  model_call --> classifier
  state --> adjudicate
```

## Host wiring

The host wiring modules build up from the runtime to the `tool_call` handler and the entry file.

```mermaid
flowchart LR
  accTitle: Imports among the host wiring modules
  accDescr: The runtime feeds the presentation and the session hooks, and the tool_call handler and the entry file come last.
  subagent["subagent<br/>subagent identity, host budget, ask window"]
  clock["clock<br/>time source of the ask window"]
  runtime["runtime<br/>GateRuntime"]
  model_roles["model-roles<br/>classifier, fallback and EXPLAIN-GATE models"]
  present["present<br/>block reasons, notifications, dialogs"]
  tool_call["tool-call<br/>the tool_call handler"]
  session_start["session-start<br/>the session_start hook: project trust, rules load, warnings"]
  master_switch["master-switch<br/>/automode and the toggle shortcut"]
  index["index.ts<br/>flags, hook wiring, public re-exports"]
  clock --> runtime
  master_switch --> index
  model_roles --> present
  present --> tool_call
  runtime --> master_switch
  runtime --> present
  runtime --> session_start
  session_start --> index
  subagent --> runtime
  tool_call --> index
```

`index.ts` registers the flags, wires each host hook to the module that owns it and re-exports the public names.

`runtime` builds the `GateRuntime`: the session state, the master switch, the debug flag and the host seams. The hook
modules, `present`, `ui/status` and `ui/config-editor` take it. A test can replace each seam in `AutoModeDeps`: the
compat completion loader, the handler budget reader, and the `clock` that times a subagent ask's window. `present`
builds on `runtime`, `model-roles` and the dialog, and `tool-call` builds on `present`.

## User interface

The dialog parts build up to the ask dialog, and the footer parts to the status line.

```mermaid
flowchart LR
  accTitle: Imports among the user interface modules
  accDescr: The dialog parts build up to the dialog, and the footer parts to the status line.
  ui_notify["ui/notify<br/>every user notification"]
  ui_root_ui["ui/root-ui<br/>root session UI, dialog queue, abort race"]
  ui_display_safe["ui/display-safe<br/>control and bidi escapes"]
  ui_text_wrap["ui/text-wrap<br/>wrap plain text, then style"]
  ui_code_view["ui/code-view<br/>fenced code, size caps"]
  ui_jev_bar["ui/jev-bar<br/>probability and confidence bars"]
  ui_dialog_types["ui/dialog-types<br/>types the dialog modules share"]
  ui_dialog_keys["ui/dialog-keys<br/>host keybindings, fixed keys, hints"]
  ui_dialog_mouse["ui/dialog-mouse<br/>pi click mapping"]
  ui_dialog_view["ui/dialog-view<br/>rows from spec and selection"]
  ui_dialog_component["ui/dialog-component<br/>selection, clicks, error guard"]
  ui_dialog["ui/dialog<br/>confirmAsk: queue, fallback chain, follow-up prompts"]
  ui_footer["ui/footer<br/>footer status model and renderer"]
  ui_status["ui/status<br/>the footer status line"]
  ui_config_editor["ui/config-editor<br/>the /verdict editor"]
  ui_code_view --> ui_dialog_view
  ui_dialog_component --> ui_dialog
  ui_dialog_keys --> ui_dialog_component
  ui_dialog_mouse --> ui_dialog_component
  ui_dialog_types --> ui_jev_bar
  ui_dialog_view --> ui_dialog_component
  ui_display_safe --> ui_code_view
  ui_footer --> ui_status
  ui_jev_bar --> ui_dialog_view
  ui_notify --> ui_config_editor
  ui_notify --> ui_dialog
  ui_root_ui --> ui_dialog
  ui_text_wrap --> ui_jev_bar
```

Every notification goes through `ui/notify`, which adds the `🛡️` prefix, so no call reaches `ui.notify` directly.

## The jev adapter

`jev-adapter.ts` sits beside the gate as a second extension: it registers the jev classifier backend (ADR-0003), and the
gate imports only helpers from it. It imports its own parts and `ui/notify`. The host loads every file directly in
`extensions/` as an extension, so the adapter's parts live in `extensions/pi-verdict/jev/`, one concern each:

```mermaid
flowchart LR
  accTitle: Imports among the jev adapter modules
  accDescr: The parts form a chain from the transport settings through the request body and the verdict text to the stream and the provider, and the entry file comes last.
  jev_adapter["jev-adapter.ts<br/>the extension entry"]
  jev_transport["jev/transport<br/>endpoints, wire model and key sources per transport"]
  jev_questions["jev/questions<br/>the decisions request body"]
  jev_verdict_text["jev/verdict-text<br/>the typed answer as verdict text, and back"]
  jev_stream["jev/stream<br/>the HTTP call and its event stream"]
  jev_provider["jev/provider<br/>the provider and model records"]
  jev_provider --> jev_adapter
  jev_questions --> jev_verdict_text
  jev_stream --> jev_provider
  jev_transport --> jev_questions
  jev_verdict_text --> jev_stream
```

Inside the gate directory the parts fall under the self-protection prefix of every install form. A sibling directory
would load into the gate unprotected on a copy install (`relativeInstallTargets`, ADR-0005). The entry keeps the host
wiring and re-exports the names the gate and the tests import from it.
