# Configuration reference

Everything the gate reads from disk lives in `<agentDir>/config/pi-verdict.json`. The first run generates a template there, and `PI_CODING_AGENT_DIR` overrides the location. This page is the full reference; the [README](../README.md) shows a short example.

Three terms recur. The built-in floor is the set of deny rules the gate ships: bash danger rules and path-sensitivity grades. S0 to S5 are those grades, from S0 (credentials) to S5 (outside the project); [layers.md](layers.md#path-sensitivity-tiers) defines each tier. jev is TypeSafe's decisions model, a non-generative classifier backend that the bundled adapter exposes ([ADR-0003](adr/0003-jev-decisions-adapter.md)).

## Defaults

The first-run template carries these values:

```json
{
  "allow": [
    "^ls\\b"
  ],
  "deny": [],
  "tools": [
    "ask",
    "todo",
    "wait",
    "yield",
    "think",
    "checkpoint",
    "rewind",
    "recall",
    "reflect"
  ],
  "denyPaths": [
    "~/.ssh/",
    "~/.profile",
    "~/.gnupg",
    "~/.mc",
    "~/.zshrc",
    "~/.bashrc"
  ],
  "builtinDenyFloor": true,
  "floorOverrides": {},
  "commandRules": [],
  "commandRuleFiles": [],
  "gateOmpDir": false,
  "autoDeny": true,
  "classifierModel": null,
  "explainGateModel": null,
  "explainGatePrompt": null,
  "toggleShortcut": "ctrl+shift+a",
  "audit": false,
  "notifyAllows": false,
  "footer": "full",
  "classifierMinConfidence": null,
  "classifierFallbackModel": null,
  "classifierFallbackMode": "enforce",
  "subagentGate": "normal",
  "subagentAskTimeoutMs": 60000,
  "rules": []
}
```

The generated file also carries a `_hint` key with a short explanation of each key. The gate ignores it, and `/verdict` keeps it.

| Key | Effect |
|---|---|
| [`allow`, `deny`](#allow-and-deny) | Regexes that allow or deny a call; deny wins |
| [`tools`](#tools) | Exact tool names that skip the classifier |
| [`denyPaths`](#denypaths) | Paths you protect with an ask |
| [`builtinDenyFloor`](#builtindenyfloor) | Switch for the built-in protections |
| [`floorOverrides`](#flooroverrides) | Lift or soften one built-in rule |
| [`commandRules`, `commandRuleFiles`](#commandrules) | Deny or ask on a shell command by its words |
| [`gateOmpDir`](#gateompdir) | Ask on any `.omp` access |
| [`autoDeny`](#autodeny) | Turn auto denies into confirmations |
| [`classifierModel`](#classifiermodel) | The classifier model |
| [`explainGateModel`, `explainGatePrompt`](#explaingatemodel-and-explaingateprompt) | The Explain option's model and task |
| [`classifierMinConfidence`](#classifierminconfidence) | Confidence below which a verdict is demoted |
| [`classifierFallbackModel`, `classifierFallbackMode`](#classifierfallbackmodel-and-classifierfallbackmode) | The second-layer classifier |
| [`rules`](#rules) | Free-text rules added to every classifier prompt |
| [`subagentGate`, `subagentAskTimeoutMs`](#subagentgate) | How asks inside subagents resolve |
| [`audit`](#audit) | The verdict audit log |
| [`notifyAllows`](#notifyallows), [`footer`](#footer), [`toggleShortcut`](#toggleshortcut) | Notifications, footer and shortcut |

## Limits

Fixed values in the extension bound the gate. The constants are in the source files named below, and the text elsewhere on this page refers to them by name.

| Constant | Value | What it bounds | Source |
|---|---|---|---|
| `BASH_MAX_MATCH_LEN` | 8192 characters | How much of a command the built-in floor reads. An action over it gets the over-cap ask | `shell.ts` |
| Command-rule reading horizon (`WORD_READ_LIMIT`) | 8 times `BASH_MAX_MATCH_LEN`, 64 KiB | How much of a command a command rule reads by words; past it, the rule's words in order in the raw text decide | `command-rules.ts` |
| `COMMAND_RULE_LIMITS` | 1024 rules per list, 1024 words per field, 16384 words in total, 1024 characters per word | The size of `commandRules` and rule files | `command-rules.ts` |
| `MAX_GRADED_OPERANDS` | 64 paths | The paths one command may name, glob matches included, before an allow or a recursive delete grade stops reading it | `allow-operands.ts` |
| `EXCERPT_CHARS` | 2000 characters | The content excerpt of a `write` or `edit` action | `action-line.ts` |
| `GRAY_ARGS_CHARS` | 2000 characters | The raw JSON arguments of a gray tool | `action-line.ts` |
| `MAX_ENTRY_CHARS` | 1000 characters | A past tool call in the transcript; longer text keeps its first 600 and last 400 characters around `…[truncated]…` | `action-line.ts` |
| `ADJUDICATION_BUDGET_MS` | 27 s | One gray-zone decision, first layer through fallback | `classifier.ts` |
| `CLASSIFIER_TIMEOUT_MS` | 25 s | One first-layer attempt | `classifier.ts` |
| `FALLBACK_TIMEOUT_MS` | 15 s | One fallback attempt | `classifier.ts` |
| `EXPLAIN_GATE_TIMEOUT_MS` | 30 s, one attempt | The Explain call | `explain.ts` |
| `OMP_HANDLER_TIMEOUT_DEFAULT_MS` | 30 s | omp's default per-handler budget, used when none is configured | `subagent.ts` |
| `HOST_BUDGET_MARGIN_MS` | 3 s | How long before omp's handler budget ends a subagent dialog closes | `subagent.ts` |
| `MIN_SUBAGENT_DIALOG_MS` | 2 s | The least remaining budget in which a subagent dialog still opens | `subagent.ts` |
| `AUDIT_KEEP_SESSIONS` | 20 files | The session files the audit log keeps | `audit.ts` |

## User rules

### `allow` and `deny`

`allow` and `deny` are arrays of JS regexes. `deny` wins over `allow`, and both beat the classifier.

The match target depends on the tool.

- For bash and powershell, the target is the full command string.
- For a file tool, the target is every spelling of each target that the gate can resolve it to: the absolute path against the cwd, the path the kernel resolves (symlinks and `..` followed), and the spellings the host itself accepts (such as `~` and read selectors).
- On Windows each spelling is in POSIX form (`/` separators, no drive letter), so write `^/proj/`, not `^C:\\proj\\`.
- An observing call without a `path`, such as `grep`, `find` or `ls`, is matched as the cwd, pi's documented default.
- Other tools (for example MCP tools) have no command or path shape to match, so they land in the gray zone unless you name them in `tools`. Their path-shaped fields never feed these regexes, although `denyPaths` and the `.omp` gate still read them.

A `deny` regex fires when any spelling of any target matches. An `allow` regex needs every spelling of every target to match. A `deny` regex also tests a target in one of the host's internal URL schemes as written, so `^xd://mcp__x` matches.

An `allow` rule never admits some calls, and those calls reach the classifier instead:

- A target in one of the host's internal URL schemes, such as `ssh://` or `vault://`. An omp `xd://` device URL through `read` or `write` is graded by the built-in floor instead.
- A `read` of a relative path that does not exist, because the host may open another file.
- A bash or powershell command that is not one simple command whose operands the floor lets a `read` open, so `^ls\b` does not admit `ls && <anything>`, and `^cat\b` admits `cat README.md` but not `cat ~/.ssh/id_rsa`, `cat .env` or `cat /etc/shadow`. [layers.md](layers.md#layer-6-allow-admission) owns the admission rules, and [ADR-0008](adr/0008-simple-command-allow.md) lists the refused options and operand forms.

These checks run even with `builtinDenyFloor: false`. They only ever send a call to the classifier; they never deny it.

### `tools`

`tools` is an exact tool-name allowlist for calls that have no path or command shape, such as the MCP and custom tools `ask`, `propose_commit`, `propose_changelog` and `todo`. A case-sensitive match on the tool's registered name skips the classifier and returns allow.

The exemption runs after every deny-side layer. It never lifts the self-protection deny or a `denyPaths` or `.omp` ask, so a listed tool whose call carries a protected target (a path-shaped field the tool-access adapter extracts) still asks. The built-in floor does not grade this family, so there is nothing for the exemption to bypass there.

A call that carries code, such as `eval`, never takes the exemption: listing `eval` has no effect, and its code stays classifier-routed after the deny-side layers. The exemption is suspended while the policy is degraded (see [Configuration errors and degraded policy](#configuration-errors-and-degraded-policy)). Only tool names can be listed: `write` to an `xd://` device (omp's mounted tools) is a `write` call graded by path, not by tool name.

The first-run template pre-fills a starter list of omp tools that have no side effect of their own or are gated elsewhere. It is a user declaration, not a built-in, so you can edit or empty it. Existing configs are never rewritten: add the names by hand, or through `/verdict`, to adopt it. An empty list leaves the family entirely classifier-routed.

| Tool | In the starter list | Reason |
|---|---|---|
| `ask` | yes | The user is the gate |
| `todo` | yes | Session task list |
| `wait` | yes | Blocks on already-started jobs |
| `yield`, `think` | yes | Hidden result and scratchpad tools |
| `checkpoint`, `rewind` | yes | Prune session context only; no file or git restore |
| `recall`, `reflect` | yes | Read the configured memory backend |
| `task` | no | It spawns a subagent, so exempting it would let a subagent launch bypass the subagent gate |
| `glob`, `ast_grep` | no | Path-scoped reads that the tool-access adapter grades like `grep` and `find` |
| `lsp` | no | It declares no path shape yet, but may gain one |
| `web_search` | no | Query text leaves the machine |
| `retain`, `learn`, `memory_edit`, `manage_skill` | no | They persist content into future prompts |
| `eval`, `github`, `debug`, `ida`, `security_scan`, `ast_edit` | no | They execute code or mutate state |

`ignoreTools` is a deprecated alias for `tools`. Its entries merge with `tools`, duplicates are removed, and a one-shot warning recommends the canonical key. Use `tools` in new configs.

### `denyPaths`

`denyPaths` lists plain paths (not regexes) that you declare protected. Any tool call that touches one triggers a terminal ask that you adjudicate. Non-interactive sessions degrade the ask to a deny. `builtinDenyFloor: false` does not affect it.

The gate recognizes a touch in four ways.

- A file tool touches a protected path through its path. A scope tool touches it through its whole search scope: an omitted path or the cwd, or a parent directory of a declaration.
- A glob path of `grep`, `find`, `glob`, `ast_grep` or `ast_edit` is graded as spelled and by its literal prefix before the first glob segment. A globbed target never gets a user `allow` or `tools` allow, and only a `glob` listing that stays inside the project keeps the built-in allow.
- Bash touches it through path tokens extracted from the command string. The extractor is a linear token scan with no fixed input-length cap.
- Any call whose spelling of a declared path only the transcript redactor recognizes, such as `${HOME}/...`, matched at path-word boundaries.

The first-run template pre-fills a starter list (`~/.ssh/`, `~/.gnupg`, `~/.mc`, and the shell rc and profile files). It is active from the first session after the initial run, and you can edit or empty it. Existing configs are never rewritten.

The classifier only ever learns that protected paths exist. The paths never leave your machine, and a matched path shows only in the local confirm dialog.

## Built-in protections

### `builtinDenyFloor`

Default `true`. `false` turns off the built-in protections: the danger and path floor, and the code-loading ask ([ADR-0011](adr/0011-code-loading-ask.md)), which otherwise asks before a write where omp or pi loads code in a later session ([layers.md](layers.md#layer-4a-the-code-loading-set) lists the set). Your rules, the classifier and self-protection stay on.

On macOS, the per-user temp tree under `/var/folders/...` is exempt from S1 system-path treatment, so reads there do not go gray and writes are not denied by S1.

### Credential files (S0)

The S0 tier of the floor denies reads and writes of credential files:

- the credential homes (`~/.ssh`, `~/.aws`, `~/.gnupg` and the others under [`floorOverrides`](#flooroverrides));
- `.env` files and private SSH key names;
- key, key-store and vault files by extension (`.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ovpn`, `.ppk`), in every directory, `node_modules` included.

Some names are no secret and pass: a project's `.env.dist`, any `.env*` name ending in `.example`, `.sample` or `.template`, a source or documentation file named for credentials (`src/credentials.ts`, `credentials.md`; a file under a `credentials/` directory still counts) and a `.pub` public key. A read of a `.pub` file inside a credential home passes too. Each form of the target is tested on its own, so a symlink with such a name whose real path is a secret still denies.

A write that creates a new key file (one of those extensions, `.pem` or a private key name, outside a credential home) reaches the classifier instead of a deny, because generating a test key is ordinary work. A file counts as new only when no form of it exists, a dangling symlink included. Overwriting a key file stays a deny. A private-key block in the written content, a command or an eval cell is replaced by a marker before any model sees it ([ADR-0013](adr/0013-configurable-rules.md)).

A bash command that reads, copies, loads or uploads such a file denies under the same S0 id ([ADR-0014](adr/0014-shell-reads-of-secret-files.md)).

- Examples of what denies: a reader such as `cat`, `head`, `grep`, `sed` or `jq`; a copier's sources (`cp`, `mv`, `scp`, `rsync`, `tar` in create mode, `zip`); `source` and `.`; a curl `@file` value; any input redirection (`cmd < .env`). The command also denies behind a wrapper (`nice`, `timeout`, `xargs`, `ssh host`) and inside an `sh -c` script.
- Examples of what passes: option values (`ssh -i ~/.ssh/id_x`, `rsync --exclude=.env`, `docker run --env-file .env`), a pattern or filter word (`grep .env README.md`), and a copy's destination (`cp .env.example .env`).
- What reaches the classifier instead: an operand built from a variable (`cat $F`), a command over `BASH_MAX_MATCH_LEN`, and anything after the first construct the word view cannot read (a here-document, a here-string, a backtick).

ADR-0014 lists the readers and copiers and says how relative operands and globs resolve. A scoped `floorOverrides` entry for the S0 id lifts the deny when every form of the file, its real path included, sits in its scope. A deny graded by spelling alone is lifted only by an unscoped entry.

### Recursive deletes

A recursive `rm` is graded by its targets ([ADR-0013](adr/0013-configurable-rules.md)). [layers.md](layers.md#recursive-deletes) owns the outcome for each target class.

- The ids are `rm-root`, `rm-git`, `rm-unreadable-target`, `rm-outside-project` and `rm-recursive`.
- A target strictly inside the project or a temp directory (`/tmp`, `/var/tmp` and the process temp directory) reaches the classifier.
- A user `allow` rule never admits a recursive `rm`.
- A Python cell's shell lines are not parsed, so a recursive `rm` there denies as `rm-recursive`.
- `rm-unreadable-target` and `rm-outside-project` can be lifted with `floorOverrides`. `rm-root`, `rm-git` and `rm-recursive` cannot.

### `floorOverrides`

`floorOverrides` (user-only, default `{}`) changes one built-in floor rule by its id ([ADR-0013](adr/0013-configurable-rules.md)), where `builtinDenyFloor: false` would switch off the whole floor. Each entry maps a rule id to `"off"`, `"ask"`, or `{ "action": "off" | "ask", "paths": [...] }`.

- `"off"` skips the rule, so the call goes on to the later layers as if the rule had not matched.
- `"ask"` turns the rule's deny into a confirmation (non-interactive sessions degrade to deny). It is raised after the code-loading ask and before your `allow` rules, so an `allow` regex cannot skip it, and it never reaches the classifier.
- `paths` limits the entry to the listed directories, each absolute or starting with `~/`. A path that is the home directory or one of its ancestors, in its written or its real form, is refused, and so is an entry with any key besides `action` and `paths`.

For a file tool, the entry applies only when every form of the target, symlinks followed, sits under a listed directory. For a shell command or a Python cell, the entry applies only when the session cwd, the command's own cwd and the directory a leading `cd X &&` moves to all sit under one. The rule stays on for any other directory change, a `-C`, `--chdir`, `--git-dir` or `--work-tree` option, `core.worktree`, a `GIT_DIR=` or `GIT_WORK_TREE=` assignment, a variable an earlier command of the session set for a command (`export GIT_WORK_TREE=…`), or a directory the gate cannot resolve.

The scope bounds where a shell command runs, not what it reaches: a scoped `git-push-force` or `gh-release` entry still lifts `git push <url> --force` or `gh release delete -R other/repo` run inside the scope. An overridden rule never lifts a later layer: your `deny` rules, `denyPaths` and the `.omp` gate still decide first. Once a rule is off, a matching command or path reaches your `allow` rules, so write those with the override in mind.

The overridable ids are:

- each S0 entry as `S0:<entry>`: `S0:ssh`, `S0:aws`, `S0:gnupg`, `S0:kube`, `S0:gh`, `S0:docker`, `S0:gem`, `S0:agent-auth`, `S0:env`, `S0:credentials`, `S0:id-rsa`, `S0:id-ed25519`, `S0:id-ecdsa`, `S0:id-dsa`, `S0:pem`, `S0:key`, `S0:p12`, `S0:pfx`, `S0:jks`, `S0:keystore`, `S0:kdbx`, `S0:ovpn`, `S0:ppk`, `S0:history`, `S0:netrc`, `S0:npmrc`, `S0:pypirc`, `S0:envrc`, `S0:vault-token`, `S0:proc-environ`, `S0:config-homes`;
- the write tiers `S1` (system directories) and `S3` (git metadata);
- the bash floor rules: `sudo`, `chmod-777`, `raw-device`, `git-push-force`, `git-reset-hard`, `git-stash-clear`, `git-clean-force`, `git-checkout-dot`, `git-restore`, `remote-exec`, `env-exfil`, `gh-repo`, `gh-release`, `fork-bomb`, and the graded deletes `rm-unreadable-target` and `rm-outside-project`, whose scope must hold every form of each delete target, so one with an unreadable target lifts only unscoped;
- `code-loading`, for which only `"off"` has an effect. A scoped `code-loading` entry lifts the ask only when every form of every location the call names sits in scope.

These ids cannot be overridden: `rm-root`, `rm-git`, `rm-recursive` (which decides the deletes grading cannot place and the shell lines of a Python cell, where it alone catches `rm -rf ~/` and `rm -rf /*`), `S0:agent-db` (the agent's own settings and credential store) and the fail-closed write through an unresolved symlink.

An entry with an unknown id, a non-overridable id, a bad action or a bad path is skipped with a warning and leaves its rule on. It does not degrade the policy. A project config cannot set this key. Active overrides show as a `floor overrides N` warning badge in the footer and by id in `/automode`. With `audit: true`, each record of a call an override changed names the lifted rules in `overrides` as `override:<id>`.

### `commandRules`

`commandRules` (default `[]`) holds command rules in cc-safety-net's rulebook rule shape plus an `action` field ([ADR-0013](adr/0013-configurable-rules.md)).

- A rule without `match` takes the version 1 shape: `name`, `command`, an optional `subcommand`, and `block_args`.
- A rule with `match` takes the version 2 shape: `match.command_path` (the leading non-option words in order), and the optional `match.any_args` and `match.exclude_args`.
- `name` (a letter, then up to 63 letters, digits, `_` or `-`) and `reason` (at most 256 characters) are required. `command` and `subcommand` are bare words. `action` is `"deny"` (the default) or `"ask"`. `intent` is accepted and ignored.
- The size limits are in `COMMAND_RULE_LIMITS` ([Limits](#limits)).

A rule matches a bash or powershell command, or a Python cell's shell lines, when a command whose name (its basename, `.exe` dropped, case-folded) equals `command` runs with the path words after it. When the rule names any argument words, one of them must also appear, either equal or inside a short-option bundle (`-Am` holds `-A`). `exclude_args` clears a match.

The gate finds the command at any word of a segment, so `sudo`, `env`, `timeout` and `ssh host` are looked through, in every command of a chain and inside an `sh -c` script. It reads the path words past git's global options and the known global options of `docker`, `aws`, `gcloud` and `az`. Past any other option every later word may count, so an unknown option fails closed.

Text the command never runs, such as an `echo` argument or a commit message, does not match. When the gate cannot parse the command soundly, or the command is longer than the command-rule reading horizon ([Limits](#limits)), the rule's words appearing in order in the raw text decide.

A deny rule decides right after your `deny` regexes. An ask rule decides right after the code-loading and softened floor asks. Both come before your `allow` rules and `tools`, which therefore never override them. The reason names the rule as `command rule <id>: <reason>`. The ids are `user-command:<name>` for an inline rule, `user-command:<rulebook>/<name>` for a rule file's, and `project-command:<name>` for a trusted project's. With `audit: true`, the record of a rule deny or a rule ask carries the id in `rule`.

### `commandRuleFiles`

`commandRuleFiles` (user-only, default `[]`) names cc-safety-net `rulebook.json` files in `<agentDir>/config/pi-verdict-rules/`, by name or by a path that resolves there, symlinks followed. A rule file loads its `rules` under its `rulebook_version` shape and ignores every other top-level field. Its `tests` fixtures never run at load. Self-protection denies agent writes to that directory.

`bun run rules-verify [rulebook.json …]` checks each rulebook's fixtures against the matcher. A `blocked` fixture needs its named rule to match first, and an `allowed` fixture needs no rule to match. With no file named, it checks the files the user config lists, under `--agent-dir` (default `PI_CODING_AGENT_DIR`, else `~/.omp/agent`), and exits non-zero on any failure.

### Self-protection

The self-protection layer is always active, and it keeps no snapshot. It hard-denies writes to the gate's own files, reads and writes of `<agentDir>/verdicts/`, and reads of the trust store; a read of `pi-verdict.json` passes. [layers.md](layers.md#layer-0-the-protected-set) owns the full list.

`builtinDenyFloor: false`, user `allow` rules and `autoDeny: false` cannot lift these denies. Development checkouts are not protected, there is no in-memory snapshot or automatic restore, and bash matching uses substrings and is obfuscatable.

### `gateOmpDir`

`gateOmpDir: true` opts into the forced `.omp` gate (default `false`). A matching file-tool path or bash command triggers a terminal ask, which non-interactive sessions degrade to deny.

The gate runs after the built-in floor and your `deny` rules and before `denyPaths` and `allow`, so an `allow` regex cannot skip it. The ask reason returned to the agent carries no path; the matched form shows only in the local confirm dialog.

`grep`, `find`, `ls`, `glob`, `ast_grep` and `ast_edit` check their own target only (for a glob path, the spelling and its literal prefix). A nested `.omp` that a recursive search merely traverses does not trigger it. Lookalikes (`.ompx`, `x.omp`, `.omp.bak`) do not match. Bash matching is token-level like `denyPaths`, so substitution, base64 and script-content spellings fall through to the classifier. `/verdict` toggles the key, and a project config can unset it to inherit the global value.

### Action caps

The action under review is never silently truncated the way a historical transcript line is. The action is the tool name, every adapter target, and the full command (bash or powershell) or code (eval). It gets its own budget, `BASH_MAX_MATCH_LEN` (8192 characters), which matches the built-in floor's danger-regex reading horizon.

An action over that budget is a deterministic ask (non-interactive sessions degrade to deny). The check runs after the deny-side layers, so a dangerous prefix the floor did read still denies, and before your `allow` rules, so an over-cap command or eval cell can never be rule-allowed on a tail the floor could not read.

A `write` or `edit` action additionally carries a bounded content excerpt of the write `content` or the patch text (`EXCERPT_CHARS`, see [Limits](#limits), behind an explicit `[excerpt: N of M chars]` marker) that never counts toward the budget, so the classifier judges the payload, not just the path. The raw JSON arguments of a gray (unrecognised-shape) tool are bounded the same way (`GRAY_ARGS_CHARS`) and also never counted.

### `autoDeny`

`autoDeny: false` turns every auto-review deny into a confirmation prompt that shows the would-be deny reason. That covers the built-in danger floor, your `deny` regexes, a classifier deny and a classifier fail-closed result. Non-interactive sessions still deny. Default `true`.

## Classifier and models

### `classifierModel`

`classifierModel: "provider/model-id"` sets the classifier model, for example a fast flash-class model. The precedence is flag, then env, then config, then the session model (self-reflection). An invalid value falls back to the session model with a one-time warning.

The spec accepts pi's native `--model` thinking suffix: `"zai/glm-5.3-flash:low"` sets classifier thinking to effort low. Without a suffix, thinking is explicitly off.

#### jev decisions adapter

`classifierModel: "typesafe/jev-latest"` opts into the bundled jev decisions adapter (`extensions/jev-adapter.ts`, loaded with the package; disable it individually with `pi config`). Gray-zone verdicts become one `choice` question against TypeSafe's jev decisions API. The typed answer is synthesized into the usual `<verdict>` text with probabilities and confidence, so timeouts and fail-closed semantics are unchanged.

There are two transports, selected with `PI_VERDICT_JEV_TRANSPORT` (default `openrouter`).

- `openrouter` sends to `POST /api/alpha/decisions` (an alpha API). It reuses the host's OpenRouter login (`/login openrouter`) with `OPENROUTER_API_KEY` as fallback, so it needs no separate typesafe account.
- `typesafe` sends to TypeSafe's official `POST api.typesafe.ai/v1/systemone` with `TYPESAFE_API_KEY` (self-service at console.typesafe.ai). The hosts have no typesafe login, so this is that transport's only credential source.

The two wire contracts are isomorphic except for the model slug. The TypeSafe API does not report per-call cost, so it shows as $0. `PI_VERDICT_JEV_URL` overrides whichever transport is active. Thinking suffixes are meaningless for jev and are ignored.

The adapter runs on both hosts. On pi it registers a full provider, and the host calls it directly with the key it resolves. On omp it registers the model only so that `classifierModel` resolves, and only once a key is available; without one the setting falls back to the session model with a one-time warning. `completionForHost` then calls `streamDecisions` itself, resolving the key on each call from the OpenRouter login or the transport's environment variable. A call with no resolvable key fails closed.

Two caveats are recorded in [ADR-0003](adr/0003-jev-decisions-adapter.md). The `denyPaths` existence hint does not reach jev (the declared paths themselves stay rule-enforced before the classifier). And jev treats the transcript as data and "does not treat it as hostile by default" (TypeSafe docs), so adversarial transcript content can move its judgment.

### `explainGateModel` and `explainGatePrompt`

`explainGateModel: "provider/model-id[:thinking]"` and `explainGatePrompt: "…"` configure the EXPLAIN-GATE role, a human-invoked model call behind the ask dialog's Explain… option.

- `explainGateModel` defaults to the session model. An unavailable value falls back to it with a one-time warning, and thinking defaults to off.
- `explainGatePrompt` replaces the built-in default task (`Explain what this action does and why the gate held it for confirmation.`), which is used when the question is left empty. A typed question replaces the task instead.

The call makes one attempt, bounded by `EXPLAIN_GATE_TIMEOUT_MS` (30 s; [Limits](#limits)). It carries the sanitized transcript, the full code under review and the gate's stated reason under a fixed system prompt. Its answer is advisory text rendered in the dialog only: it never reaches the agent, the verdict, the audit log or the classifier. Protected-path asks (`denyPaths` hits and the `.omp` gate) never offer Explain…, because their path plaintext is UI-only ([ADR-0002](adr/0002-deny-paths-deterministic-ask.md)).

The dialog's No, with explanation… option is available for every ask and forwards your text to the agent in the block reason. Both keys are user-only. Until the ask dialog is rebuilt without a host UI import, every ask is a plain yes/no confirm, so neither option is offered and these keys have no effect; `TODO.md` tracks the rebuild.

### `classifierMinConfidence`

`classifierMinConfidence: 0–100` sets the confidence floor, the minimum confidence at which the first layer may adjudicate on its own ([ADR-0004](adr/0004-classifier-fallback-cascade.md)). `null` (the default) turns it off.

A jev verdict with confidence strictly below the floor is demoted. Any verdict (allow, ask or deny) demotes. The call then cascades to the second layer if `classifierFallbackModel` is configured, and otherwise it is asked of you directly (non-interactive degrades to deny). At or above the floor, the first layer is fully autonomous and nothing extra runs. The floor works standalone and does not require a second layer.

The rendered confidence floors rather than rounds (a true 49.6% renders 49% and cannot slip past a 50 floor), and the adapter requires jev's confidence (contract drift fails closed). LLM first layers emit no numeric confidence, so the floor and the whole cascade are inert for them. Invalid values skip into the one-shot warning channel. The old key name `classifierFallbackConfidence` warns as renamed and is ignored.

### `classifierFallbackModel` and `classifierFallbackMode`

`classifierFallbackModel: "provider/model-id"` adds an opt-in second-layer classifier. The main pipeline consults it on two occasions: a demotion (confidence below `classifierMinConfidence`) and a fail-closed first layer (a classifier error, a timeout, malformed output, or no classifier model). It is also the second model that resolves a subagent ask when no human answers (see [`subagentGate`](#subagentgate)).

It has its own per-attempt cap (`FALLBACK_TIMEOUT_MS`), subject to the shared adjudication deadline like the first layer's `CLASSIFIER_TIMEOUT_MS`. Unlike jev, it receives the `denyPaths` existence hint. Resolution is config-only and never falls back to the session model, and an unresolvable model warns once per session. A confident ask goes straight to you without consulting it.

`classifierFallbackMode: "enforce"` (default) makes the second layer adjudicate cascaded calls de novo. In `"shadow"` mode it records its opinion without changing the cascade result.

- Under `enforce`, if a demoted first-layer `ask` or `deny` would become `allow`, the result asks a human instead. A failed or unresolvable fallback on a cascade also asks (headless: deny).
- For demotion rows, the top-level audit verdict keeps first-layer semantics and the applied verdict is in `fallback.effective`. An enforced fail-closed rescue stores its applied verdict at top level with source `fail-closed`, while a shadow rescue keeps `deny`.
- The `degraded` flag marks only genuine ask degradation on the early fail-closed path.

### Adjudication deadline

The whole gray-zone decision (the first layer, its defensive retry and the fallback cascade) runs under one budget, `ADJUDICATION_BUDGET_MS`. It sits below omp's default `extensionHandlers.toolCallTimeoutMs`, which would otherwise kill the handler mid-cascade.

Each attempt may use its own cap (`CLASSIFIER_TIMEOUT_MS` for the first layer, `FALLBACK_TIMEOUT_MS` for the fallback; values in [Limits](#limits)) only as far as the deadline allows, less a reserve held for the fallback. That reserve exists only when `classifierFallbackModel` is configured. Without a fallback the first layer keeps its full cap, and with one the fallback inherits what remains.

A timed-out attempt is not retried, because the retry tier is for unusable answers, not for slow models. A slow first layer therefore cascades to the fallback instead of dying at the host bound. The budget is a constant in the extension. The root session's pipeline does not read the host's configuration, and raising the host bound helps the subagent ask path (`subagentAskTimeoutMs`), not this one.

### `rules`

`rules: ["…"]` are free-text classification rules appended to every classifier prompt (LLM classifiers and the jev adapter, where they extend the verdict question's instructions). Where a rule applies, it takes precedence over the classifier's default criteria. Non-string or empty entries are skipped with a warning.

## Subagents

### `subagentGate`

`subagentGate: "off" | "normal" | "auto"` (omp only, default `"normal"`) controls asks inside subagents. pi has no subagent identity (`ctx.agent`), so its behavior is unchanged.

- `"normal"`: the confirmation dialog appears on the root session's UI with a subagent label. An unanswered ask, or a root without UI, resolves without a human.
- `"auto"`: never prompts.
- `"off"`: skips all rule, floor and classifier checks in subagents.

When no human resolves an ask, the call is denied unless a second model explicitly allows it. These asks deny without consulting any model:

- every rule-layer ask: a `denyPaths` match, a call naming a protected path in a spelling only the redactor recognizes, the `.omp` gate, an over-cap action, and a mutating call with no extractable target;
- every rule, floor, classifier deny or classifier fail-closed result that `autoDeny: false` turned into an ask;
- an ask raised under a degraded policy, which withholds every model-originated allow;
- a fail-closed ask left by an unavailable fallback.

A classifier ask that did not cascade is put to `classifierFallbackModel`. In `enforce` mode only its explicit `allow` permits the call, and with no fallback configured, or one that cannot be resolved, the ask denies. In `shadow` mode the model is still called and its opinion is recorded in the audit `fallback` object with `effective: "deny"`, but the call denies whatever the model said.

A cascaded ask, one the second model has already ruled on, always denies when no human answers. Its only route to an allow is the [ADR-0004](adr/0004-classifier-fallback-cascade.md) carve-out that turns a demoted ask or deny plus a second-model `allow` into an ask for a human to decide.

Subagent notifications appear on the root UI with the label. Cancelling a subagent run closes its pending root dialog and blocks with `subagent-cancelled`; the second model is not consulted.

### `subagentAskTimeoutMs`

`subagentAskTimeoutMs` (positive integer, default `60000`) is the `"normal"`-mode deadline for the root dialog, measured from enqueue. Time spent queued behind another dialog counts. Root dialogs are serialized, so concurrent subagent asks are shown one at a time.

Set omp's `extensionHandlers.toolCallTimeoutMs` (in `config.yml`, default 30000, `OMP_HANDLER_TIMEOUT_DEFAULT_MS`) to at least `subagentAskTimeoutMs + 60000`. omp pauses a handler's active-work budget only for the session's own dialogs, so a subagent waiting on the root UI keeps spending it, and an expired budget blocks the call (`Extension … timed out`).

pi-verdict reads the effective budget on omp through the legacy `SettingsManager.create(cwd)`, which returns the calling session's settings while a handler runs. It takes the merged value omp enforces from its `rawValue`, falling back to the project layer over the global one when `rawValue` is absent. An unset, invalid or unreadable value counts as omp's default. A value that differs from the enforced one moves the close: a longer enforced budget closes the dialog early, and a shorter one lets omp block the call first ([host-contract.md](host-contract.md)).

A subagent dialog closes `HOST_BUDGET_MARGIN_MS` (3 s) before that budget ends, counted from the start of the handler, whenever that comes before `subagentAskTimeoutMs`. Its title shows the seconds left when the dialog opens, so time spent queued is not counted as left.

- When the budget ends the wait, the root UI shows `subagent ask expired before omp's handler timeout` with the value to set, and the call is denied as `subagent-expired` with a reason that names the budget and the setting to raise. The second model is not consulted, because too little of the budget remains for a model call.
- When the remaining window is under `MIN_SUBAGENT_DIALOG_MS` (2 s), no dialog opens and the call takes that same path at once.
- When `subagentAskTimeoutMs` ends the wait instead, the ask resolves without a human as described under `subagentGate`, with the second model bounded by the host budget less one second.

A root session with a UI and `subagentGate: "normal"` also warns once at session start when the budget is below `subagentAskTimeoutMs + 60000`. Root-session asks are not bounded this way, because omp pauses the budget for the handler's own dialog, and pi has no such budget. With `audit: true`, subagent asks record `subagent: { id, name, resolution }` (`human`, `timeout` or `auto`), and second-model resolutions record `fallback.triggeredBy: "subagent-ask"`.

## Audit, notifications and display

### `audit`

`audit: true` turns on the verdict audit log. It is off by default. Each gray-zone adjudication appends a JSONL record under `<agentDir>/verdicts/<sessionId>.jsonl`. The log keeps the 20 most recent session files (`AUDIT_KEEP_SESSIONS`).

A full record holds the timestamp, session, cwd, model, tool and input, action line, thinking level, transcript, raw response, verdict, reason, source and degraded status. A cascaded call may include a `fallback` object.

A rule-layer allow or deny appends a compact record instead: `kind: "rule"`, timestamp, session, tool, verdict and the id of the deciding rule, with no input, path or reason. The id is the rule's own, for example:

- a floor rule id such as `rm-recursive`, or `S0:<entry>` (`S0:ssh`, `S0:pem`), `S1`, `S3`;
- `self-protection`;
- `user-allow`, `user-deny`, `user-tools`, or a command rule id (`user-command:<name>`, `project-command:<name>`);
- `path-read`, `path-write`, `device` or `empty-command`.

A record whose producer names no rule shows `unlabeled`.

A rule-layer ask gets a full record that names its rule in `rule`. The ids include `deny-paths`, `deny-paths-spelling`, `gate-omp-dir`, `code-loading`, `over-cap`, `opaque`, a command rule id, and the floor rule id of an ask that `floorOverrides` softened. Protected-path asks are recorded with the matched path in `detail`.

Interactive asks record `userAnswer` and `answeredAt` after the confirm resolves. A headless ask records its effective deny immediately, and closing the session during a confirm loses that pending record. Records may contain protected-path plaintext, which stays local ([ADR-0002](adr/0002-deny-paths-deterministic-ask.md)).

Self-protection denies agent reads and writes to the directory regardless of this setting. The sink is append-only and fail-soft: write failures do not affect verdicts, and records never feed gate decisions. `/automode` shows the audit state and path while on, and the directory is created on the first record. In a checkout, `bun run replay` re-runs the recorded gray-zone calls against that build and prints counts by rule id.

### `notifyAllows`

`notifyAllows: true` surfaces every classifier allow as an info notification. The default `false` keeps passes silent. Mechanical passes never notify under this option. The debug switch is orthogonal: with both enabled, each classifier-allow notification still appears once. The key is config-only with new-session semantics.

### `footer`

`footer` (default `"full"`) sets the style of the footer status.

- `"full"` renders Nerd Font powerline blocks with gate state, risky settings (`floor off`, `subagent off`, `floor overrides N`), classifier model, verdict counters and badges.
- `"compact"` is one plain line.
- `"off"` clears the status.

The fallback model badge shows `↳ <id>·shadow|enforce`. `subagent off` is a warning badge, `subagent auto` is an info badge, and the default `subagent normal` shows no badge. Hosts whose theme lacks `bg` or `getBgAnsi` render compact. The footer never shows command or path text ([ADR-0002](adr/0002-deny-paths-deterministic-ask.md)). The key is editable from `/verdict`, and an invalid value warns and falls back to `"full"`.

### `toggleShortcut`

`toggleShortcut` rebinds the master-switch toggle key. `null` or an empty value disables it. The binding is not persisted.

## Project config and the editor

### Project config

The nearest `.pi/pi-verdict.json` (`.omp/pi-verdict.json` on omp) walking up from the cwd may override global settings for that session. The walk stops before home and before the agent tree's root.

A project config applies only while its approved content matches the recorded SHA-256. Edits prompt again, and legacy trust entries without a hash prompt once. The trust store is `<agentDir>/config/pi-verdict-trust.json`, and self-protection denies agent-side writes to it. Interactive sessions offer Trust, Not now and Never for undecided projects. Headless sessions and subagents ignore undecided configs, while subagents follow the main session's stored decision.

Only these keys may be overridden, each through its own narrowing direction ([ADR-0006](adr/0006-fork-posture-and-override-hardening.md) direction-table amendment):

| Key | A project config may |
|---|---|
| `deny`, `denyPaths` | Add entries (union with yours) |
| `commandRules` | Add rules, loaded beside yours under `project-command` ids; never remove one |
| `allow`, `tools`, `ignoreTools` | Keep only entries you also have (intersection) |
| `builtinDenyFloor`, `gateOmpDir`, `notifyAllows` | Set `true` only |
| `classifierFallbackMode` | Set `"shadow"` only |
| `subagentGate` | Set `"normal"` only |
| `subagentAskTimeoutMs` | Set a value strictly greater than your own effective value (both capped at `2^31-1` ms) |

A value that would widen the gate is ignored with a skipped-note, and your own value survives. Every other key stays user-only and is ignored with a warning: `floorOverrides`, `commandRuleFiles`, the classifier and EXPLAIN-GATE models, free-text `rules`, `toggleShortcut`, `autoDeny`, `audit`, `classifierMinConfidence`, `classifierFallbackModel` and `footer`.

### `/verdict` editor

`/verdict user` or `/verdict local` (bare `/verdict` asks) edits keys of the global or project file from the TUI. It covers the list keys `allow`, `deny`, `denyPaths`, `tools` and `rules`, the `gateOmpDir` on/off switch, and the `footer` style.

Only the edited key is rewritten (other keys, order and `_hint` are kept), and the session reloads the rules right after each save. A project list replaces the global one, so the first project-level add offers a copy of the global list, and `× Unset` drops the override. Editing a project file never trusts it: an untrusted project's edits are saved but not applied. A file that is not valid JSON, or whose list key is not an array (or `gateOmpDir` is not a boolean), is refused with a message, and you fix it by hand.

## Configuration errors and degraded policy

A configuration problem never disables the extension. When the file is missing, the gate writes the template and the first session runs with empty rules and the built-in floor on. When the file cannot be parsed or loaded, the session also runs with empty rules and the floor on, and a notification names the error.

The gate collects other problems and reports them in one warning at session start:

- an unknown key (named, with the file; its value is ignored);
- a regex that does not compile;
- an entry of the wrong type;
- a value outside its range or set (the key falls back to its default);
- the deprecated `ignoreTools`;
- the renamed `classifierFallbackConfidence` (ignored; use `classifierMinConfidence`).

A single string where `deny` or `denyPaths` expects a list is read as a one-element list, with a note, and keeps its protection.

A broken policy must never make the gate more permissive than a healthy one, so some problems also set `policyDegraded` ([ADR-0010](adr/0010-policy-degraded.md)). These set it:

- a config file that cannot be parsed, or an unexpected failure while loading;
- a trusted project config that cannot be parsed or whose top level is not an object;
- any skipped `deny` or `denyPaths` entry: a `deny` entry that is not a string or does not compile as a regex, a `denyPaths` entry that is not a non-empty string, or a value of either key that is neither a list nor a single string;
- a skipped command rule, in the user's config or a trusted project's: a rule with an invalid or unknown field, a duplicate name, a rule over a size cap, and a `commandRuleFiles` entry that cannot be read, does not parse or lies outside the rules directory.

A skipped `allow`, `tools` or cosmetic entry does not set it, because a dropped entry of those removes no protection. An untrusted or undecided project config is ignored without degrading the policy.

While the policy is degraded, every allow that a model would grant is withheld. The first classifier layer's allow and the fallback model's allow become an ask (a deny in a non-interactive session) with the source `degraded-policy`. In a subagent with no human to answer, the second model's allow is denied outright. User `allow` regexes and the `tools` exemption are suspended, so the calls they would have allowed go on to the classifier, whose allow is withheld. The built-in allowances for in-project reads and writes work as they do in a healthy session. Everything on the deny side is unchanged: the built-in floor, user `deny`, the command rules that loaded, `denyPaths`, `gateOmpDir`, self-protection, the over-cap ask and the opaque-call ask.

The state is named in the footer (a `policy degraded` badge), in `/automode`, in a suffix on every block reason, and in a warning at session start. Fix the file and start a new session. A `/verdict` save also reloads the rules, and the state clears once the file loads cleanly.

## Why no built-in allowlist?

Bypass testing of the rule layer ([writeup](../research/rule-layer-security-audit.md)) showed that allowlist robustness is very limited. The built-in layer only makes deny claims (the sound direction); allow claims are yours.

## Host notes (pi and oh-my-pi)

pi-verdict runs on both [pi](https://github.com/badlogic/pi-mono) and [oh-my-pi](https://github.com/can1357/oh-my-pi) (omp). The extension self-anchors to whichever agent tree it is installed in. On a dual-install machine the gate follows the extension copy's own location. The mere presence of `~/.omp` never redirects a pi run, and the reverse holds too.

Implementation details worth knowing if you hack on the extension:

- omp 18's `ModelRegistry` has no `complete` method, so the classifier resolves completion through the pi-ai compat module at the first gray-zone verdict (`@earendil-works/pi-ai/compat`, which omp's legacy compat layer rewrites to its bundled pi-ai). Resolution or call failures follow the usual fail-closed deny.
- Thinking control is sent in both hosts' native dialects (`thinkingEnabled` and `effort` for pi, `reasoning` and `disableReasoning` for omp). Each host reads its own fields and ignores the other's.
- omp installs npm plugins under `plugins/node_modules/<pkg>/` in its config root: under `<agentDir>/` up to omp 18.0, a sibling of `agent/` since omp 18.1. The user-rules config always lives under `<agentDir>/config/` on both layouts.
