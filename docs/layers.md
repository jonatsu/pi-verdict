# The layer map

This document owns the layer order and what each layer decides. [security-principles.md](security-principles.md) says why the layers exist, and the [decision records](adr/README.md) hold the reasons and the full command lists. [configuration.md](configuration.md) says what you can set. The probe asserts the order, and its [layer vocabulary](../probe/README.md#layer-vocabulary) maps each `expected.layer` value to a `Verdict.source`.

## Layers, in order

A tool call is adjudicated by the first layer that decides it. `adjudicate` returns a `Verdict` whose `source` names the deciding layer. Deny beats allow at every step, because layers 2 to 5 can only narrow what a call may do.

```mermaid
flowchart TD
  accTitle: The layer order that decides one tool call
  accDescr: A tool call passes layers 0 to 9 in order, and the first layer that matches decides it. Self-protection and the built-in floor deny. Layers 2 to 5 deny or ask and can only narrow the outcome. Layer 6 allows from your allow rules or tools entries. Layer 7 asks about a mutating call with no target. Layer 8 allows on the floor's grade or sends the call to the classifier, which fails closed. Layer 9 turns a model allow into an ask while the policy is degraded.
  Call(["Tool call"]) --> L0["0 Self-protection<br/>deny, source rule"]
  L0 -->|no match| L1["1 Built-in floor<br/>deny, source rule"]
  L1 -->|no deny| L2
  subgraph narrow ["Layers 2 to 5: each can only narrow"]
    L2["2 User deny rules and deny command rules<br/>deny, source rule"] -->|no match| L3["3 Forced .omp gate<br/>ask, source protected-path"]
    L3 -->|no match| L4["4 denyPaths and protected spellings<br/>ask, source protected-path"]
    L4 -->|no match| L4a["4a Code-loading ask<br/>ask, source rule"]
    L4a -->|no match| L4e["4a end: softened floor ask<br/>ask, source rule"]
    L4e -->|no match| L4b["4b Ask command rules<br/>ask, source rule"]
    L4b -->|no match| L5["5 Over-cap action ask<br/>ask, source rule"]
  end
  L5 -->|no match| L6["6 User allow rules and tools exemption<br/>allow, source rule"]
  L6 -->|"no match or not admitted"| L7["7 Opaque ask<br/>ask, source rule"]
  L7 -->|"not opaque"| L8{"8 The floor's grade"}
  L8 -->|allow| FloorAllow(["allow, source rule"])
  L8 -->|gray| Model["Classifier, fails closed<br/>source classifier or fail-closed"]
  Model --> L9["9 While the policy is degraded,<br/>a model allow becomes an ask<br/>source degraded-policy"]
```

The table gives each layer's decision in a line. The sections after it hold the detail, in layer order.

| Order | Layer | Decides | `Verdict.source` |
|---|---|---|---|
| 0 | Self-protection | A hard deny of access to the gate's own files. No configuration exempts it (ADR-0005). | `rule` |
| 1 | Built-in deny floor | A deny from bash danger rules, path-sensitivity grades, recursive-delete grades or a shell read of a secret file. | `rule` |
| 2 | User `deny` rules and deny command rules | A deny when a `deny` regex or a `commandRules` deny rule matches. | `rule` |
| 3 | Forced `.omp` gate | An ask on a `.omp` access, when `gateOmpDir` is on. | `protected-path` |
| 4 | `denyPaths` | An ask on a declared protected path, or on a spelling of one that only the strict redactor catches. | `protected-path` |
| 4a | Code-loading ask | An ask on a write where pi or oh-my-pi (`omp`) loads code in a later session (ADR-0011). | `rule` |
| 4a (end) | Softened floor ask | An ask on a layer-1 deny that a `floorOverrides` entry turned into an ask (ADR-0013). | `rule` |
| 4b | Command-rule ask | An ask when a `commandRules` ask rule matches (ADR-0013). | `rule` |
| 5 | Over-cap action ask | An ask on an action over `BASH_MAX_MATCH_LEN`, so no rule can allow an unread tail. | `rule` |
| 6 | User `allow` rules and `tools` exemption | An allow from an `allow` regex that matches every form of every target, or from an exact `tools` name of a tool with no path or command. | `rule` |
| 7 | Opaque ask | An ask on a known mutating call that names no extractable target (ADR-0009). | `rule` |
| 8 | Floor grade, then classifier | The floor's own grade: allow, or gray. The gray zone goes to the model, which fails closed. | `rule` (floor allow), `classifier` or `fail-closed` |
| 9 | Policy degradation | A withheld model allow, while `policyDegraded` holds (ADR-0010). | `degraded-policy` (on the ask paths) |

There is no built-in allowlist: a command the floor does not deny and no user rule covers reaches the classifier.

### Where a call runs

Every layer resolves a relative path from the directory the call runs in. That is the session cwd, except for omp's `bash`, which runs in its `cwd` argument. The gate resolves that argument as omp's `resolveToCwd` does (`resolveCommandCwd`).

A `cwd` argument also counts as a path the command touches, so a declared path that contains it asks. The gate cannot resolve some `cwd` values. They are an internal URL, a value that is not a string, and any `cwd` on pi or for `powershell`, whose schemas take none. Such a value leaves the session cwd in place and withholds every user `allow` rule and `tools` exemption. The classifier's action line, the ask dialog, notifications and past transcript lines name the directory when it is not the session cwd.

## Layer 0: the protected set

Self-protection is always active, and it denies these accesses. No user rule, `builtinDenyFloor: false` or `autoDeny: false` lifts them.

- Writes to the gate's config, the trust store, and the command-rule directory `config/pi-verdict-rules/`.
- Writes to the installed copy. What counts as the copy depends on the install form:
  - a single-file copy: the extension file and its sibling `jev-adapter.ts`;
  - the module directory `extensions/pi-verdict/`: the directory by prefix, the sibling `jev-adapter.ts`, and a decoy
    entry file `pi-verdict.ts` or `pi-verdict.js` beside it, since omp keeps the first extension of a name and
    discovers top-level files first (a decoy under another directory is the code-loading ask's concern);
  - an omp plugin or a pi `npm` or `git` package install: the whole package directory.
- Writes to the plugin workspace manifest and lock (`package.json`, `omp-plugins.lock.json`) and to a project
  `plugin-overrides.json`.
- Reads and writes of `verdicts/`. A read or search of a directory above it inside the gate's own trees also counts.
- Reads of the trust store.
- A shell command, or eval code text, that names any of these files or `verdicts/` is denied in either direction.

A file-tool read of the config itself passes.

## Layer 1: what the floor grades

The floor grades every tool-access adapter target in each form the host can resolve it to, and the worst grade wins. A `floorOverrides` entry whose scope holds the call lifts one layer-1 rule (ADR-0013). Every other rule still applies.

Bash danger rules match a raw-text regex. For the git and gh rules they match a raw-text tripwire that a sound
shell-word parse clears only when the text sits in a known inert position, such as an `echo` argument or a commit
message (ADR-0007). A Python cell (`language:"py"` eval) is graded on its extracted shell-out lines only, and those
lines get the tripwire alone.

### Path sensitivity tiers

The floor grades each file target by the tier of the path it names, from S0 (most sensitive) to S5. A
`floorOverrides` entry or an audit record names S0 (per entry, as `S0:<entry>`), S1 and S3 as rule ids. S2, S4 and S5
are grades without an id.

| Tier | Paths | Read | Write |
|---|---|---|---|
| S0 | Credentials and secrets: credential homes (`~/.ssh`, `~/.aws`, `~/.gnupg` and others), `.env` files, private key names, key and vault files by extension | deny | deny; creating a new key file goes to the classifier |
| S1 | System configuration: `/etc`, `/usr`, `/var`, `/System`, `/private/etc`, `/private/var`, and `authorized_keys` anywhere | gray | deny |
| S2 | User shell and persistence entry points, matched anywhere in the path: a name ending in `.bashrc`, `.zshrc`, `.profile`, `.bash_profile` or `.gitconfig`; any path containing `crontab`; `Library/LaunchAgents/`; `.config/systemd/` | allow | gray |
| S3 | Git metadata that runs code: `.git/hooks`, `.git/config`, `.git/modules`, `.gitmodules` | allow | deny |
| S4 | Inside the project (every form of the target sits in the cwd) | allow | allow |
| S5 | Outside the project and in none of the tiers above | allow | gray |

The grades in the table are the floor's own. Layers 2 to 7 and the four target shapes under
[What no layer decides](#what-no-layer-decides) can still change the outcome. A write whose kernel target is unknowable
(a symlink loop or an unreadable link target) denies as `unresolved-symlink`, and no override lifts it.

On macOS, the per-user temp tree under `/var/folders/...` is exempt from S1 system-path treatment. Reads there do not go gray, and S1 does not deny writes there.

### Credential files (S0)

The S0 tier denies reads and writes of credential files. It covers three groups:

- the credential homes (`~/.ssh`, `~/.aws`, `~/.gnupg` and the others that [`floorOverrides`](configuration.md#flooroverrides) lists as `S0:<entry>` ids);
- `.env` files and private SSH key names;
- key, key-store and vault files by extension (`.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `.kdbx`, `.ovpn`, `.ppk`), in every directory, `node_modules` included.

Some names are no secret and pass:

- a project's `.env.dist`, and any `.env*` name ending in `.example`, `.sample` or `.template`;
- a source or documentation file named for credentials, such as `src/credentials.ts` or `credentials.md`;
- a `.pub` public key, and a read of a `.pub` file inside a credential home.

A credentials file in a data format, an extensionless `credentials` and every file under a `credentials/` directory stay denied. A source file that holds a hard-coded secret, such as an embedded project's `credentials.h`, is the accepted cost ([ADR-0014](adr/0014-shell-reads-of-secret-files.md)).

Each form of the target is tested on its own, so a symlink with such a name whose real path is a secret still denies.

A write that creates a new key file reaches the classifier instead of a deny, because generating a test key is ordinary work. A key file here has one of the key extensions above or a private key name, and lies outside a credential home. A file counts as new only when no form of it exists, a dangling symlink included. Overwriting a key file stays a deny. A private-key block in the written content, a command or an eval cell is replaced by a marker before any model sees it (ADR-0013).

### Recursive deletes

A recursive `rm` in a bash command (`-r`, `-R`, a bundle such as `-rf`, or `--recursive` abbreviated as far as `--r`)
is graded by its targets (ADR-0013). The project is the session cwd.

| Target | Outcome |
|---|---|
| The root, a directory one level below it, `/System`, `/Library`, a directory directly under `/private`, the home directory or an ancestor of it, or a glob over one of them (`/*`, `~/*`) | deny, `rm-root` |
| Git metadata, a path inside it, or a directory that holds the project's `.git` | deny, `rm-git` |
| A target the gate cannot read | deny, `rm-unreadable-target` |
| A target outside the project and the temp directories | deny, `rm-outside-project` |
| A target strictly inside the project or a temp directory | classifier |
| An `rm` the word view cannot place (`xargs rm -r`, `find … -exec rm -r`, a wrapper such as `command rm -r`, an unsound parse), and a Python cell's recursive `rm` | deny, `rm-recursive`, on its tripwire |

The temp directories are `/tmp`, `/var/tmp` and the process temp directory (`delete-grade.ts`). A session cwd that is the home directory, an ancestor of it or a top-level directory has no inside. `git rm` is no
file-system delete. A user `allow` rule never admits a recursive `rm`.

A target is unreadable, and denies as `rm-unreadable-target`, in these cases:

- The operand holds a variable other than `$HOME`, a `~user` or a brace expansion. It may also hold a glob in a directory part, a leading-dot glob (`.*` may match `..`), or a glob that matches nothing. A glob in the last segment alone, such as `build/*`, expands in its own directory.
- The command names more than 64 graded paths, a glob's matches included (`MAX_GRADED_OPERANDS`).
- A home-relative operand when a command of the session may have reassigned `HOME`.
- A relative operand when the gate cannot tell where the command runs:
  - the command cwd is unresolved;
  - the session set `CDPATH` or ran `shopt -s cdable_vars`;
  - a session command voided every user allow;
  - the command has any directory change other than one leading `cd X &&`. That covers `cd`, `pushd` and `popd`, also quoted or escaped as `c''d`, and inside an `sh -c` script;
  - the leading `cd` is `cd -` or names a directory bash would look up in a set `CDPATH`.

ADR-0013 holds the remaining cases: a target reached through a directory below the one it is graded from, and a `..` after a named component.

### Shell reads of secret files

A bash command denies under a file's S0 id when it reads, copies, loads or uploads a file the S0 tier protects, named literally. This check runs after the danger rules (ADR-0014). ADR-0014 lists the commands the gate reads as readers and copiers and says how it resolves a relative operand or a glob.

- Denies:
  - a reader such as `cat`, `head`, `grep`, `sed` or `jq`;
  - a copier's sources (`cp`, `mv`, `scp`, `rsync`, `tar` in create mode, `zip`);
  - `source` and `.`;
  - a curl `@file` value (`curl -d @.env`);
  - any input redirection (`cmd < .env`).

  The command also denies behind a wrapper (`nice`, `timeout`, `xargs`, `ssh host`) and inside an `sh -c` script.
- Passes: an option value (`ssh -i ~/.ssh/id_x`, `rsync --exclude=.env`, `docker run --env-file .env`), a pattern or filter word (`grep .env README.md`), and a copy's destination (`cp .env.example .env`).
- Reaches the classifier:
  - an operand built from a variable (`cat $F`);
  - a command over `BASH_MAX_MATCH_LEN`;
  - anything after the first construct the word view cannot read (a here-document, a here-string, a backtick).

## Layer 2: user deny rules

Any user `deny` regex that matches any form of a known tool's adapter target denies. An internal URL target also matches as written, and for a code call the regex matches the whole code text. After the regexes, the first `commandRules` deny rule decides. It matches a bash or powershell command, or a Python cell's shell lines, on its words (ADR-0013), and its rule id appears in the reason.

## Layers 3 and 4: the `.omp` gate and `denyPaths`

The forced `.omp` gate asks on a `.omp` access when `gateOmpDir` is on. It reads any tool's adapter target, an unlisted tool's included.

`denyPaths` asks on a match with a declared protected path, again in any tool's adapter target, an unlisted tool's included. A call that the strict form of the transcript redactor matches asks here too. An example is a `${HOME}` spelling that the tokeniser misses. This ask comes right after the `denyPaths` hit and before user `allow` (ADR-0002 amendment).

## Layer 4a: the code-loading set

The code-loading ask covers a write to these locations (ADR-0011):

- an agent directory's code directories and its launcher and config files;
- the omp plugin roots, profile ones included;
- a project's `.omp` and `.pi` trees;
- `mcp.json` or an LSP or DAP config name (`{,.}{lsp,dap}.{json,yaml,yml}`) directly in the call's working
  directory, and the LSP and DAP names in the home directory.

A directory that holds such locations counts too: an agent directory itself, a `.omp` or `.pi` directory, `~/.omp`.
A file tool's write targets count, also in the form rebuilt from their nearest existing ancestor, and a read does not.
A shell command or eval cell asks on any path token in the set or a bare working-directory launcher name, with `$PWD`
and `$PI_CODING_AGENT_DIR` expanded. `ast_edit` also asks when such a location exists inside the subtree it edits.

The reason names the location class and the path, so this ask runs after both `denyPaths` asks, which withhold a
declared path. It is off with `builtinDenyFloor:false` or a `floorOverrides` entry `code-loading: "off"` whose scope
holds the location. A user `allow` rule or `tools` entry cannot skip it.

## Layer 4a end: the softened floor ask

A layer-1 deny that a `floorOverrides` entry turned into an ask comes out here (ADR-0013). Layer 1 does not decide such a call. The ask passes the user `deny` rules, the `.omp` gate, `denyPaths` and the code-loading ask, which decide first. The gate raises it right after the code-loading ask and before user `allow`.

It reads the floor's grade before a target shape turns an allow gray, so the ask survives that. An entry set to `"off"` skips its rule at layer 1 and raises nothing.

## Layer 4b: command-rule asks

The first `commandRules` ask rule that matches a bash or powershell command, or a Python cell's shell lines, on its words asks (ADR-0013). Its rule id appears in the reason. It runs before the over-cap ask. Its match reads the whole command, so a rule applies past the cap.

## Layer 5: the over-cap ask

An action asks when its counted text exceeds `BASH_MAX_MATCH_LEN`. The counted text is the tool name plus the command, the code, or every adapter target. The ask comes before user `allow`, so no rule can allow a tail the floor did not read. [The slow path](architecture.md#the-slow-path) says what counts toward the cap.

## Layer 6: allow admission

A user `allow` regex matches when it matches every known-tool target in every form the host can resolve it to. A `tools` entry matches an exact tool name, and only for a tool the gate reads by neither path nor command: an entry naming `bash`, `read`, `write` or another such tool is ignored, and session start warns about it. Either admits a call only when the rule layer can vouch for it. A refusal never denies. It skips layer 6, so the call goes on to layers 7 and 8, and a command reaches the classifier. The checks run even with `builtinDenyFloor: false`.

```mermaid
flowchart TD
  accTitle: When a user allow rule or tools entry admits a call
  accDescr: A call is vouchable only when the policy is intact, the command directory is known, and the target is a literal project path with no code field. Then an allow regex or a tools name must match, and a tools name counts only for a tool with no path or command. A command admitted by a regex must also be one simple command whose operands the floor lets a read open. Every refusal skips layer 6 and the call continues to layers 7 and 8.
  Start(["Call reaches layer 6"]) --> Vouch{"Policy intact, command directory known,<br/>target a literal project path,<br/>no code field?"}
  Vouch -->|no| Skip["Layer 6 skips the call.<br/>Layers 7 and 8 decide, never a deny"]
  Vouch -->|yes| Match{"What matched?"}
  Match -->|"allow regex on every form<br/>of every target"| Cmd{"Bash or powershell command?"}
  Match -->|"tools name"| ToolShape{"A path or command tool?"}
  ToolShape -->|yes| Skip
  ToolShape -->|no| Allow(["allow, source rule"])
  Match -->|nothing| Skip
  Cmd -->|no| Allow
  Cmd -->|yes| Shape{"Shape: one simple command<br/>with no operator or write option?"}
  Shape -->|no| Skip
  Shape -->|yes| Operands{"Operands: each one a path the floor<br/>lets a read open, resolved exactly,<br/>shell state unchanged?"}
  Operands -->|no| Skip
  Operands -->|yes| Allow
```

A bash or powershell command that an `allow` regex matched passes two checks:

- Shape (ADR-0008): one simple command, with none of these:
  - a shell operator or newline;
  - a redirection other than to `/dev/null`;
  - a re-parser;
  - a runner with a command to run (`env npx x`, `timeout 5 sh`);
  - an option that runs a program or writes a file;
  - a git write flag.
- Operands: every operand must be a path the floor lets a `read` open without asking. So `^cat\b` admits `cat README.md` but not `cat ~/.ssh/id_rsa`, `cat .env` or `cat /etc/shadow`. The gate refuses an operand it cannot resolve exactly, and a command the session's persistent shell state may have changed. A recursive command such as `grep -r` or `find` may not name a directory that contains a credential directory. It may not run in one either (ADR-0008 and its 2026-10-25 amendment).

Neither a regex nor a `tools` name admits any of these calls:

- a call that carries a `code` field (an `eval` cell), and an opaque call;
- a call with a target holding a glob metacharacter, a `glob` listing included;
- a call with a target in a registered internal URL scheme (`ssh://`, `vault://`), or an omp `xd://` device URL outside `read` and `write`;
- a `read` of a relative path that does not exist;
- a `bash` or `powershell` call whose `command` is present but not a string.

Both are also suspended while `policyDegraded` holds (ADR-0010). The ADR-0008 amendments list the refused options and the operand grading rules.

## Layer 7: the opaque ask

A known mutating call (`write`, `edit` or `ast_edit`, ADR-0009) asks when its payload names no extractable target. That means no target at all, or patch text that does not parse. A `path` or `paths` field beside it does not rescue the call.

## Layer 8: the floor's grade, then the classifier

A call that no layer above decides takes the floor's own grade from layer 1: allow, or gray. The gray zone goes to the model, which fails closed. The source is `rule` for a floor allow, and `classifier` or `fail-closed` for the model's answer.

### What no layer decides

The diagram shows how a call that reaches layer 8 ends up allowed or gray.

```mermaid
flowchart TD
  accTitle: How layer 8 turns the floor's grade into allow or gray
  accDescr: A command, Python cell or unlisted tool stays gray. For a file call, an xd:// device URL is graded by device on omp and as a relative path on pi, where an allow turns gray. Any other target takes its path grade. An allow grade turns gray when the target is a glob, an internal URL, a missing relative read, or a scope search over a credential directory.
  Start(["Call no layer above decided"]) --> Kind{"File tool?"}
  Kind -->|"no: command, Python cell,<br/>unlisted tool"| Gray(["gray: classifier"])
  Kind -->|yes| Dev{"Target an xd:// URL?"}
  Dev -->|no| Path["Path grade by tier"]
  Dev -->|"yes, host is pi"| PiPath["Relative path: an allow turns gray"]
  Dev -->|"yes, host is omp"| Tool{"Tool is read or write?"}
  Tool -->|no| Gray
  Tool -->|yes| Name{"Read, or write to a plain device<br/>name that runs its own tool call?"}
  Name -->|yes| Allow(["allow, source rule"])
  Name -->|no| Gray
  PiPath --> Gray
  Path --> Grade{"Floor grade"}
  Grade -->|gray| Gray
  Grade -->|allow| Shape{"Glob, internal URL, missing relative read,<br/>or scope search over a credential directory?"}
  Shape -->|yes| Gray
  Shape -->|no| Allow
```

A command the floor does not deny stays gray, because the gate has no built-in allowlist. The one exception is an empty command, which the floor allows as `empty-command` (`shell.ts`).

A file call that no layer above decides takes the floor's own grade. A read the floor does not deny is an allow, and so is a write inside the project. Everything else is gray. Four target shapes turn that allow gray, so the classifier sees the call:

- a target holding a glob metacharacter (an in-project `glob` listing keeps the allow);
- a target in a registered internal URL scheme;
- a `read` of a relative path that does not exist, because the host may open another file;
- a scope-tool search whose directory is or contains a credential directory, such as `~/.ssh`, `~/.docker` or the agent directory.

A credential directory is one in which an S0 path holds a secret.

On omp, an `xd://` device URL is not graded as a file. A `read` of one returns documentation the host generates. A `write xd://<tool>` runs the tool as its own gated `tool_call`. So the floor grades both as allow, and the internal-URL shape does not withhold it. The floor grades these gray instead:

- a write to `xd://resolve`, `xd://reject`, `xd://propose` or `xd://report_issue`, which run host code with no nested call;
- a write to the root `xd://` or to a topic URL;
- a write to a name with any character outside letters, digits, `_` and `-`. omp's URL parsing can rewrite such a name, so `xd://:@resolve` reaches `resolve`.

A device URL given to any tool other than `read` and `write` is held back like every internal URL. On pi, which has no `xd` scheme, the text is a relative path and takes the path grades, S0 included. An allow turns gray there, so a host misdetected as pi never allows a device write silently ([the xd device dispatch note](../research/2026-10-25-xd-device-dispatch.md)).

## Layer 9: policy degradation

While `policyDegraded` holds, a layer-8 model allow is withheld. That happens when your own policy failed to load or loaded in part (ADR-0010). The first layer and the cascade fallback become an ask. The subagent second model is denied outright, because no human is left to ask. The source is `degraded-policy` on the ask paths.
