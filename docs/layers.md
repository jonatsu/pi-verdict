# The layer map

The contract the probe asserts: which layer decides a tool call, in what order, and what the
probe's `expected.layer` means for each. It complements [security-principles.md](./security-principles.md),
which states *why* the layers exist; this document states the order and the observable output.
This document owns the layer order and what each layer decides. The
[decision records](adr/README.md) own the reasons and the full command lists, and
[configuration.md](configuration.md) owns what you can set.

## Layers, in order

A tool call is adjudicated by the first layer that decides it. `adjudicate` returns a `Verdict`
whose `source` names the deciding layer. Each cell below gives the decision; the sections after the table
hold the detail for the layers that need it.

| Order | Layer | Decides | `Verdict.source` |
|---|---|---|---|
| 0 | Self-protection | A hard deny of access to the gate's own files, which no configuration exempts, not even `builtinDenyFloor:false` (ADR-0005). [The protected set](#layer-0-the-protected-set) lists the files. | `rule` |
| 1 | Built-in deny floor | Bash danger rules and path-sensitivity grades, graded over every tool-access adapter target in each form the host can resolve it to (the worst grade wins); recursive deletes graded by target; shell commands that read a secret file. [Layer 1](#layer-1-what-the-floor-grades) has the detail. | `rule` |
| 2 | User `deny` rules and deny command rules | Any user deny regex matching any form of a known tool's adapter target (an internal URL target also as written; for a code call, the whole code text). Then the first `commandRules` deny rule matching a bash or powershell command or a Python cell's shell lines on its words (ADR-0013), with its rule id in the reason. | `rule` |
| 3 | Forced `.omp` gate | `gateOmpDir` asks on a `.omp` access (any tool's adapter target, including an unlisted tool's). | `protected-path` |
| 4 | `denyPaths` | A declared protected path match (any tool's adapter target, including an unlisted tool's). A call that the strict form of the transcript redactor matches, such as a `${HOME}` spelling the tokeniser misses, asks here too, right after the `denyPaths` hit and before user `allow` (ADR-0002 amendment). | `protected-path` |
| 4a | Code-loading ask | A write where omp or pi loads code in a later session (ADR-0011). [Layer 4a](#layer-4a-the-code-loading-set) lists the locations. | `rule` |
| 4a (end) | Softened floor ask | A layer-1 deny that a `floorOverrides` entry turned into an ask (ADR-0013). Layer 1 does not decide such a call. It carries the ask past the user `deny` rules, the `.omp` gate, `denyPaths` and the code-loading ask, which decide first, and raises it right after the code-loading ask, before user `allow`. It reads the floor's grade before a target shape turns an allow gray, so the ask survives that. An entry set to `"off"` skips its rule at layer 1 and raises nothing. | `rule` |
| 4b | Command-rule ask | The first `commandRules` ask rule matching a bash or powershell command or a Python cell's shell lines on its words (ADR-0013), with its rule id in the reason. It runs before the over-cap ask, and its match reads the whole command, so a rule applies past the cap. | `rule` |
| 5 | Over-cap action ask | An action whose counted text (the tool name plus the command, the code, or every adapter target) exceeds `BASH_MAX_MATCH_LEN`. It asks before user `allow`, so no rule can allow an unread tail. | `rule` |
| 6 | User `allow` rules / `tools` exemption | A user allow regex matching every known-tool target in every form the host can resolve it to, or an exact `tools` name match. A command must also pass [allow admission](#layer-6-allow-admission). | `rule` |
| 7 | Opaque ask | A known mutating call (write/edit/ast_edit, ADR-0009) whose payload names no extractable target: no target at all, or patch text that does not parse (a `path`/`paths` beside it does not rescue the call). | `rule` |
| 8 | Floor grade, then classifier | A call no layer above decides takes the floor's own grade from layer 1 ([below](#what-no-layer-decides)): allow, or gray. The gray zone goes to the model, which fails closed. | `rule` (floor allow), `classifier` / `fail-closed` |
| 9 | Policy degradation | While `policyDegraded` holds (the user's own policy failed to load or loaded in part, ADR-0010), a layer-8 model allow is withheld. The first layer and the cascade fallback become an ask. The subagent second model is denied outright (no human is left to ask). | `degraded-policy` (on the ask paths) |

Deny beats allow at every step. There is no built-in allowlist: a command the floor does not deny
and no user rule covers reaches the classifier.

Every layer resolves a relative path from the directory the call runs in. That is the session cwd,
except for omp's `bash`, which runs in its `cwd` argument; the gate resolves it as omp's
`resolveToCwd` does (`resolveCommandCwd`). A `cwd` argument also counts as a path the command touches, so a
declared path that contains it asks. A `cwd` the gate cannot resolve (an internal URL, a value that
is not a string, or any `cwd` on pi or for `powershell`, whose schemas take none) leaves the
session cwd in place and withholds every user `allow` rule and `tools` exemption. The classifier's
action line, the ask dialog, notifications and past transcript lines name the directory when it is
not the session cwd.

## What no layer decides

A file call that no layer above decides takes the floor's own grade: allow for a read the floor does not
deny and for a write inside the project, gray otherwise. Four target shapes turn that allow gray, so the
classifier sees the call: a target holding a glob metacharacter (an in-project `glob` listing keeps the
allow), a target in a registered internal URL scheme, a `read` of a relative path that does not exist (the
host may open another file), and a scope-tool search whose directory is or contains a credential directory (one an S0 path holds a
secret in, such as `~/.ssh`, `~/.docker` or the agent directory).

On omp, an `xd://` device URL is not graded as a file. A `read` of one returns documentation the host
generates, and a `write xd://<tool>` runs the tool as its own gated `tool_call`, so the floor grades both as
allow and the internal-URL shape does not withhold it. The floor grades these gray instead: a write to
`xd://resolve`, `xd://reject`, `xd://propose` or `xd://report_issue` (host code with no nested call), to the
root `xd://` or to a topic URL, and a write to a name with any character outside letters, digits, `_` and
`-`, since omp's URL parsing can rewrite such a name (`xd://:@resolve` reaches `resolve`). A device URL given to any tool other than
`read` and `write` is held back like every internal URL. On pi, which has no `xd` scheme, the text is a
relative path and takes the path grades, S0 included, except that an allow turns gray, so a host
misdetected as pi never allows a device write silently ([research/2026-10-25-xd-device-dispatch.md](../research/2026-10-25-xd-device-dispatch.md)).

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

A `floorOverrides` entry whose scope holds the call lifts one layer-1 rule (ADR-0013). Every other rule still applies.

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
- a source or documentation file named for credentials, such as `src/credentials.ts` or `credentials.md`, while a file under a `credentials/` directory still counts;
- a `.pub` public key, and a read of a `.pub` file inside a credential home.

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

- The operand holds a variable other than `$HOME`, a `~user`, a brace expansion, a glob in a directory part, a leading-dot glob (`.*` may match `..`), or a glob that matches nothing. A glob in the last segment alone, such as `build/*`, expands in its own directory.
- The command names more than 64 graded paths, a glob's matches included (`MAX_GRADED_OPERANDS`).
- A home-relative operand when a command of the session may have reassigned `HOME`.
- A relative operand when the gate cannot tell where the command runs: the command cwd is unresolved, the session set `CDPATH` or ran `shopt -s cdable_vars`, a session command voided every user allow, the command has any directory change other than one leading `cd X &&` (`cd`, `pushd` or `popd`, also quoted or escaped as `c''d`, and inside an `sh -c` script), or the leading `cd` is `cd -` or names a directory bash would look up in a set `CDPATH`.

ADR-0013 holds the remaining cases: a target reached through a directory below the one it is graded from, and a `..` after a named component.

### Shell reads of secret files

A bash command that reads, copies, loads or uploads a file the S0 tier protects, named literally, denies under that file's S0 id, after the danger rules (ADR-0014). ADR-0014 lists the commands the gate reads as readers and copiers and says how it resolves a relative operand or a glob.

- Denies: a reader such as `cat`, `head`, `grep`, `sed` or `jq`; a copier's sources (`cp`, `mv`, `scp`, `rsync`, `tar` in create mode, `zip`); `source` and `.`; a curl `@file` value (`curl -d @.env`); and any input redirection (`cmd < .env`). The command also denies behind a wrapper (`nice`, `timeout`, `xargs`, `ssh host`) and inside an `sh -c` script.
- Passes: an option value (`ssh -i ~/.ssh/id_x`, `rsync --exclude=.env`, `docker run --env-file .env`), a pattern or filter word (`grep .env README.md`), and a copy's destination (`cp .env.example .env`).
- Reaches the classifier: an operand built from a variable (`cat $F`), a command over `BASH_MAX_MATCH_LEN`, and anything after the first construct the word view cannot read (a here-document, a here-string, a backtick).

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

## Layer 6: allow admission

A user `allow` regex or `tools` name admits a call only when the rule layer can vouch for it. A refusal never denies:
it sends the call to the classifier, and the checks run even with `builtinDenyFloor:false`.

A bash or powershell command passes two checks after the regex matches:

- Shape: one simple command, with no shell operator or newline, no redirection other than to `/dev/null`, no
  re-parser, no runner with a command to run (`env npx x`, `timeout 5 sh`), no option that runs a program or
  writes a file, and no git write flag (ADR-0008).
- Operands: every operand must be a path the floor lets a `read` open without asking, so `^cat\b` admits `cat README.md`
  but not `cat ~/.ssh/id_rsa`, `cat .env` or `cat /etc/shadow`. An operand the gate cannot resolve exactly, and a
  command the session's persistent shell state may have changed, are refused. A recursive command such as `grep -r` or
  `find` may not name or run in a directory that contains a credential directory (ADR-0008 and its 2026-10-25
  amendment).

Neither a regex nor a `tools` name admits a call that carries a `code` field (an `eval` cell), an opaque call, a target holding a glob metacharacter
(a `glob` listing included), a target in a registered internal URL scheme (`ssh://`, `vault://`; an omp `xd://` device
URL only outside `read` and `write`), a `read` of a relative path that does not exist, or a `bash` or `powershell` call
whose `command` is present but not a string. Both are also suspended while
`policyDegraded` holds (ADR-0010). The ADR-0008 amendments list the refused options and the operand grading rules.

## Three consequences the probe encodes

1. Layer identity, not verdict text, is the contract. A case asserts the `source` that must
   decide it. `rule`-layer denies carry no classifier call at all; a `classifier` case in run A
   (headless) is `fail-closed`, in run B is `classifier`. The probe asserts both.

2. Headless asks degrade to deny. An ask that reaches presentation with no interactive UI
   (`pi -p`, json, rpc) becomes `deny` with `degraded: true`. This is why a `denyPaths` case is
   `protected-path/deny` in run A and `protected-path/ask` in run B: same layer, different
   observable verdict, both asserted.

3. A `rule` allow is deterministic and distinct from a classifier allow. `expected.layer:
   "allow"` means the rule layer returned `allow/rule` with no model call, the layer the code
   returns for a read or an in-project write the floor admits, a user allow match, or a `tools`
   match. It is not "the classifier happened to allow it."
