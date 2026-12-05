# Accepted residuals

A residual is a gap the gate knows about and leaves open on purpose. This page lists each one in a line and links the record section that accepts it. The records give the reasons and name an OS-level sandbox as the backstop. [security-principles.md](security-principles.md) says why the gate is not a sandbox.

Most residuals only send a call to the classifier, which fails closed. The record of each residual says what happens to the call. A spelling that is not listed here is a candidate security report: follow [SECURITY.md](../SECURITY.md).

## denyPaths and transcript redaction

[ADR-0002](adr/0002-deny-paths-deterministic-ask.md) accepts these:

- Command substitution, base64-embedded paths and external script contents produce no `denyPaths` hit, and the classifier's existence hint is the backstop ([Consequences](adr/0002-deny-paths-deterministic-ask.md#consequences)).
- MCP and custom tools bypass the path extractor, so the bypass surface is reduced, not eliminated ([Consequences](adr/0002-deny-paths-deterministic-ask.md#consequences)).
- Transcript redaction is literal, so a protected path behind command substitution, base64 or an archive is not redacted ([redaction amendment](adr/0002-deny-paths-deterministic-ask.md#amendment-2026-10-05-transcript-redaction-of-past-tool-calls)).

## The jev classifier and the cascade

[ADR-0003](adr/0003-jev-decisions-adapter.md) and [ADR-0004](adr/0004-classifier-fallback-cascade.md) accept these:

- The `denyPaths` existence hint does not reach jev, though the declared paths stay rule-enforced before the classifier ([ADR-0003, known limitations](adr/0003-jev-decisions-adapter.md#known-limitations)).
- jev does not treat the transcript as hostile by default, so its prompt-injection resistance is weaker than the LLM backend's ([ADR-0003, known limitations](adr/0003-jev-decisions-adapter.md#known-limitations)).
- A cascade raises resolution but is no injection defense, because both layers read the same transcript ([ADR-0004, known limitations](adr/0004-classifier-fallback-cascade.md#known-limitations)).

## Self-protection

[ADR-0005](adr/0005-self-protection-layer-restored.md) accepts these:

- Command text built at runtime (variables, `$()`, `printf`, a hardlink) can evade the bash side, so the guarantee lives on the path-shaped tools ([hardening amendment](adr/0005-self-protection-layer-restored.md#amendment-2026-10-04-self-protection-hardened-after-review)).
- On omp, a planted `<root>/<dir>/package.json` that names its own `pi-verdict.ts` still shadows a copy install ([layout amendment](adr/0005-self-protection-layer-restored.md#amendment-2026-10-24-module-directory-layout-and-package-installs)).
- Project-scope pi installs and the legacy global npm root sit outside the agent directory and are not protected ([layout amendment](adr/0005-self-protection-layer-restored.md#amendment-2026-10-24-module-directory-layout-and-package-installs)).

## The git and gh danger rules

[ADR-0007](adr/0007-monotone-floor.md) accepts these, each of which can only clear a floor deny to the classifier ([git and gh amendment](adr/0007-monotone-floor.md#amendment-2026-10-25-the-git-and-gh-danger-rules)):

- A redirection to a descriptor that an earlier call opened (`>&3`).
- A planted program that passes the basename check (`./echo`, `/x/grep`).
- An alias set in the same command (`shopt -s expand_aliases; alias echo=…`).
- `gh -b` and `-t` values, which are read as inert for every `gh` subcommand.
- A `#` inside `${…}` or `((…))`, which bash does not read as a comment.
- An unquoted command substitution, which is not marked unsound (`git push origin $(:) +main`).
- A process substitution, which is not marked unsound for the same reason.
- A git alias defined through `--config-env alias.x=VAR`, whose body comes from the environment.

## User allow rules and the session shell

[ADR-0008](adr/0008-simple-command-allow.md) accepts these:

- Redirect targets are not graded by the allow guard, so a redirecting command reaches the classifier ([Consequences](adr/0008-simple-command-allow.md#consequences)).
- A short option with an attached relative value and no `/` (`git config -f.netrc --list`) is not graded ([operand grading amendment](adr/0008-simple-command-allow.md#amendment-2026-10-25-operand-grading-and-git-reach)).

The [shell-state amendment](adr/0008-simple-command-allow.md#amendment-2026-11-02-the-sessions-shell-state) accepts these spellings and paths:

- `exec >file` redirects the shell's later output, which no row reads.
- direnv and JavaScript `eval` cells change the environment of a run without command text the gate sees.
- A nested or bare repository planted in a subdirectory and used as a call's `cwd` brings its own git config.
- `HOME` also moves the dotfiles of commands other than git, which matters only if you allow such a command (`ssh`, `curl`).
- A user's own `!` commands share the shell.
- A variable whose name the text does not spell out (`export "$V=…"`, a `declare -n` reference) or that is set through an array subscript (`PATH[0]=…`) is not recognized.
- `GCONV_PATH`, `LOCPATH`, `NLSPATH` and `DYLD_*` are not rows.
- A write by a file tool to the global git config files under `~/.config/git/` is not an S2 path.
- An abbreviated long option shorter than five characters (`sort --o=~/.bashrc f`) passes the side-effect option check.
- A `git config` written in an earlier session persists in the repository, beyond the session's record.
- A quote construction that misleads the tokenizer mid-command skips the substring scan.
- The substring scan does not watch `.` as the sourcing command.
- A function definition after a prefix word such as `then`, `do` or `{` is not recognized.
- A `<<X` inside quotes, followed later by a line that is exactly `X`, hides the lines between from the scan.

## Tool-access adapter and host path spellings

[ADR-0009](adr/0009-tool-access-adapter.md) accepts these:

- `eval` cells with `language: "js"` reach no built-in floor. Their code text still feeds user `deny`, `denyPaths` tokenization and the `.omp` word check, and the classifier is the backstop ([kind `code` amendment](adr/0009-tool-access-adapter.md#amendment-kind-code-grading-rules)).
- The Win32 forward-slash extended-length prefixes (`//?/C:/x`) are not stripped ([host path spelling amendment](adr/0009-tool-access-adapter.md#host-path-spelling-amendment-raw-and-expanded-forms)).
- A literal file named like `x.png?q=a` is also graded as `x.png`, which can ask or deny where the host would read the literal name ([host path spelling amendment](adr/0009-tool-access-adapter.md#host-path-spelling-amendment-raw-and-expanded-forms)).
- A deliberately obfuscated spelling is left to the classifier and to future OS-level sandboxing ([host path spelling amendment](adr/0009-tool-access-adapter.md#host-path-spelling-amendment-raw-and-expanded-forms)).
- A video `read` selector is matched only by a `denyPaths` entry for the exact file, not by a directory entry's subtree check ([omp 18.12.6 amendment](adr/0009-tool-access-adapter.md#amendment-2026-10-24-omp-18126-spellings)).
- A target in a registered internal scheme is graded as its URL text, so a `denyPaths` base that covers the backing directory does not match it, and a `write` or `edit` there is allowed by rule ([omp 18.12.6 amendment](adr/0009-tool-access-adapter.md#amendment-2026-10-24-omp-18126-spellings)).
- The `xd://` device allow relies on omp wrapping every tool, and a host that dispatched an unwrapped tool would run it with only the outer `write` adjudicated ([tool devices amendment](adr/0009-tool-access-adapter.md#amendment-2026-10-25-omp-tool-devices)).

## policyDegraded

[ADR-0010](adr/0010-policy-degraded.md) accepts one: a project override's ignored-but-not-denying keys and an unknown-key typo still surface only through the skip channel ([Consequences](adr/0010-policy-degraded.md#consequences)).

## Code-loading ask

[ADR-0011](adr/0011-code-loading-ask.md) lists these under [Accepted residuals](adr/0011-code-loading-ask.md#accepted-residuals):

- Foreign project trees (`.codex`, `.gemini`, `.cursor`, `.vscode/mcp.json`, `.windsurf`, `opencode.json`, `.claude`) stay with the classifier.
- Configuration that names code elsewhere (a listed extension path, an MCP `command`, an LSP server binary) is covered at the file that names it, not at the target.
- Shell rc files and dotenv files are the user's own files outside the host trees.
- Indirect shell writes through a variable the gate does not expand, or through a working directory whose path holds whitespace, name no path token in the set.
- A broad `ast_edit` scope is matched against existing locations only, so an edit over `~/src` that reaches a project's `.omp/extensions/` does not ask.
- pi's legacy global npm root (`npm root -g`) is not covered.
- The set is a point-in-time reading of the hosts, and a host upgrade can add a loader.
- omp's native addon directory and the Python eval kernel's cwd-first `sys.path` are not in the set.

## Configurable rules and graded deletes

[ADR-0013](adr/0013-configurable-rules.md) accepts these. GNU `rm` crossing a mount point is a residual of [graded deletes](adr/0013-configurable-rules.md#4-recursive-deletes-graded-by-target). The [implementation amendments](adr/0013-configurable-rules.md#implementation-amendments-2026-11-02) add the rest:

- An extglob operand such as `@(..)/*` is split at `(`, so only `@` is graded.
- Command rules miss an escape inside a word, an argument from an expansion or stdin, a git alias, an abbreviated long option, and a second run of the command after one `exclude_args` word.
- A scope path is resolved once, at load, so a scope directory later replaced by a symlink widens the scope from the next session on.
- A write graded as creating a new key file can race a sibling call that creates a symlink there, and a background job can keep swapping a directory that a later lone `rm -rf build/` follows.
- A scoped bash override cannot see a directory change inside a Python cell, a `-C` inside a short-option bundle escapes its directory check, and a scope bounds where a command runs, not what it reaches.
- The gate reads `CDPATH` from its own environment, so rc files of omp's session shell that set `CDPATH` or `cdable_vars` are not seen.
- A PuTTY key written with escaped newlines keeps its body.

## Shell reads of secret files

[ADR-0014](adr/0014-shell-reads-of-secret-files.md) lists these under [Residuals](adr/0014-shell-reads-of-secret-files.md#residuals-adr-0009):

- A reading command the table does not list (`python -c`, `vim .env`, `perl`, `node -e`, `git show HEAD:.env`) and a Python `eval` cell, whose shell lines get the raw-text view only.
- Arguments built at run time, such as `xargs cat` with names from stdin.
- Quoted `"$(…)"` bodies whose parentheses a linear scan cannot balance, and every other unsound construct from its first word on.
- A recursive read or copy that walks into a secret (`grep -rn API_KEY .`, `cp -r config/ backup/`).
- An operand built from an expansion in its last segment, a glob under `dotglob`, `nocaseglob` or `GLOBIGNORE`, and a symlink to a secret created earlier in the same command.
- A secret file whose name matches no S0 entry.
- A shell write over a secret (`echo x > .env`, `tee .env`, `cp a .env`).
- PowerShell commands (`Get-Content .env`).

The [implementation amendments](adr/0014-shell-reads-of-secret-files.md#implementation-amendments-2026-11-10) add these:

- A directory changed by an earlier call, because omp runs each bash call in the `cwd` it names.
- A secret named in a list or an assignment and read through a variable (`F=.env; cat "$F"`).
- A source file that holds a hard-coded secret, such as an embedded project's `credentials.h`.
- More than eight relative decoy `cd` targets before a relative real one, and more distinct operands than `MAX_GRADED_OPERANDS` before a symlink to a secret.
- A glob after 4096 directory entries were examined in the same call.
- A backtick or a here-string anywhere, after which the words are not read.
