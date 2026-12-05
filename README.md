# pi-verdict

pi-verdict checks every tool call a coding agent makes and decides whether to allow it, deny it, or ask you first. It is an extension for the [pi](https://pi.dev) coding agent and its fork [oh-my-pi](https://github.com/can1357/oh-my-pi) (`omp`).

pi runs tool calls with the permissions of the account that started it, and it does not ask before each one ([pi security docs](https://docs.pi.dev/latest/security)). pi-verdict adds that check. Fixed rules settle the clear cases, and a language model judges the rest. A call the gate cannot decide, or fails to evaluate, is denied or put to you.

Use it if you let an agent run shell commands and edit files on your machine. It asks you only about the calls that matter. Do not use it as isolation. It is a permission gate, not a sandbox, and the limits below say what that means.

## How a call is decided

A tool call is one action the agent asks its host to run, such as a shell command or a file edit. The host is pi or omp, the program that runs the agent. The gate also has a built-in floor: the deny rules it ships for dangerous shell commands and sensitive paths, such as secret files.

Each call ends in one of three outcomes:

- allow: the call runs. You are usually not told. Set `notifyAllows` to see the model's allows.
- ask: a dialog shows the call and the reason, and you answer Yes or No. After a No, the agent receives the block reason. The dialog has two more options, "Explain…" and "No, with explanation…", which [docs/configuration.md](docs/configuration.md#explaingatemodel-and-explaingateprompt) describes.
- deny: the call is blocked, and the agent receives the reason.

An ask in omp, for an agent's write to the host's `extensions/` directory:

![The ask dialog in omp. It shows the write and its code, the rule that asked, and the choices Yes, No, "No, with explanation…" and "Explain… (optional question)".](docs/images/ask-dialog.png)

```mermaid
flowchart TD
    accTitle: How pi-verdict decides a tool call
    accDescr: The agent's tool call passes the rule layer first. Clear cases are allowed, denied or put to you there. The rest goes to a model classifier, which allows, denies or asks. An error or timeout is a deny, and an ask with no UI to answer it is a deny.
    Agent["Agent requests a tool call"] --> Rules{"Rule layer:<br/>built-in floor, your rules,<br/>protected paths"}
    Rules -->|clear deny| Deny(["Call blocked,<br/>agent told why"])
    Rules -->|gray zone| Model{"Model classifier"}
    Rules -->|needs a human| Ask{"You answer<br/>yes or no"}
    Rules -->|clear allow| Run(["Call runs"])
    Model -->|"deny, error or timeout"| Deny
    Model -->|ask| Ask
    Model -->|allow| Run
    Ask -->|"no, or no UI to ask"| Deny
    Ask -->|yes| Run
```

The checks run in a fixed order, and the first one that decides wins. The gate's own files, dangerous commands and secret files come first, and the answer is deny. Your `deny` patterns follow. Next come the asks: paths you declared protected, and writes where the host loads code in later sessions. Then your `allow` patterns apply, and a read, or a write inside the project, that no rule objects to is allowed. Whatever is left is the gray zone, and a model classifier decides it. [docs/layers.md](docs/layers.md) has the exact order.

The classifier reads the recent user messages and tool calls, with the action under review last. It does not read tool results or the agent's own commentary, and it never learns the text of a protected path. It answers allow, ask or deny. That excerpt goes to the classifier model's provider. By default the classifier is the session's own model, and `--auto-mode-model provider/id` picks another one.

Failures never turn into an allow. A classifier error, a timeout or a malformed answer is a deny. With no UI to ask (`pi -p`, JSON or RPC mode), an ask becomes a deny. If your own config fails to load, the built-in floor stays on. The gate then withholds the model's allows and your `allow` patterns until you fix the file.

These examples use the default configuration.

| Call | Outcome | What decides it |
| -- | -- | -- |
| Read a file inside the project | allow | The rule layer, with no model call |
| `cat .env` | deny | The built-in floor, which protects secret files |
| `git push --force origin main` | deny | The built-in floor |
| Write a file under the agent's `extensions/` directory | ask | The code-loading rule, because the host runs that code later |
| `rm -rf build` inside the project | classifier | Recursive deletes are graded by target, and one inside the project goes to the model |
| `npm test` | classifier | No built-in allowlist covers it, and none of your `allow` patterns match |

An agent on omp 19.2.1, running with no UI, ran `cat .env` in a project that has a `.env` file. The gate returned this block message to the agent:

```text
[auto-mode rule block] BLOCKED — this action did NOT run. Reason: rule S0:env: shell command reads a secret file. Report the block to the user; never claim it succeeded or completed.
```

## What it does not do

- It is not a sandbox. It sees only the tool calls the host sends to it. It cannot contain malicious code, protect a compromised process, or see commands you run yourself. Use an OS-level sandbox or a container for isolation.
- Text matching can be fooled by obfuscation. When a rule catches a suspicious spelling, the gate asks you. What the rules miss falls to the classifier, and its answer is a judgment, not a proof. [docs/accepted-residuals.md](docs/accepted-residuals.md) lists the accepted gaps, each with the record that accepts it.
- It has no built-in allowlist for shell commands. Most shell commands reach the classifier, and each one costs a model call. Add `allow` patterns for commands you trust, or point `--auto-mode-model` at a faster model.
- On Windows, the built-in shell rules cover bash-shaped commands only. PowerShell commands rely on the classifier. The tests run on Linux, so the Windows and macOS code paths are untested.
- A later extension can rewrite a tool call's input after the gate has decided, and the gate cannot prevent it. Install only extensions that do not rewrite tool input ([docs/host-contract.md](docs/host-contract.md#input-rewritten-after-the-gate)).
- If the host fails to load an extension, it keeps running without it. After you install, check that the gate is active, as the next section describes.

## Similar projects

Other pi extensions also gate tool calls. Each describes itself on npm like this:

- [@czottmann/pi-automode](https://github.com/czottmann/pi-automode): "Claude Code-style auto mode guardrail for pi."
- [@zhushanwen/pi-permission](https://www.npmjs.com/package/@zhushanwen/pi-permission): four permission modes with a three-layer pipeline of syntax-tree analysis, rules and an AI classifier.
- [@gotgenes/pi-permission-system](https://github.com/gotgenes/pi-packages): "Permission enforcement extension for the Pi coding agent."

If one of them already fits how you work, use it. Read the other projects' own documents for how they behave. These properties of pi-verdict can be checked in this repository:

- The classifier answers allow, ask or deny ([docs/architecture.md](docs/architecture.md#the-slow-path)).
- Every failure ends in a deny or an ask ([docs/security-principles.md](docs/security-principles.md#1-fail-closed-by-default)).
- You can switch off the built-in floor with `builtinDenyFloor` ([docs/configuration.md](docs/configuration.md#builtindenyfloor)).
- The package has no runtime dependencies ([package.json](package.json)).

## Install

You need pi 0.84.0 or later, or omp, and Git. [docs/host-contract.md](docs/host-contract.md) names the versions the gate was tested against.

Install on omp:

```bash
omp plugin install github:jonatsu/pi-verdict
```

Install on pi:

```bash
pi install git:github.com/jonatsu/pi-verdict
```

Without a tag, the install follows the repository's default branch. To pin a release, name its tag from the [releases page](https://github.com/jonatsu/pi-verdict/releases): `github:jonatsu/pi-verdict#<tag>` on omp, and `git:github.com/jonatsu/pi-verdict@<tag>` on pi.

Then start the host in a project and run `/automode`. It shows the gate's status. If the host does not know the command, the gate did not load, and the host runs without it.

The first run writes `<agentDir>/config/pi-verdict.json` with every key at its default. `<agentDir>` is `~/.omp/agent` on omp and `~/.pi/agent` on pi, unless `PI_CODING_AGENT_DIR` is set.

Day to day:

- `/automode on` and `/automode off` switch the gate for the session, and `ctrl+shift+a` toggles it silently.
- `/verdict` edits your rule lists in the host's UI.
- `--no-auto-mode` starts a session with the gate off, and `--auto-mode-debug` notifies you of every verdict, allows included.

## Set your own rules

Edit the generated file in an editor outside the agent. The gate denies the agent's writes to it. Rules load when a session starts, so start a new session after a manual edit.

```json
{
  "allow": ["^ls\\b", "^git (status|log|diff)\\b", "^npm test$"],
  "deny": ["\\bdocker\\b"],
  "denyPaths": ["~/.ssh/", "~/Documents/private"]
}
```

`allow` and `deny` are lists of regular expressions, matched against the whole command for a shell call and against the path for a file tool. With the example above, `npm test` runs without a model call. A `deny` match wins over an `allow` match, and both win over the classifier. An `allow` pattern admits one simple command. A command with `&&`, a redirect, or an operand that names a secret file goes to the classifier instead ([ADR-0008](docs/adr/0008-simple-command-allow.md)). `denyPaths` lists paths you protect: any call that touches one asks you, and the classifier only learns that protected paths exist.

To stop a needless ask or a false deny from the classifier, add an `allow` pattern for that call. A built-in floor rule that gets in the way of one project can be lifted for that project's paths with [`floorOverrides`](docs/configuration.md#flooroverrides).

A project can carry its own `.omp/pi-verdict.json` or `.pi/pi-verdict.json`. It applies only after you trust the project, and it can only tighten your rules. [docs/configuration.md](docs/configuration.md) lists every key, its default and the project rules.

## Where to read next

- [docs/README.md](docs/README.md): the index of every document, with when to read each.
- [docs/configuration.md](docs/configuration.md): every config key, with its default. Open it to tune the gate.
- [docs/layers.md](docs/layers.md): the layer order that decides a call. Open it to learn why a call was decided as it was.
- [docs/security-principles.md](docs/security-principles.md): why the gate is built this way, and what it does not promise.
- [CHANGELOG.md](CHANGELOG.md): what changed in each release.

## Contributing and security

Report a bug or ask a question in an [issue](https://github.com/jonatsu/pi-verdict/issues). Say which pi or omp version and which pi-verdict version you use. Pull requests are welcome. Open an issue first for anything larger than a small fix.

To report a way around the gate, follow [SECURITY.md](SECURITY.md) and do not post it in an issue. Only the latest release gets fixes.

To work on the code, install with `bun install` and run `bun run typecheck`, `bun test` and `bun run probe`. [AGENTS.md](AGENTS.md) lists the repository's rules and checks.

## Credits

pi-verdict continues from two earlier forks and adopts ideas from two other projects. Each row names the project, its author, its licence and what pi-verdict adopted from it.

| Project | Author | Licence | What was adopted |
| -- | -- | -- | -- |
| [jesset/pi-verdict](https://github.com/jesset/pi-verdict) | Jesset | MIT | The gate itself, its three outcomes and the classifier design; this repository started as its fork |
| [frapetti-dev/pi-verdict](https://github.com/frapetti-dev/pi-verdict) | Federico Rapetti | MIT | The project trust prompt, the `/verdict` editor, `gateOmpDir`, the subagent gate for omp, the `tools` list, `autoDeny`, the footer status and the omp 18 fixes; this repository continues from that fork |
| Claude Code's auto mode | Anthropic | All rights reserved ([licence](https://github.com/anthropics/claude-code/blob/main/LICENSE.md)) | The design of the classifier's transcript, as reconstructed in [research/claude-code-classifier-prompts.md](research/claude-code-classifier-prompts.md) |
| [cc-safety-net](https://github.com/kenryu42/cc-safety-net) | kenryu42 | MIT | The rulebook format (versions 1 and 2) and the validation limits that `commandRules` uses, and the practice of pinning every accepted residual with a test case; no code was copied ([notes](research/2026-11-02-cc-safety-net.md), [ADR-0013](docs/adr/0013-configurable-rules.md)) |

## License

[MIT](LICENSE)
