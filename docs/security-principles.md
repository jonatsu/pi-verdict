# Security design principles

These are the security design principles behind pi-verdict. [layers.md](layers.md) has the layer order, with the verdict source each layer reports, and the [ADRs](adr/README.md) hold the decisions.

pi-verdict is a fail-closed, layered permission gate for coding agents. It is not a sandbox, and it does not try to prove formally that arbitrary agent-generated programs are safe.

## Principles

### 1. Fail closed by default

When the system cannot establish that an action is safe, it must not silently allow it. Classifier exceptions, malformed verdicts, timeouts, unavailable models, and non-interactive `ask` verdicts all degrade to `deny`, never to automatic approval.

```text
uncertainty → friction     (never: uncertainty → permission)
```

### 2. Self-protection and deterministic floors come before AI

The self-protection layer runs first, and it keeps no snapshot. It hard-denies agent writes to the gate's own files: the policy file, the trust store, and the installed extension copy under a recognized root. It also denies agent reads of the trust store and of `<agentDir>/verdicts/`, while reads of the policy file pass. [Layer 0](layers.md#layer-0-the-protected-set) holds the exact list. No user `allow` rule, `builtinDenyFloor: false`, or `autoDeny: false` lifts these denies.

Development checkouts are not protected, and the layer does not keep a baseline or restore files. Bash-side matching uses substrings and can be obfuscated.

The built-in deny floor (bash danger regexes and path sensitivity grades) runs next, before the classifier. The classifier may interpret ambiguity, but it cannot override a hard deny. User allow rules cannot override one either.

The secret tier (S0) names credentials by path, so a name that only resembles one is no secret. [Credential files (S0)](layers.md#credential-files-s0) lists what the tier covers and which look-alike names pass.

### 3. The classifier judges semantics, not syntax

Coding agents routinely generate long pipelines, heredocs, embedded interpreters, and command substitutions. Regex floors and allowlists keyed on spelling cannot realistically classify such payloads. So deterministic rules establish the floor, and the classifier handles the remaining semantic ambiguity. A long read-only pipeline may be complex but low-impact. A short heredoc may be syntactically simple but arbitrarily destructive. Decisions focus on what an action *does*, not how it is spelled.

No command name alone makes an action safe. The built-in layer therefore has no allowlist today and makes deny claims only, which is the sound direction. Bypass testing of the rule layer, recorded in the [rule-layer security audit](../research/rule-layer-security-audit.md), showed that allowlist robustness is very limited. Allow claims belong to the user: `allow` patterns and `tools` entries. Even then, a user `allow` rule admits a command only when the rule layer grades every operand as a safe read ([ADR-0008](adr/0008-simple-command-allow.md)).

Known limitation: bash-side path extraction is token-level. Command substitution and base64-embedded paths produce no floor hit and fall to the classifier's vigilance ([ADR-0002](adr/0002-deny-paths-deterministic-ask.md)).

Decisions key off tool names, paths, and command strings, and the classifier covers the tools the rules do not know. MCP and custom tools reach the classifier unless the user names them in `tools`. Their `path`, `paths` and patch fields still feed the `denyPaths` and `.omp` asks, and a `tools` entry never skips those asks.

### 4. Adjudicate by impact, not by complexity

A long command is not automatically dangerous, and a short one is not automatically safe. The deciding axis is *impact*, never length or syntactic complexity. Long read-only actions can auto-allow, and short destructive ones deny or ask. This is what keeps protection meaningful without producing approval fatigue.

The one length rule is a safety limit, not a judgment. The rule layer reads an action in full only up to `BASH_MAX_MATCH_LEN` (8192 characters). A longer action is asked about before any user `allow` rule can admit it, because no rule can vouch for a tail it never read.

### 5. Verdicts are informed judgments, not proofs

A classifier `allow` means "consistent with policy and user intent as far as the model can tell". It does not mean "proven incapable of causing harm." That distinction is fundamental to the security model and to why the deterministic floor exists at all.

### 6. Minimize the classifier's trusted input

The classifier receives only what it needs to judge. That is a condensed transcript of user messages and tool calls, with no tool results, and the action under review pinned as the last line. Line breaks in earlier lines are escaped and zero-width characters are stripped, so embedded text cannot forge a transcript line. When `denyPaths` are configured, the classifier gets an *existence hint* only and never sees the path plaintext ([ADR-0002](adr/0002-deny-paths-deterministic-ask.md)). This limits the indirect prompt-injection surface without starving semantic adjudication.

### 7. Protected resources are matched by canonical identity

A path that merely *looks* workspace-local is not trusted as workspace-local. These forms are compared:

- the lexical and the realpath form of a path, with case folding on case-insensitive filesystems and macOS firmlink prefixes;
- relative, `~` and `$HOME` spellings, which are expanded (a `~/` spelling keeps its `..`, so the kernel-true walk sees it);
- `${HOME}`, which the strict transcript-redactor match catches (the strict form needs path-word boundaries);
- every form the host can resolve a file-tool target to: omp's own path rewrites, read selectors, shell-escaped spaces and WSL drive aliases ([ADR-0009](adr/0009-tool-access-adapter.md)).

The path-sensitivity floor also reconstructs a non-existent target from its nearest realpath ancestor.

These are not compared:

- Other environment variables are not expanded.
- `denyPaths` and user-rule path targets match the base tier plus the kernel-true spelling for `..`-spellings, with no ancestor rebuild. Such a target may fall to the classifier's existence hint.

### 8. User policy may weaken only the built-in floor by explicit opt-in

User rules are the user's own security declarations: deny beats allow, and `denyPaths` are the stronger declaration channel. The built-in protections, the deny floor and the code-loading ask ([ADR-0011](adr/0011-code-loading-ask.md)), can be turned off only with an explicit `builtinDenyFloor: false` in the user's config. Self-protection is separate and remains enforced.

### 9. Platform differences are documented, not silently weaker

Security semantics must not silently degrade just because an action is expressed differently. Where full parity is not shipped, the gap is documented instead. On Windows the built-in floor covers bash-shaped patterns only. PowerShell-native dangerous commands therefore rely on the classifier, which fails closed (see [What it does not do](../README.md#what-it-does-not-do)).

### 10. Optimize for safe automation, not maximum automation

The objective is to maximize useful automation while minimizing unsafe automatic execution. Both extremes lose: "everything → ask" breeds approval fatigue and blind approvals, and "everything ambiguous → allow" breeds silent unsafe execution. The three-state verdict exists for exactly this reason. It auto-approves clearly low-impact actions, escalates the ambiguous ones, and denies what violates hard policy.

### 11. A permission gate, not a sandbox

pi-verdict makes tool authorization safer and more explainable, and it provides no OS-level isolation. For strong guarantees, stack it with what it deliberately is not: OS sandboxing, container isolation, filesystem and network restrictions, least-privilege execution. The strongest model is a *policy gate, semantic adjudication and technical isolation*, never any single mechanism. pi-verdict complements isolation and does not replace it.

## Open work

Open work on these principles is tracked in [TODO.md](../TODO.md).
