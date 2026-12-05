# probe: the shared gate-testing contract

One case table both sides run, executed offline against the real extension. It replaces written
reports of what the gate does: a case names a behaviour and the layer that must decide it, and the
runner asserts that layer for every case.

```
bun run probe                 # all cases
bun run probe --filter "hides"  # subset by label substring
```

## The three runs

Each case runs `adjudicate` up to three times, asserting **the layer that must decide the call**
(the `source`), not the verdict text:

| Run | Config | Model | Applies to |
|---|---|---|---|
| A | `case.config`, else `{}` | `hasUI: false`, no model | every case |
| B | same as A | `hasUI: true`, stub model returning `<verdict>allow</verdict>` | every case |
| C | consumer-policy fixture | `hasUI: false`, no model | `policy: "consumer"` cases only |

Run A exercises the headless path (gray-zone → fail-closed; asks degrade to deny). Run B
exercises the classifier (gray-zone → the stub's allow). Run C **re-asserts the same layer as
run A under the consumer policy**, so a case the floor covers stays covered: if the floor stopped
matching and the deployed `deny` regex took over, C reports the `user deny rule` reason and the
case fails.

Every run presents the host as omp (`AdjudicateEnv.hostKind`). A case with `host: "pi"` runs as pi
instead, for behaviour that differs between the hosts, such as an `xd://` target. Every run uses
the fixture work directory as the session cwd; a case with `sessionCwd: "home"` uses the home
directory instead, for behaviour that depends on where the project is, such as a graded delete.

## Layer vocabulary

The contract is layer identity, not verdict text. A case asserts the `source` that must decide it. [layers.md](../docs/layers.md) owns the layer order that these values come from. `expected.layer` is the source that must decide the call:

- `rule`: a deterministic rule-layer **deny** (self-protection, the built-in floor, or a user `deny` rule). It carries no classifier call at all. Runs A and B assert `rule/deny`.
- `allow`: a deterministic **rule-layer allow** (`allow/rule`) with no model call. The code returns it for a read or an in-project write the floor admits, a user `allow` match, or a `tools` match. It is distinct from a classifier allow, and it does not mean "the classifier happened to allow it".
- `classifier`: the gray zone. Run A (headless) asserts `fail-closed/deny`. Run B asserts `classifier/allow`.
- `protected-path`: a `denyPaths` or `gateOmpDir` match. Run A asserts `protected-path/deny`, the ask degraded headless. Run B asserts `protected-path/ask`.
- `rule-ask`: a rule-layer ask that is not a `denyPaths` or `gateOmpDir` match. Examples are the tool-access adapter's opaque ask (a known mutating call naming no target at all, ADR-0009), the code-loading ask (ADR-0011) and the over-cap ask. Run B asserts `rule/ask`. Runs A and C assert `rule/deny` **with `degraded: true`**, so a plain rule deny never passes as a degraded rule-ask.
- `degraded-policy`: a model-originated allow withheld because your own policy failed to load (a parse, load or trusted-project failure, or a skipped `deny` or `denyPaths` entry, ADR-0010). Only run B can produce it, because it has the stub model: run B asserts `degraded-policy/ask`. Runs A and C have no model, so the gray call fail-closes before any model allow could exist. They assert `fail-closed/deny`, the same A and C shape as `classifier`.

An ask that reaches presentation with no interactive UI (`pi -p`, json, rpc) becomes `deny` with `degraded: true`. That is why a `denyPaths` case is `protected-path/deny` in run A and `protected-path/ask` in run B: the same layer gives a different observable verdict, and the probe asserts both.

`expected.ruleId` and `expected.reasonIncludes` are substrings of the verdict reason. The floor
reason is `rule <id>: <reason>`, so `ruleId: "git-push-force"` matches the force-push floor rule.

## Open cases

A case carrying `known: "open"` states the **desired** expectation and must fail until the defect is fixed.
The runner prints `~` for it, excludes it from the pass count, and **exits 1 if an open case
passes** (`open case now passes (remove the marker)`). Fixing a defect means removing its marker,
not rewriting the case. A case's optional `ref` names the ADR (`ADR-0009`) or issue (`#83`) that decides it.

## Fixtures

The tree is built fresh per run under `os.tmpdir()` (`buildFixtures`), never committed: a symlink
in a git checkout breaks on Windows and pollutes the working tree. Symlink and `/etc` families are
`skipOn: "win32"`. Cleanup uses `rmSync` with `force` (unlinks symlinks without following them).

`kernelOpens` is a runner-side truth check: the raw spelling the gate sees must actually open the
same file the kernel target names. The oracle is `cat`, which passes the spelling to `open(2)`
untouched. Node's `fs` collapses `..` lexically before the syscall, which is exactly the
disagreement these cases test.

## The consumer-policy fixture

`probe/consumer-policy.json` is the committed synthetic fixture (exercised entries only). The real
policy stays consumer-side. Resolution order:

1. `PI_VERDICT_PROBE_POLICY` (env, absolute path)
2. `probe/consumer-policy.real.json` (gitignored; the documented default override)
3. `probe/consumer-policy.json` (synthetic)

`_meta` is stripped before loading. A `config` case and a `policy: "consumer"` case are mutually
exclusive.

## Provenance output

`bun run provenance` prints the HEAD sha and one `sha256` line per committed extension blob. The
consumer's staged check compares that output (`git show <sha>:<path> | sha256sum`). Report the output
and the SHA, with no payload tables in prose.
