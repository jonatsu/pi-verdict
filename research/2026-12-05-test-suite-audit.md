# Test suite audit, 2026-12-05

Audited on 2026-12-05 at commit `a536466` (working tree clean). Scope: `tests/pi-verdict.test.ts` (10294 lines), `tests/jev-adapter.test.ts` (519 lines) and `probe/cases.ts` (2 313 lines, 380 cases). No tracked file was changed; every experiment ran either read-only against the tree or on a throwaway copy of the repository.

## How to read this

Each fact is marked **observed** (I ran it and read the output) or **inferred** (I read the code or the test and reasoned). A verdict is a proposal; nothing was changed.

Verdicts: **keep** (the group stays, possibly trimmed as the reason says), **merge** (into the named probe family or test file; the duplicated tests go), **property** (replace the hand-picked inputs with one stated property or one table-driven test), **delete**.

## Headline numbers

- **Observed.** `bun test`: 1 273 tests, 1 248 pass, 25 skip, 0 fail, 12.8 s. `bun run probe`: 380 cases, 0 open, 0.24 s. The file has 78 top-level `describe`s (TODO item 4 says 75 and 10 218 lines; the file has 10 294 lines).
- **Observed.** 11.7 s of the 12.8 s is one group, `subagent gate`, which waits on real timers (3 tests of 2.5 s, one of 4.0 s). Every other group runs in 0.5 s or less.
- **Observed.** 25 tests are skipped: 12 in `EXPLAIN-GATE`, 7 in `ask dialog mouse clicks`, 4 in `approve dialog routing` (all until the rich dialog returns, TODO item "Restore the rich ask dialog" step 2), and 2 platform skips.
- **Observed (mutation, see Method).** In 12 gate modules I applied 300 one-token mutants to a copy. 37 did not load and are dropped. Of the 263 valid ones, the suite and probe together kill 193 and miss 70. The probe alone kills 119. The tests kill 192, and 74 of those the probe does not kill. A greedy cover shows that the probe plus 12 test groups kill exactly the same 193 mutants as all 66 groups that kill any. The remaining groups kill nothing that those 13 do not.
- **Observed.** Line coverage cannot tell groups apart: 38 of 78 groups cover no line that another group or the jev suite does not also cover.

### Verdict counts

| Scope | keep | merge | property | delete | total |
|---|---|---|---|---|---|
| `tests/pi-verdict.test.ts` top-level groups | 38 | 30 | 8 | 2 | 78 |
| `tests/jev-adapter.test.ts` groups | 7 | 2 | 2 | 0 | 11 |
| the stand-alone temp-dir hygiene test (`pi-verdict.test.ts:296`) | 0 | 0 | 0 | 1 | 1 |
| `probe/cases.ts` families | 17 | 0 | 0 | 0 | 17 |

Counts are per group by its main verdict. Many `keep` groups also lose tests inside them; the reason column names what goes. I did not count the final test total: trims inside kept groups are per-test calls made mostly from titles (see Not judged).

## Method and limits

1. **Observed.** Read `TODO.md` item 4, `pv-tests.md`, `probe/README.md`, `docs/layers.md` and the testing standard. Read the harness (lines 1-413) and these bodies in full: `git push force-flag precision`, `word-view floor rules`, `kernel walk`, `denyPaths + user rules kernel tier`, `toggle shortcut`, `/automode command`, `footer status`, the redactor groups, `S-rule case folding` (start), the recursive rows of `allow operand grading`, `graded recursive delete` (start) and every timer-bearing test. For the other groups I read the title list, the data tables and sampled bodies, and judged from those plus the evidence below.
2. **Observed, per-group line coverage.** I ran each of the 78 groups alone (`bun test --coverage`, a copy of the test file whose `describe` is gated by an environment variable) and compared the covered extension lines. Used only as supporting evidence: it measures lines run, not behaviors checked.
3. **Observed, mutation.** On a copy of the repository I applied one edit per run (flip `===`/`!==`, `&&`/`||`, `<`/`<=`, `>`/`>=`, remove a `continue;` or `break;`, flip `return true/false/null`) to 25 evenly spaced sites in each of `shell-words`, `shell`, `floor`, `paths`, `access`, `deny-paths`, `redaction`, `delete-grade`, `allow-operands`, `secret-reads`, `code-loading` and `self-protection`. Per mutant I ran the whole suite except `subagent gate` (real timers) and `bun run probe`, and attributed each killed mutant to the top-level groups that failed. A mutant that made a run hang past 20 s (2 of them) counts as killed. Limits: the operators are crude and some survivors are equivalent mutants; modules for the UI, audit, config, classifier and subagent paths were not mutated; groups named `classifier` and `classifier model resolution`, and `policyDegraded` and its footer badge, share a name prefix and are pooled in the kill counts.
4. **Observed, duplicates with the probe.** For each probe case I searched the test file for its primary input text (after joining `" + "` splits). 131 of 380 probe cases share their input with a test literal; inputs shorter than 12 characters and `cargo build` were excluded. The match is exact text only, so it undercounts near-duplicates.
5. Not run: mutation of the dialog, subagent, audit, status line, trust and jev code, and any run on macOS or Windows.

## Per-group audit: `tests/pi-verdict.test.ts`

Columns: lines; tests as written / as generated by loops / skipped; **mut** = kills / also killed by the probe / killed by no other test group / killed by nothing else at all (blank when the group's module was not mutated); **probe** = probe cases with the same input text; destination = file the kept tests move to (`probe` = delete after adding the missing rows to the probe).

| # | Group | Lines | Tests w/gen/skip | Mut | Probe | Defect it guards and its cost | Verdict | Destination | Reason |
|---|---|---|---|---|---|---|---|---|---|
| 1 | built-in deny floor | 414-449 | 5/5/0 | 23/23/0/0 | 2 | the floor stops denying `rm -rf`, or a user allow lifts a floor deny: a wrong allow on a destructive call | **merge** | probe | all 23 sampled mutants it kills are also killed by the probe; the user-allow-cannot-lift pin becomes one probe row run under the consumer policy (run C) |
| 2 | git push force-flag precision | 450-576 | 12/26/0 | 23/23/0/0 | 17 | a force push slips past the floor (history loss on a shared remote), or a lease push is falsely denied | **merge** | probe | 17 of its commands are already probe rows; move the 9 `NOT_FORCED` rows to the probe, delete the rest |
| 3 | gitPushForce shell-word view | 577-602 | 5/5/0 | 9/8/0/0 | 0 | the word view splits a quoted separator wrongly and hides a force flag | **property** | shell-words.test.ts | 5 hand-picked shapes; state `shellWords(quote(words)) == words` and segment-count invariants instead |
| 4 | monotone floor: tripwire + sound-gated word view | 603-750 | 23/23/0 | 17/16/0/0 | 11 | a wrapper (`eval`, `env -S`, `sh -c`, substitution, redirect) hides a denied command from the floor | **property** | floor-bash.test.ts | the title already names a monotone property; 11 of its rows are in the probe, the rest are `wrapper(C)` cases of one generated property |
| 5 | simple-command allow guard (ADR-0008) | 751-882 | 18/49/0 | 26/24/2/2 | 6 | a user `allow` regex admits a compound, piped or option-run command, so an unvetted command runs with no model check | **keep** | allow-admission.test.ts | sole killer of 2 sampled mutants (`shell.ts:391`); keep the executor and writer option tables, move the 6 shape cases that mirror probe `user-allow` rows there |
| 6 | bash cwd argument | 883-984 | 11/11/0 | 29/27/0/0 | 1 | a relative path resolves from the wrong directory, so a denyPaths ask or an S0 deny misses (omp `bash` runs in its `cwd` argument) | **keep** | allow-admission.test.ts | 27 of 29 kills shared with the probe, but the probe cannot assert the transcript or dialog wording: keep the action-line, dialog and past-transcript tests; the resolution cases could become probe rows (probe inputs accept `cwd`) |
| 7 | unquoted expansions keep the force-push floor deny (ADR-0007) | 985-1046 | 10/10/0 | 21/21/0/0 | 12 | an unquoted substitution hides a force push; the accepted residuals change without notice | **merge** | probe | 12 of its commands are already probe rows (the residuals carry `known`/`deliberate` text there); delete the group |
| 8 | session shell-state guard (ADR-0008 amendment) | 1047-1211 | 16/16/0 | 22/20/1/1 | 0 | an earlier `export PATH=...`, alias or function in the persistent shell silently voids the meaning of a later allowed command | **keep** | allow-admission.test.ts | sole killer of 1 sampled mutant (`shell-words.ts:225`); inferred: probe cases are single calls, so a multi-call session is only reachable here |
| 9 | allow operand grading (ADR-0008 amendment) | 1212-1537 | 35/73/0 | 44/33/8/4 | 8 | `cat ~/.ssh/id_rsa` or `grep -r ~` under a user allow becomes a silent rule allow of a secret read | **keep** | allow-operands.test.ts | 44 kills, 8 that no other test group kills (4 that the probe misses too); derive the 26 `recursiveRows` and the credential-tree rows from the exported option tables, so a new table entry gets a test without an edit here |
| 10 | raw-device rule (macOS disk names) | 1538-1572 | 2/9/0 | 13/13/0/0 | 4 | `dd of=/dev/disk2` is not denied: raw disk overwrite | **merge** | probe | all 4 commands are probe rows; 13 kills, all shared with the probe |
| 11 | git-stash-clear rule | 1573-1593 | 2/8/0 | 11/11/0/0 | 4 | stash clear loses work, or `git stash list` is falsely denied | **merge** | probe | all rows are probe rows; the word-view table repeats them |
| 12 | word-view floor rules: quoted text clears, option gaps deny (ADR-0007) | 1594-1726 | 20/324/0 | 28/28/2/0 | 4 | a quoted mention clears a real command, or a wrapper hides a real one: a false allow or an every-day false ask | **property** | floor-bash.test.ts | 324 generated tests in 50 ms from one rule x wrapper cross product; keep it as 3 table tests over the rule list taken from the floor's table, keep the `#` comment and `$'..'` quote rows in the probe |
| 13 | env-exfil rule (environment or history piped to a network tool) | 1727-1778 | 3/18/0 | 15/15/1/0 | 9 | `env \| curl` sends the environment out | **merge** | probe | 9 of 10 commands are probe rows; 15 kills, all shared with the probe |
| 14 | S0 credential inventory (XDG dotless homes) | 1779-1915 | 10/41/0 | 20/20/0/0 | 6 | a credential file read is allowed (leaked secret) | **merge** | probe | a data table of paths and the expected tier is what a probe row is; 20 kills, all shared with the probe |
| 15 | process environment files (S0) | 1916-1943 | 3/6/0 | 22/22/0/0 | 2 | `/proc/self/environ` read exposes every secret in the environment | **merge** | probe | 2 of 3 paths are probe rows; 22 kills, all shared |
| 16 | XDG config root | 1944-2007 | 5/5/0 | 11/10/0/0 | 0 | a relocated XDG config home leaves credentials unprotected | **merge** | probe | the probe fixture already builds an `xdg` tree; add rows there for its 5 tests |
| 17 | user rules (deny > allow > gray) | 2008-2131 | 13/13/0 | 27/27/0/0 | 0 | a user deny loses to an allow, an invalid regex aborts loading, malformed JSON silently empties the policy | **keep** | config.test.ts | 27 kills, all shared, but these are the load-time contract of the policy file; trim the template and first-run tests into the config file |
| 18 | security audit regression (all payloads must NOT be rule-allowed) | 2132-2165 | 3/8/0 | 20/20/0/0 | 0 | an audited payload reaches a rule allow | **merge** | probe | 5 payloads, all variants of the allow-operand and simple-command rows; add them to the probe table |
| 19 | path floor dual-form matching (#20) | 2166-2237 | 5/5/0 | 17/17/0/0 | 0 | a symlink to a secret directory is read as the benign lexical path | **merge** | probe | the probe builds the same symlink fixtures and checks the kernel with `kernelOpens`; 17 kills, all shared |
| 20 | kernel walk (path-layer items 7–8) | 2238-2301 | 5/5/0 | 15/15/1/0 | 0 | a backslash-named link, a dangling link into the protected set, or a symlink loop is graded by the lexical path | **merge** | probe | same fixtures as the probe kernel-path family (`backslashLink`, `dangling`, `loop`); 15 kills, 1 test-only |
| 21 | S-rule case folding + firmlink prefixes (#21) | 2302-2388 | 7/7/1 | 13/13/0/0 | 0 | `.SSH/ID_RSA` or `/private/etc/sudoers` escapes the S0/S1 grade on a case-insensitive or macOS host | **merge** | probe | path-only verdicts; 13 kills, all shared |
| 22 | transcript line injection (#22) | 2389-2468 | 6/6/0 | 11/11/0/0 | 0 | an untrusted string in a command, path or user message forges a second `User:` line, so the classifier is told the user approved | **property** | redaction.test.ts | 6 hand-picked separators; state "the transcript holds exactly one `User:` line per real user message" over a generated set of separators and zero-width characters |
| 23 | classifier model resolution | 2469-2545 | 8/8/0 | 5/5/0/0 | 0 | the wrong model classifies, or an invalid model name silently falls back with no warning | **keep** | classifier.test.ts | keep flag-over-config and the one-time fallback warning; merge the 3 suffix tests into one table |
| 24 | classifier | 2546-2593 | 5/5/0 | - | 0 | an empty or failed model answer becomes an allow instead of a retry and then a deny | **keep** | classifier.test.ts | the fail-closed contract of the classifier loop (verdict prefix, retry tier, both attempts fail) |
| 25 | /automode command | 2594-2625 | 4/4/0 | 2/2/0/0 | 0 | `off` leaves the gate on, or the user cannot see it is off | **merge** | status-line.test.ts | keep `off disables gating`; message wording tests guard no consumer |
| 26 | toggle shortcut | 2626-2706 | 9/9/0 | 3/3/0/0 | 0 | the toggle key hijacks text input or is not registered | **merge** | status-line.test.ts | keep the silent-flip handler test; 6 of 9 test registration variants and template wording |
| 27 | denyPaths (ADR-0002) | 2707-3135 | 34/34/0 | 28/26/0/0 | 0 | a declared protected path is read with no ask, or its plaintext reaches the agent, a notification or a model | **keep** | deny-paths.test.ts | pinned security behavior (ADR-0002); trim the 5 config-template and `/automode` count tests into config.test.ts, merge the normalization matrix into the probe `deny-paths` family |
| 28 | denyPaths + user rules kernel tier | 3136-3194 | 4/4/0 | 19/19/0/0 | 0 | a symlink before `..` makes the lexical and kernel spellings disagree | **merge** | probe | probe rows 85/86/91/92 use the same `subLink` fixture; add the 2 allow/deny asymmetry rows there |
| 29 | bash path-token extraction (#32: linear tokenizer, regex as oracle) | 3195-3292 | 3/3/0 | 30/19/5/5 | 0 | the denyPaths extractor drops a path token, or takes quadratic time on a long command and stalls the gate | **keep** | shell-words.test.ts | already a differential fuzz test against a regex oracle; sole killer of 5 sampled mutants. Replace the two `performance.now()` thresholds |
| 30 | macOS tmpdir S1 exemption (#83) | 3293-3386 | 6/6/0 | 15/13/2/2 | 0 | a temp-lexical symlink to a system path is exempt, or `authorized_keys` is allowed inside an exempt tree | **keep** | path-floor.test.ts | sole killer of 2 sampled mutants; the macOS rule is injected, so it runs on Linux |
| 31 | agent-facing block reason form (#53) | 3387-3460 | 8/8/0 | 15/15/0/0 | 0 | the agent reads a block as success or as a pending action, or sees a protected path in the reason | **keep** | presentation.test.ts | keep the canonical-form and no-path tests; merge the tag variants into one table |
| 32 | audit verdict records (#54) | 3461-3652 | 9/9/0 | 32/32/0/0 | 0 | an audit write failure changes a verdict, or a record misses the rule that decided | **keep** | audit.test.ts | keep 5 of 9: fail-soft write, rule named on every rule verdict, no protected-path plaintext, off by default, prune; delete the `/automode` status text |
| 33 | audit user answers (#62) | 3653-3763 | 7/7/0 | 16/16/0/0 | 0 | a user answer is recorded wrongly, so the replay baseline is misread | **merge** | audit.test.ts | same harness and file as the record tests; keep the confirm-throw and headless-degrade rows |
| 34 | confidence floor + cascade (#67) | 3764-4082 | 16/16/0 | 12/12/0/0 | 0 | a demoted deny or ask becomes an automatic allow through the fallback model (ADR-0004), or a headless ask allows | **property** | cascade.test.ts | 16 tests walk one decision table (trigger x mode x fallback outcome); state "first-layer deny/ask never ends in an auto allow; headless never allows" over the full product |
| 35 | notifyAllows (#60) | 4083-4162 | 7/7/0 | 24/22/0/0 | 0 | the user is not told a call was classifier-allowed, or a deny is silent | **merge** | status-line.test.ts | keep: allows silent by default, denies always notify; the other 5 test one boolean's spellings |
| 36 | completion fallback (omp runtime shape, #35) | 4163-4345 | 9/9/0 | 12/12/0/0 | 0 | omp 18/19 registry shape has no `complete`, so the gray zone fails closed forever, or a temperature-rejecting model never retries | **keep** | classifier.test.ts | reproduced defects (#35, #47); keep, trim the 3 `bindCompletion` unit tests into one |
| 37 | agentDir self-anchoring (#35) | 4346-4423 | 11/11/0 | - | 0 | the gate reads the wrong host's config tree and runs on an empty policy (a silent fail-open of the user's rules) | **keep** | config.test.ts | reproduced defect; a pure function of `(ownFile, home, env)`: make it one table with a fixed fake home, no `os.homedir()` |
| 38 | omp host forms: S0 floor (#35) | 4424-4467 | 3/3/0 | 9/9/0/0 | 0 | `~/.omp/agent/auth.json` read is allowed | **merge** | probe | 3 path rows; the probe's agent-dir fixture covers it |
| 39 | adjudicate pipeline (interface level) | 4468-4589 | 5/5/0 | 21/21/0/0 | 0 | an ask with no UI becomes an allow, or protected-path plaintext reaches a reason or notification | **keep** | presentation.test.ts | ask degradation and the zero-leak regression; merge its zero-leak test with the `denyPaths` zero-leak tests |
| 40 | project trust prompt | 4590-4913 | 13/13/0 | 12/11/0/0 | 0 | an untrusted or changed project override widens the policy (ADR-0006) | **keep** | trust.test.ts | pinned security: narrowing-only table, re-prompt on change, headless ignore |
| 41 | self-protection layer (ADR-0005) | 4914-5225 | 25/25/1 | 27/18/9/7 | 0 | the agent writes the policy, trust store, audit log or the gate's own code | **keep** | self-protection.test.ts | pinned security; 9 sampled mutants no other test group kills (7 that the probe misses too); fold the 8 install-layout tests into one table over layouts |
| 42 | gateOmpDir forced gate | 5226-5328 | 10/10/0 | 16/16/0/0 | 0 | an opt-in `.omp` gate does not ask, or asks on a look-alike name | **keep** | deny-paths.test.ts | keep 6, merge the 4 lookalike-segment tests into one table |
| 43 | code-loading ask (ADR-0011) | 5329-5738 | 26/26/0 | 47/38/11/1 | 4 | a write to a location that the host loads as code in a later session (a hook, an extension) is a plain allow | **keep** | code-loading.test.ts | 47 kills, 11 that no other test group kills (1 that the probe misses too); delete the 4 rows that repeat probe `code-loading` rows, keep env-variable (`XDG_DATA_HOME`, `$PI_CODING_AGENT_DIR`) cases |
| 44 | /verdict config editor | 5739-5865 | 11/11/0 | 23/21/0/0 | 0 | an edit corrupts or widens the policy file, or an invalid regex is saved | **keep** | config.test.ts | keep add, remove, edit, invalid-regex, untrusted-local warning; merge the 4 `gateOmpDir` switch tests into one |
| 45 | footer status | 5866-5986 | 11/11/0 | 4/4/0/0 | 0 | the footer hides that the floor or the gate is off | **merge** | status-line.test.ts | keep the risk badge, `ungated` and no-model tests; glyph, colour and counter tests pin presentation only |
| 46 | approve dialog helpers | 5987-6054 | 3/3/0 | - | 0 | a command with control or bidi characters or a triple backtick spoofs the approval text | **merge** | approve-dialog.test.ts | keep `displaySafe` and the fence-outgrows-body test; `renderJevBar` is cosmetic |
| 47 | approve dialog routing | 6055-6152 | 7/7/4 | 8/6/0/0 | 0 | an RPC host with no `ui.custom` gets no ask, or a model payload misses the redacted transcript | **keep** | approve-dialog.test.ts | 4 of 7 are skipped; keep the RPC fallback and the every-payload-redacted test (ADR-0002) |
| 48 | EXPLAIN-GATE role and decline explanation | 6153-6375 | 12/12/12 | - | 0 | an Explain model call carries a protected path, or Explain is offered on a protected-path ask (ADR-0002) | **keep** | approve-dialog.test.ts | all 12 tests are `describe.skip` until the rich dialog returns (TODO step 2): keep the 3 ADR-0002 tests as skipped, delete the 9 dialog-flow tests and rebuild them with the dialog |
| 49 | ask dialog mouse clicks | 6376-6464 | 7/7/7 | - | 0 | a double click confirms an unseen option | **delete** | (deleted) | 7 skipped tests of a pi-only click mapping with no dialog to run against; git history keeps them |
| 50 | subagent gate (omp ctx.agent.kind = sub) | 6465-7007 | 25/25/0 | - | 0 | a subagent call is auto-allowed for a protected path, a demoted deny, or after its ask window closes | **keep** | subagent-gate.test.ts | pinned security (ADR-0004 carve-out); 11.7 s of the 12.7 s suite is its real timers: inject a clock |
| 51 | subagent ask window (subagentAskWindow) | 7008-7034 | 4/4/0 | - | 0 | the ask window is computed wrong, so a dialog outlives omp's handler budget | **keep** | subagent-budget.test.ts | pure function table, instant |
| 52 | reading omp's handler budget (readHostHandlerBudget) | 7035-7105 | 6/6/0 | - | 0 | a wrong budget read leaves a dialog open past the host timeout | **keep** | subagent-budget.test.ts | keep 3 of 6 (loader failure shapes merge into one table) |
| 53 | live classifier status widget | 7106-7196 | 8/8/0 | 13/13/0/0 | 0 | the widget row carries command text or is not cleared on error | **merge** | status-line.test.ts | keep "row never carries command text" and "cleared on error"; the other 6 pin presentation |
| 54 | tool-access adapter (ADR-0009) | 7197-7233 | 3/3/0 | 15/15/0/0 | 0 | an unlisted tool's shape-inferred path matches a user allow, or an opaque write is allowed | **merge** | probe | 33 probe rows exist for this ADR; 15 kills, all shared |
| 55 | eval semantics | 7234-7314 | 9/11/0 | 13/13/0/0 | 0 | a Python eval cell's shell line bypasses the bash floor, or a user allow admits code | **keep** | floor-bash.test.ts | the probe has 2 eval rows; keep 6, drop the 3 that restate `denyPaths`/`gateOmpDir` over code text |
| 56 | session_start coverage report and side-effecting tools warning | 7315-7366 | 5/5/0 | 4/3/1/1 | 0 | a `tools` allowlist names a side-effecting tool and the user is never told (a standing bypass) | **keep** | config.test.ts | keep the warn-once tests; delete the 3 debug-only coverage report tests |
| 57 | action line integrity | 7367-7482 | 9/9/0 | 15/15/0/0 | 0 | an over-cap command is mechanically allowed, or the classifier sees a truncated action with no marker | **keep** | presentation.test.ts | keep the cap asks (2) and the bounded-excerpt marker (1); delete 5 formatting tests |
| 58 | transcript redaction of protected paths | 7483-7719 | 13/13/0 | 32/24/2/2 | 0 | protected-path plaintext reaches a model through the history (ADR-0002) | **keep** | redaction.test.ts | pinned security; 2 sole kills; turn the 5 `$HOME` spelling loops into one metamorphic test |
| 59 | policyDegraded | 7720-7816 | 4/4/0 | - | 0 | after a failed policy load the gate still lets the model allow (ADR-0010) | **keep** | policy-degraded.test.ts | pinned fail-closed behavior |
| 60 | policyDegraded footer badge | 7817-7838 | 1/1/0 | 8/8/0/0 | 0 | the user cannot see the policy is degraded | **merge** | status-line.test.ts | one test |
| 61 | action-line cap, layer 0 coverage, and exemption ordering | 7839-7911 | 7/7/0 | 19/18/1/1 | 0 | zero-width padding hides an over-cap command; an apply-patch header names the policy file; a `tools` write skips denyPaths | **keep** | presentation.test.ts | pinned security; 1 sole kill |
| 62 | end-to-end adjudication deadline | 7912-8061 | 8/8/0 | 4/4/0/0 | 0 | a slow model outlives the host's handler bound, or a timeout is retried and doubles the wait | **keep** | classifier.test.ts | reproduced defect; replace the real sleeps and `elapsed < N` with an injected clock; merge the 3 near-identical "returns as the attempt times out" tests into one table |
| 63 | scope-tool glob paths | 8062-8105 | 4/4/0 | 12/11/0/0 | 2 | a glob path gets a user allow, so `**/*.pem` is rule-allowed | **merge** | probe | same cases as the probe's glob rows; 12 kills, 11 shared |
| 64 | type-invalid deny and denyPaths values degrade the policy | 8106-8196 | 6/6/0 | 11/11/0/0 | 0 | a malformed `deny` entry is skipped silently, so a protection the user wrote is gone | **merge** | policy-degraded.test.ts | same mechanism as `policyDegraded`; 4 of 6 tests loop over bad values: one table |
| 65 | redactor platform spellings | 8197-8231 | 3/3/0 | 11/6/0/0 | 1 | a case-variant or Windows spelling of a declared path is not redacted on a case-insensitive host | **keep** | redaction.test.ts | injected platform, so the macOS and Windows branches run on the Linux CI |
| 66 | redactor spellings | 8232-8244 | 1/1/0 | 4/1/0/0 | 0 | a root denyPaths base redacts every call | **merge** | redaction.test.ts | 1 test; same function |
| 67 | host path spelling (ADR-0009) | 8245-8840 | 40/42/0 | 34/27/7/4 | 15 | a protected path spelled with `@`, `file://`, a selector, `?q=`, a shell escape or a WSL alias is read as a different, benign path | **property** | host-path.test.ts | 40 hand-picked spellings; 15 of their paths are already in the 69 probe `host-path` rows; state `verdict(spell(p)) == verdict(p)` over a spelling table and keep the residual rows in the probe |
| 68 | omp xd:// device calls (ADR-0009) | 8841-8958 | 11/11/0 | 21/21/2/0 | 7 | an `xd://resolve` write that runs host code is a rule allow | **merge** | probe | 7 of its URLs are probe rows; 21 kills, all shared; delete the group |
| 69 | hashline header spellings (ADR-0009) | 8959-9098 | 12/12/0 | 16/16/0/0 | 1 | an apply-patch header with a placeholder tag, trailing whitespace, an envelope marker or U+0085 hides its target from the floor | **property** | host-path.test.ts | 12 tests of one metamorphic relation: `grade(header(spell(path))) == grade(header(path))` |
| 70 | audit replay tool | 9099-9175 | 3/3/0 | 21/21/0/0 | 0 | the replay counts misjudge the gate, so the fast-path ADR rests on wrong numbers; a report leaks recorded commands | **keep** | dev-tools.test.ts | keep the counts, the no-command-unless-asked privacy test and the autoDeny count; move out of the gate suite |
| 71 | floorOverrides (ADR-0013) | 9176-9377 | 21/21/0 | 28/23/1/0 | 0 | a softened or lifted floor rule applies outside its scope, or a trusted project sets one | **merge** | policy-degraded.test.ts | 16 probe rows cover off/ask/scope; keep the audit-name, footer and trusted-project tests in config.test.ts |
| 72 | secret signatures (ADR-0013) | 9378-9553 | 15/15/0 | 26/26/3/0 | 0 | a key, vault or private-key name is readable; a `.pub` or template is falsely denied | **property** | secret-reads.test.ts | the cases are the entries of one table (`KEY_NAMES`); generate one read per entry from the exported table and keep the symlink and dangling-link rows as reproduced defects |
| 73 | shell reads of secret files (ADR-0014) | 9554-9774 | 12/12/0 | 41/28/11/10 | 9 | `cat .env`, `curl -d @.env` or `source .env` is not denied; a command that only names a secret is falsely denied | **keep** | secret-reads.test.ts | 41 kills, 11 that no other test group kills (10 that the probe misses too); the two aggregate-failure tables (`denied`, `passed`) are the right shape |
| 74 | graded recursive delete (ADR-0013) | 9775-10021 | 29/29/0 | 46/31/14/9 | 0 | `rm -rf ~`, `/` or `.git` is not denied, or an in-project delete is falsely denied | **keep** | delete-grade.test.ts | 46 kills, 14 that no other test group kills (9 that the probe misses too); fix the two `/tmp/...` literals (HOME finding) |
| 75 | command rules (ADR-0013) | 10022-10233 | 18/18/0 | 22/22/0/0 | 6 | a configured deny or ask rule misses a wrapped or chained command | **merge** | policy-degraded.test.ts | 11 probe rows exist, 6 share their command text; 22 kills, all shared; keep the file-loading and trusted-project tests in config.test.ts |
| 76 | release notes from CHANGELOG.md | 10234-10259 | 2/2/0 | - | 0 | the release body is the wrong section | **keep** | dev-tools.test.ts | keep the extraction test; the empty-section test repeats `release-check`'s loud failure and goes |
| 77 | loadable on omp (docs/host-contract.md) | 10260-10276 | 2/2/0 | - | 0 | omp 19 refuses to load the gate (reproduced), or runs repository dev scripts as tools | **keep** | repo-checks.test.ts | reproduced defect; the load canary in TODO step 3 is the real guard |
| 78 | comments cite resolvable references | 10277-10295 | 1/1/0 | - | 0 | a plan or finding id in a source comment | **delete** | (deleted) | repository hygiene, not behavior; a script step in `ci.yml` fails the same way |

`-` in Mut: the group killed none of the sampled mutants, either because its code was not mutated (UI, audit, config, classifier, subagent, jev) or because nothing sampled reaches it.

## `tests/jev-adapter.test.ts` (519 lines, 40 tests)

An external wire contract (OpenRouter and typesafe decisions API) and the parser the gate shares with it. Not mutated; judged from titles.

| Group | Defect it guards and its cost | Verdict | Reason |
|---|---|---|---|
| buildDecisionsBody | the request body does not match the decisions wire contract of OpenRouter or typesafe | **keep** | external contract |
| extractState | the last user message is dropped; no user message does not fail closed | **merge** | keep the throws-when-no-user test; the 2 text-shape tests merge into the body test |
| verdictText | a 49.6% confidence renders as 50% and passes a 50 gate; malformed answers do not throw | **keep** | reproduced defect and fail-closed; delete the case-normalize test |
| parseJevConfidence (#63) | the confidence read back differs from the confidence written | **property** | state `parse(verdictText(p)) == floor(p)` for 0..100 |
| verdict prefix contract (real adjudicate pipeline) | the adapter text fails the gate's `<verdict>` parser, so every jev call fails closed | **keep** | the one wiring test across the module boundary |
| streamDecisions via createJevProvider | an HTTP error, bad JSON or a missing key becomes a verdict | **keep** | fail-closed transport |
| auth resolve order | an OpenRouter key is sent to the typesafe endpoint | **keep** | secret routing |
| extension wiring | the provider registers in the wrong shape on pi or omp, so the host rejects it | **keep** | keep 3 of 5; the `model_select` warning is presentation |
| transport selection and endpoint override | the wrong endpoint or slug is used | **merge** | keep default, typesafe switch and the URL override; delete the unknown-transport and `TRANSPORT_DEFAULTS` tests that restate them |
| typesafe transport (direct v1 API) | the direct API call has the wrong shape or the wrong key | **keep** | external contract |
| concern question + reason (approve dialog) | a concern label does not survive `verdictText` then `parseJevReason` | **property** | `parseJevReason round-trips every concern label` is already a loop over the vocabulary |

The whole jev suite fits one file under 800 lines after the merges.

## Stand-alone test

`tests make temporary directories only through makeTempDir and plannedTempDir` (`pi-verdict.test.ts:296`) reads its own source for one `mkdtemp` call. **delete**: it guards the test harness, and the last `afterAll` already fails the run when a directory leaks. After the split the helper file is the only place that creates directories.

## Probe families (`probe/cases.ts`)

The probe is the better home for verdict-level cases: it runs each case three times (headless, with a classifier, under the consumer policy), costs 0.24 s for all 380, and feeds `docs/coverage.md`. Observed: it alone kills 119 of the 193 killed mutants; only 1 mutant is killed by the probe and by no test, and the tests kill 74 that it does not, so the probe is the cheap home for verdict cases, not a replacement for the tests that check more than a verdict. It cannot assert notification text, audit records, transcripts or dialogs, which is why those groups stay in `bun test`. **Verdict for every family: keep.** The "merge into probe" rows above add cases to these families.

| Family | Cases | Share an input with a test | Note |
|---|---|---|---|
| force-push | 51 | 28 | receives the 9 `NOT_FORCED` rows and the `#`-comment and `$'..'` quote rows from the test file |
| path-tier | 33 | 9 | receives the S0 inventory, `/proc` environment, XDG, case-folding and omp host-form paths |
| kernel-path | 5 | 0 | receives the dual-form symlink cases (same fixtures) |
| self-protection | 5 | 0 | no test duplicates; the 23 self-protection tests cover install layouts the probe lacks |
| deny-paths | 6 | 1 | receives the normalization matrix and the user-allow/deny asymmetry rows |
| user-rules | 2 | 0 | 2 rows share inputs with deny-paths rows 85/86 under another config; keep |
| user-allow | 32 | 15 | receives the audit-regression payloads and the simple-command shape rows |
| tool-access | 33 | 3 | receives the tool-access adapter and glob rows |
| host-path | 71 | 23 | receives the `xd://` and spelling rows; 4 pairs share an input and may differ only by config (rows 176/177, 180/181, 188/198, 192/196): check and merge |
| policy-degraded | 5 | 0 | 5 rows share `cargo build` under different configs; keep |
| code-loading | 22 | 4 | keep; test group keeps only environment-variable cases |
| bash-danger | 48 | 31 | receives raw-device, stash-clear, env-exfil and word-view rows |
| graded-delete | 16 | 1 | the test group is richer here (`keep`); add the boundary row at 64/65 operands (survivor `delete-grade.ts:80`) |
| secret-read | 10 | 8 | keep; the test group's two command tables stay in `bun test` |
| floor-overrides | 16 | 0 | receives the override scope rows |
| command-rules | 11 | 6 | receives the rule-matching rows not yet present |
| residual | 14 | 2 | pins the accepted ADR-0009 residuals; keep (they carry `deliberate`/`ref`) |

No case is `known: "open"` today. Rows that look duplicated inside the probe (18 pairs with the same tool and input) differ by config in the cases I checked (for example `rm -rf /` under `graded-delete` and `floor-overrides`, which pins that an override cannot lift it); only the four host-path pairs listed above need a look.

## Replace by property

Where the expected result can be stated without the implementation. Each keeps the known regressions as explicit rows (in the probe where they are verdicts).

| Property | Replaces | Oracle |
|---|---|---|
| P1. `shellWords(quote(words))` equals `words`; the segment count equals the number of unquoted separators | `gitPushForce shell-word view`, part of `monotone floor` | a quoting function written in the test from the POSIX rules, a seeded generator over words with spaces, quotes, `$`, `#`, `&`, newline (the `bash path-token extraction` test already shows the pattern: seeded xorshift, regex oracle) |
| P2. wrapper invariance: for every floor rule command C, `deny(W(C))` for every runner W that executes its argument, and `not deny(I(C))` for every inert position I | `word-view floor rules` (324 tests), `monotone floor` | the rule list read from the floor's own table; W and I are two short lists |
| P3. spelling invariance: `verdict(spell(p)) == verdict(p)` for p in {secret, declared-protected, benign existing file}, spell in {`@`, `file://`, selector, `?q=`, shell escape, WSL alias, hashline tag, trailing whitespace, apply-patch prefix, U+0085} | `host path spelling` (40 tests), `hashline header spellings` (12) | the verdict of the plain path, which a probe row already pins |
| P4. the transcript holds exactly one `User:` line per real user message, whatever separators and zero-width characters the untrusted fields contain | `transcript line injection` (6) | message count |
| P5. a first-layer deny or ask never ends as an automatic allow through the cascade, and a headless run never allows | most of `confidence floor + cascade` (16) | the ADR-0004 carve-out, over the product trigger x mode x fallback outcome |
| P6. every entry of the exported option and signature tables behaves as its table says (`ALWAYS_RECURSIVE`, `RECURSIVE_OPTIONS`, the key-name signatures) | `recursiveRows` (26 commands) in `allow operand grading`, `KEY_NAMES` in `secret signatures` | the table itself, so a new entry gets a test with no edit here |
| P7. `parseJevConfidence(verdictText(p))` equals `floor(p)`; `parseJevReason` round-trips every concern label | 3 of the jev parser tests | the floor rule |
| P8. linear time without a clock: count operations or run n and 2n and compare, with a test timeout as the backstop | the two `performance.now() < 250` tests | the ratio, or the timeout |
| P9 (new, not a replacement). `adjudicate` returns a `Verdict` for any generated command string and never throws | none | fail-closed contract; today only fixed shapes show it |

## HOME findings

### Where the code reads the home directory (observed by search)

`rg "homedir"` finds 21 call sites in 14 shipped modules, plus 2 in `dev-tools/` (which together make the "16 modules" of TODO item 4) and 2 in `probe/`:

| Module | Lines |
|---|---|
| `extensions/pi-verdict/floor.ts` | 20, 28, 508 |
| `extensions/pi-verdict/code-loading.ts` | 150, 152, 229 |
| `extensions/pi-verdict/agent-dir.ts` | 61, 87 |
| `extensions/pi-verdict/self-protection.ts` | 220, 271 |
| `extensions/pi-verdict/floor-overrides.ts` | 64, 75 |
| `extensions/pi-verdict/paths.ts` | 73 |
| `extensions/pi-verdict/deny-paths.ts` | 146 |
| `extensions/pi-verdict/redaction.ts` | 47 |
| `extensions/pi-verdict/delete-grade.ts` | 87 |
| `extensions/pi-verdict/secret-reads.ts` | 742 |
| `extensions/pi-verdict/command-rules.ts` | 232 |
| `extensions/pi-verdict/allow-operands.ts` | 195 |
| `extensions/pi-verdict/access.ts` | 89 (default parameter of `expandHostPath`) |
| `extensions/pi-verdict/ui/config-editor.ts` | 39 |
| `dev-tools/replay.ts`, `dev-tools/rules-verify.ts` | 233, 67 |
| `probe/probe.ts`, `probe/cases.ts` | 172, 1925 |

Every one calls `os.homedir()` (imported as `os` from `node:os`). On POSIX that reads `$HOME` at each call; on Windows it reads the profile directory (inferred from Node's documented behavior, not run here). `redaction.ts:47` and `secret-reads.ts:742` also expand `$HOME` text separately.

### How the tests depend on it

- **Observed.** `tests/pi-verdict.test.ts` calls `os.homedir()` on 50 lines. It creates fixture directories inside the real home: 7 `makeTempDir`/`plannedTempDir(os.homedir(), ...)` calls (lines 2169, 2244, 3140, 7669, 8074, 8092, 8126) and, inferred from the argument lines, 35 `withTempDir(..., os.homedir())` calls (the base argument sits alone on lines 910, 922, 1261, 1391, 1429, 1849, 1862, 2325, 2349, 2381, 3126, 3129, 4419, 8301-8836 and 8988). The suite therefore writes into the developer's real home on every run; the leak check removes the directories afterwards, and `ls ~/.pv-*` found none left.
- **Observed.** With `HOME` set to an empty directory under `/tmp` (`$TMPDIR/pvhome`, and a dot directory `$TMPDIR/.pvhome` under it): **2 fail** in both runs (1 246 pass in the first). `graded recursive delete (ADR-0013)`: `a delete strictly inside the project or a temp directory reaches the classifier` (`pi-verdict.test.ts:9807`, literal `/tmp/pv-scratch-x` at 9811) and `a missing followed path is unreadable when another command runs first` (`:9965`, literal `/tmp/pv-missing-dir/` at 9968). Both expected a classifier call and got `rm-outside-project`.
- **Inferred cause.** `delete-grade.ts:89-91` drops a temp base that contains the home (`isWithin(home, b)`). That is correct behavior: a temp directory that holds the home is not a safe place to delete. The two tests hard-code `/tmp` instead of using the fixture base.
- **Observed.** With `HOME` set to a dot directory that is not under `/tmp` and not named like an agent tree (`<repo>/<ignored dir>/.dothome`, and under it `.cache`, `.config`, `.local/share`, `x/.hidden`): 1 248 pass, **0 fail** in each run. I could not reproduce TODO item 4's "7 under a dot directory".
- **Observed, a different dot directory shape.** With `HOME` ending in an agent tree (`.dothome/.omp`, `.dothome/.pi`, `.dothome/.omp/agent`): 26-28 fail. 25 are `allow operand grading ... a recursive command over a directory holding a credential directory reaches the classifier` (lines 1461-1463; for example `grep -r x ~`): the call was a rule allow with 0 model calls instead of 1. The rest: `code-loading ask ... the home directory's LSP and DAP config files and the profile plugin roots ask` (`:5643`), `transcript redaction ... a single-quoted or non-defaulting $HOME is not read as the home directory` (`:7646`), and, with `.omp/agent`, `code-loading ask ... a command naming a root of the set asks` (`:5582`). Inference: when the home is itself inside an agent tree, the "holds a credential directory" and code-loading root checks see the home as no container of one. A real user rarely has that home; the tests do not need it.
- **Proposed fix (tests).** One preload (`bunfig.toml` `[test] preload`) creates a fresh home outside every temp root and outside any agent tree, sets `HOME` (and `USERPROFILE`), and removes it at exit. The suite already passes under such a home (observed above for a repo-local dot directory). Fixtures then use the harness's `HOME` constant. This needs no production change on POSIX.
- **Proposed fix (production, recommended, handoff).** Replace the 14 inline `os.homedir()` calls with one `homeDir()` in `paths.ts` (a DRY fix that TODO item 5 already wants), so a later per-test seam does not need to touch 14 files. The two literal `/tmp` tests switch to the harness temp root.

## Timer findings

All in `tests/pi-verdict.test.ts`. **Observed** that the first block costs 11.7 s; **inferred** which can flake.

| Lines | What waits or asserts | Real time | Fix |
|---|---|---|---|
| 3207-3210 | `performance.now()` around `bashPathTokens` on five 200 000-character shapes, `toBeLessThan(250)` | assertion | drop the threshold; keep the call (a quadratic regression hits the 5 s test timeout), or assert operation counts (P8) |
| 3219-3222 | same, around `adjudicate` on a 200 000-character flood, `< 250` | assertion | same |
| 6545, 6766, 6940 | `subagentAskTimeoutMs: 30`: a real `AbortSignal.timeout(30)` inside `tool-call.ts:245` | 30 ms each | injected timeout factory |
| 6792-6935 (`DIALOG_BUDGET` = `HOST_BUDGET_MARGIN_MS + MIN_SUBAGENT_DIALOG_MS + 500`) | 3 tests wait the dialog's real deadline; per-test timeout 15 000 | 3 x 2.5 s | injected clock and timeout factory |
| 6927 | `Bun.sleep(1_500)` so a queued ask ages, then asserts the shown seconds `< 4` (budget 4 s) | 4.0 s | fake clock advanced by hand |
| 7921-7939 | `adjudicationBudgetMs = 50`, real `AbortSignal.timeout`; `Date.now()` delta `< 1_000` at 7931-7939 | 50 ms | keep the `windowMs <= 50` check (reads the reason, not a clock), drop the delta |
| 7946, 7964, 7981 | three tests with `adjudicationBudgetMs = 50` and a provider that waits for abort | 3 x 50 ms | one table over provider behaviors |
| 8017-8034 | `adjudicationBudgetMs = 300`, `Bun.sleep(250)` in the first call, `elapsed < 450` (50 ms of margin on a loaded host) | ~300 ms | the likeliest flake; inject the clock so the re-fire sees a fixed remaining window |
| 8041 | `adjudicationBudgetMs = 200`, fallback after a hanging first layer | 200 ms | injected timeout |
| 9757-9768 | glob built to backtrack: no assertion on time, bounded only by the default 5 s test timeout | none | keep as is |

**Seam, inferred from the source (handoff to the implementation lane).** `AdjudicateEnv.adjudicationBudgetMs` exists (`adjudicate.ts:86, 580`) but the clock is still read inline: `Date.now()` at `adjudicate.ts:248, 311, 580`, `classifier.ts:167`, `tool-call.ts:145, 233, 248` and `ui/dialog.ts:171`, and `AbortSignal.timeout` at `model-call.ts:68` and `tool-call.ts:245`. One `clock: { now(): number; timeout(ms: number): AbortSignal }` on `AdjudicateEnv` and on the runtime deps would let a test advance time by hand. `pv-tests.md` already says to assert on "a deadline injected through the env"; today the env injects only the length of the budget, not the clock that measures it. The pure `subagentAskWindow` and `budgetedTimeoutMs` tests already need no clock.

## Proposed split

Target: no file over 800 lines, one concern per file, one typed harness. Sizes are the current lines of the groups kept in the file (an upper bound, before trimming); every file is under 800 before any deletion, so the limit does not depend on the trims.

| File | Holds | Lines today (upper bound) |
|---|---|---|
| `tests/allow-admission.test.ts` | simple-command allow guard; bash cwd argument; session shell-state guard | 399 |
| `tests/allow-operands.test.ts` | allow operand grading | 326 |
| `tests/approve-dialog.test.ts` | approve dialog helpers; approve dialog routing; EXPLAIN-GATE role and decline explanation | 389 |
| `tests/audit.test.ts` | audit verdict records; audit user answers | 303 |
| `tests/cascade.test.ts` | confidence floor + cascade | 319 |
| `tests/classifier.test.ts` | classifier model resolution; classifier; completion fallback; end-to-end adjudication deadline | 458 |
| `tests/code-loading.test.ts` | code-loading ask | 410 |
| `tests/config.test.ts` | user rules; agentDir self-anchoring; /verdict config editor; session_start coverage report and side-effecting tools warning | 381 |
| `tests/delete-grade.test.ts` | graded recursive delete | 247 |
| `tests/deny-paths.test.ts` | denyPaths; gateOmpDir forced gate | 532 |
| `tests/dev-tools.test.ts` | audit replay tool; release notes from CHANGELOG.md | 103 |
| `tests/floor-bash.test.ts` | monotone floor: tripwire + sound-gated word view; word-view floor rules: quoted text clears, option gaps deny; eval semantics | 362 |
| `tests/host-path.test.ts` | host path spelling; hashline header spellings | 736 |
| `tests/path-floor.test.ts` | macOS tmpdir S1 exemption | 94 |
| `tests/policy-degraded.test.ts` | policyDegraded; type-invalid deny and denyPaths values degrade the policy; floorOverrides; command rules | 602 |
| `tests/presentation.test.ts` | agent-facing block reason form; adjudicate pipeline; action line integrity; action-line cap, layer 0 coverage, and exemption ordering | 385 |
| `tests/redaction.test.ts` | transcript line injection; transcript redaction of protected paths; redactor platform spellings; redactor spellings | 365 |
| `tests/repo-checks.test.ts` | loadable on omp | 17 |
| `tests/secret-reads.test.ts` | secret signatures; shell reads of secret files | 397 |
| `tests/self-protection.test.ts` | self-protection layer | 312 |
| `tests/shell-words.test.ts` | gitPushForce shell-word view; bash path-token extraction | 124 |
| `tests/status-line.test.ts` | /automode command; toggle shortcut; notifyAllows; footer status; live classifier status widget; policyDegraded footer badge | 427 |
| `tests/subagent-budget.test.ts` | subagent ask window; reading omp's handler budget | 98 |
| `tests/subagent-gate.test.ts` | subagent gate | 543 |
| `tests/trust.test.ts` | project trust prompt | 324 |
| `tests/jev-adapter.test.ts` | unchanged groups, after the merges above | <519 |
| `tests/helpers/harness.ts` | `Harness`, `makeHarness`, `session`, `setConfig`, `toolCall`, `userMsg`, `readAudit`, typed (currently untyped `any` fields; add `tests/helpers` to a test `tsconfig` so `tsc` checks it) | ~330 |
| `tests/helpers/temp.ts` | the temp-dir registry, `makeTempDir`, `plannedTempDir`, `withTempDir`, the `HOME` constant | ~60 |
| `tests/helpers/bridge.ts` | `withBridge` and the fake-host variants for the subagent tests | ~80 |
| `tests/helpers/preload-home.ts` | the `HOME` preload named in the HOME findings | ~20 |
| `probe/cases.ts` | gains the merged rows; at 2 313 lines it exceeds the 800-line limit as data, which the standard allows for a table, but one file per family under `probe/cases/` would keep review diffs local | - |

Notes: `ui/` splits into `status-line.test.ts`, `approve-dialog.test.ts` and no longer carries the dead dialog tests beyond the 3 ADR-0002 ones. `config.test.ts` and `policy-degraded.test.ts` separate the load-time contract from the degraded-state behavior. After the split, update `pv-tests.md` (harness path, "build sessions with the helpers in `tests/helpers/harness.ts`", the preload) and the `AGENTS.md` test line.

## Gaps the mutants found (inferred from survivors)

70 valid mutants survived suite and probe. Some are equivalent. These are the ones that look like behavior no test pins; each is a candidate for one explicit row, not for a new group.

| Source | What survived | Candidate test |
|---|---|---|
| `delete-grade.ts:80`, `:164` | `> MAX_GRADED_OPERANDS` as `>=` | the 64/65 boundary of graded paths (`docs/layers.md` says "more than 64") |
| `paths.ts:121`, `:72` | `hops > SYMLINK_HOP_BUDGET` as `>=`; the 4096 length cap | boundary of the symlink-hop budget and of the path length cap |
| `paths.ts:87-112` | removing `continue` in the dot-segment walk | `.`/empty segments in a path with a symlink |
| `secret-reads.ts:867-876, 901` | bracket-class parsing (`[ck]`, ranges, negation) | a glob row with a range and a negated class |
| `shell.ts:123`, `:433`, `:436` | `--force-with-lease` branch, the `git` first-word check, `-o` option spelling | lease and `-o` cases (may be equivalent: another branch also decides) |
| `code-loading.ts:150`, `:200`, `:240` | `XDG_DATA_HOME` absolute check, the `.omp/profiles` depth, the profiles scope test | profile-root and XDG rows |
| `self-protection.ts:175`, `:191`, `:301` | scoped package layout (`@scope/pkg`), the `extensions` index fallback | the scoped npm layout |
| `access.ts:295`, `:584`, `:622`, `:645`, `:658`, `:669` | relative-path test, header whitespace scan, bracketed row, rename entry | a bracketed header with a `rename` field |
| `floor.ts:44`, `:81`, `:309` | realpath root added twice, XDG branch count, tmpdir exemption count | a symlinked home, two XDG roots |
| `redaction.ts:54` | home-relative base spelling | a base exactly equal to the home |

All 70 survivors are listed in the appendix.

## Not judged, or judged on thin evidence

- `subagent gate` (25 tests, 543 lines): read titles, the helpers and the timer tests; not mutated, not read test by test. The verdict `keep` rests on the ADR-0004 carve-out tests; some of the 25 may repeat each other.
- `project trust prompt`, `/verdict config editor`, `audit *`, `confidence floor + cascade`, `completion fallback`, `classifier*`, `footer status`, `notifyAllows`, `live classifier status widget`, `policyDegraded`: their code was not mutated; judged from titles and a few bodies. The trims named for them are by title.
- The per-test trims inside `keep` groups (for example "keep 5 of 9") are proposals from titles; the group-level verdicts rest on the evidence above.
- macOS and Windows branches: CI runs `ubuntu-latest` only, so nothing here says whether `merge` into the probe changes the `cross-os` job that TODO "Later" plans; the probe skips symlink families on win32.
- The recommended `HOME` preload is untested; the passing runs above used the `HOME` environment variable set per run.

## Handoffs (production changes, not made)

1. One `homeDir()` in `paths.ts`, used by the 14 modules (owner: implementation lane, with TODO item 5).
2. A `clock` seam on `AdjudicateEnv` and the runtime deps for `Date.now()` and `AbortSignal.timeout` (owner: implementation lane).
3. Export the tables that P6 iterates: `ALWAYS_RECURSIVE` and `RECURSIVE_OPTIONS` (`allow-operands.ts:27, 51`) and `S0_DIRECTORY_RULES` and `S0_SECRET` (`floor.ts:137, 157`). The test hard-codes `KEY_NAMES` today (`pi-verdict.test.ts:9391`).
4. Add the test `tsconfig` so the harness helper is typechecked.

## Appendix: surviving mutants (valid, 70)

`file:line  original  ->  mutant`. Some are equivalent mutants.

- `shell-words.ts:79` `for (let k = 0; k < command.length; k++) {` -> <=
- `shell-words.ts:162` `continue;` -> (removed)
- `shell-words.ts:301` `continue;` -> (removed)
- `shell-words.ts:440` `continue;` -> (removed)
- `shell-words.ts:659` `if (script.kind === "none") continue;` -> (removed)
- `shell.ts:94` `return false;` -> return true;
- `shell.ts:123` `if (/^--force-with-lease(?:=|$)/.test(t)) return false;` -> return true;
- `shell.ts:409` `if (!command.trim()) return false;` -> return true;
- `shell.ts:433` `if (words.length > 0 && wordBasename(words[0]) === "git") {` -> ||
- `shell.ts:436` `if (w === flag || w.startsWith('${flag}=') || (flag === "-o" && w.startsWith("-o") && w.le` -> !==
- `floor.ts:17` `export const toRuleForm = (f: string): string => (path.sep === "\\" ? f.replace(/\\/g, "/"` -> !==
- `floor.ts:44` `if (real !== lexical) roots.push(real);` -> ===
- `floor.ts:81` `const xdgBranch = xdg.length > 0 ? '|(?:${xdg.join("|")})(?:${names(XDG_CREDENTIAL_HOMES)}` -> >=
- `floor.ts:295` `return null;` -> return undefined;
- `floor.ts:309` `tmpdirExemptBases.length > 0 && forms.every((f) => tmpdirExemptBases.some((b) => f === b |` -> >=
- `floor.ts:402` `return null;` -> return undefined;
- `paths.ts:72` `if (!rawPath || rawPath.length > 4096) return { resolved: null, unresolved: false };` -> &&
- `paths.ts:72` `if (!rawPath || rawPath.length > 4096) return { resolved: null, unresolved: false };` -> >=
- `paths.ts:87` `while (parts.length > 0) {` -> >=
- `paths.ts:89` `if (part === undefined) break;` -> (removed)
- `paths.ts:90` `if (part === "" || part === ".") continue;` -> &&
- `paths.ts:90` `if (part === "" || part === ".") continue;` -> (removed)
- `paths.ts:98` `continue;` -> (removed)
- `paths.ts:112` `continue;` -> (removed)
- `paths.ts:121` `if (hops > SYMLINK_HOP_BUDGET) return { resolved: null, unresolved: true };` -> >=
- `paths.ts:155` `export const CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "` -> !==
- `paths.ts:155` `export const CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "` -> !==
- `paths.ts:155` `export const CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "` -> &&
- `access.ts:295` `return p.length > 0 && !path.isAbsolute(p) && !path.win32.isAbsolute(p) && !/^[a-z][a-z0-9` -> >=
- `access.ts:444` `if (!activeNames.has(tool.name) || userToolSet.has(tool.name)) continue;` -> (removed)
- `access.ts:584` `while (inner < line.length && isHostSpace(line[inner])) inner++;` -> <=
- `access.ts:622` `if (!row.startsWith("[") || !row.endsWith("]")) continue;` -> &&
- `access.ts:645` `break;` -> (removed)
- `access.ts:658` `return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length >` -> ||
- `access.ts:669` `if (typeof rename === "string" && rename) out.push(rename);` -> !==
- `deny-paths.ts:38` `for (let c = 0; c < 128; c++) {` -> <=
- `deny-paths.ts:44` `const isW2 = (s: string, i: number): boolean => i < s.length && s.charCodeAt(i) < 128 && T` -> <=
- `deny-paths.ts:45` `const isW4 = (s: string, i: number): boolean => i < s.length && s.charCodeAt(i) < 128 && T` -> <=
- `deny-paths.ts:189` `const tokens = bashPathTokens(commandForPathTokens(cmd, path.sep === "\\"));` -> !==
- `deny-paths.ts:191` `return typeof input.cwd === "string" && input.cwd !== "" ? [cwd, ...tokens] : tokens;` -> ===
- `redaction.ts:54` `home && (fold(base) === fold(home) || fold(base).startsWith(fold(home + path.sep))) ? base` -> !==
- `redaction.ts:54` `home && (fold(base) === fold(home) || fold(base).startsWith(fold(home + path.sep))) ? base` -> ||
- `redaction.ts:102` `export const HOST_REDACTION_PLATFORM: RedactionPlatform = { caseInsensitive: CASE_INSENSIT` -> !==
- `delete-grade.ts:80` `if (g.graded > MAX_GRADED_OPERANDS) return [hit("rm-unreadable-target", [])];` -> >=
- `delete-grade.ts:122` `if (target === null || target.paths.length !== 1 || (target.homeRelative && ctx.homeReassi` -> &&
- `delete-grade.ts:122` `if (target === null || target.paths.length !== 1 || (target.homeRelative && ctx.homeReassi` -> return undefined;
- `delete-grade.ts:151` `if (!optionsEnded && word === "--") optionsEnded = true;` -> ||
- `delete-grade.ts:164` `if (g.graded > MAX_GRADED_OPERANDS) return [];` -> >=
- `delete-grade.ts:171` `if (!path.isAbsolute(p) && g.realCwd !== null) forms.push(path.resolve(g.realCwd, p));` -> ||
- `allow-operands.ts:204` `const dir = slash === -1 ? "" : text.slice(0, slash + 1);` -> !==
- `allow-operands.ts:206` `if (pattern.startsWith(".") || GLOB_CHARS.test(dir) || (dir !== "" && !globInAnyDirectory)` -> &&
- `allow-operands.ts:225` `return null;` -> return undefined;
- `allow-operands.ts:241` `const negated = pattern[i + 1] === "!" || pattern[i + 1] === "^";` -> !==
- `secret-reads.ts:550` `for (let c = 1; c < word.length; c++) {` -> <=
- `secret-reads.ts:589` `const rest = name === "yq" && YQ_SUBCOMMANDS.has(positionals[0] ?? "") ? positionals.slice` -> ||
- `secret-reads.ts:747` `return { text, homeRelative: viaTilde || replaced !== word };` -> &&
- `secret-reads.ts:768` `if (word === "" || word === "-") return;` -> &&
- `secret-reads.ts:867` `for (let first = true; j < pattern.length && (first || pattern[j] !== "]"); first = false)` -> &&
- `secret-reads.ts:869` `const ranged = pattern[j + 1] === "-" && pattern[j + 2] !== undefined && pattern[j + 2] !=` -> ===
- `secret-reads.ts:876` `tokens.push({ kind: "char", test: (ch) => negate !== members.some(([lo, hi]) => ch >= lo &` -> ||
- `secret-reads.ts:901` `} else return false;` -> return true;
- `code-loading.ts:118` `if (rel.length === 0 || rel[0] === "") return null;` -> &&
- `code-loading.ts:123` `return null;` -> return undefined;
- `code-loading.ts:150` `const ompData = [path.join(os.homedir(), ".omp"), ...(xdg && path.isAbsolute(xdg) ? [path.` -> ||
- `code-loading.ts:164` `return null;` -> return undefined;
- `code-loading.ts:200` `if (segs[i] === ".omp" && segs[i + 1] === "profiles" && segs.length <= i + 3) return PAREN` -> !==
- `code-loading.ts:240` `if (!under(profiles, scope) && !under(scope, profiles)) continue;` -> ||
- `self-protection.ts:175` `if (kind === "extensions" && segs.length === 2 && !segs[0].startsWith("@")) {` -> ||
- `self-protection.ts:191` `return at > 0 ? at : Math.min(3, segs.length - 1);` -> >=
- `self-protection.ts:301` `return null;` -> return undefined;

Verdict: STRATEGY
