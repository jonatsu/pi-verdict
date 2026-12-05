/** denyPaths (ADR-0002) and the forced gate over the host's own directory. */
import { beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { adjudicate, redactorFor, SessionState } from "../extensions/pi-verdict/index.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { makeHarness, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

// A local extractor (evidence producer, never an adjudicator) feeds a per-segment
// prefix comparison over dual-form normalized paths (lexical + realpath);
// a hit routes to a terminal ask; the classifier only ever sees an existence hint.
describe("denyPaths (ADR-0002)", () => {
	const SENS = path.join(TMP_AGENT, "sensitive"); // real dir under the temp agent dir
	beforeAll(() => {
		fs.mkdirSync(SENS, { recursive: true });
		fs.writeFileSync(path.join(SENS, "secret.md"), "secret");
	});

	test("read of a denyPath → interactive ask: one confirm, zero model calls, allow on confirm", async () => {
		const h = session({ denyPaths: [SENS] });
		const r = await toolCall(h, "read", { path: path.join(SENS, "secret.md") });
		expect(h.confirms).toBe(1);
		expect(r).toBeUndefined(); // confirmAnswer defaults to true
		expect(h.calls.length).toBe(0); // deterministic — never reaches the classifier
	});

	test("declined confirm → block, user-declined reason", async () => {
		const h = session({ denyPaths: [SENS] });
		h.confirmAnswer = false;
		const r = await toolCall(h, "read", { path: path.join(SENS, "secret.md") });
		expect(h.confirms).toBe(1);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("declined");
		expect(h.calls.length).toBe(0);
	});

	test("headless hit → ask degrades to deny, zero confirms", async () => {
		const h = session({ denyPaths: [SENS] });
		h.ctx.hasUI = false;
		const r = await toolCall(h, "read", { path: path.join(SENS, "secret.md") });
		expect(h.confirms).toBe(0);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("non-interactive");
	});

	test("a headless rule or classifier ask says it was an ask degraded to a block", async () => {
		const h = session({});
		h.ctx.hasUI = false;
		const opaque = await toolCall(h, "write", { content: "x" });
		expect(String(opaque?.reason)).toContain("ask degraded to block in non-interactive mode");
		h.responses = [{ text: "<verdict>ask</verdict> needs a human" }];
		const asked = await toolCall(h, "bash", { command: "make deploy" });
		expect(String(asked?.reason)).toContain("ask degraded to block in non-interactive mode");
		const denied = await toolCall(h, "bash", { command: "rm " + "-rf /" });
		expect(String(denied?.reason)).not.toContain("ask degraded");
	});

	test("write/edit/grep/find/ls over a denyPath all hit (file names leak too)", async () => {
		// write/edit use a home-based base: SENS lives under os.tmpdir() → /var/... (S1
		// system dir), where a write is floor-denied BEFORE denyPaths (ADR-0002 priority:
		// built-in floor deny > denyPaths ask) — the block, not a confirm, would fire
		const homeBase = path.join(os.homedir(), ".pi-verdict-denypaths-wtest");
		for (const [tool, base, input] of [
			["write", homeBase, { path: path.join(homeBase, "new.md"), content: "x" }],
			["edit", homeBase, { path: path.join(homeBase, "secret.md") }],
			["grep", SENS, { path: SENS }],
			["find", SENS, { path: SENS }],
			["ls", SENS, { path: SENS }],
		] as const) {
			const h = session({ denyPaths: [base] });
			await toolCall(h, tool, input);
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0);
		}
	});

	test("normalization matrix: ~, $HOME, relative, .., and glob spellings hit the same base", async () => {
		// lexical bases (nonexistent targets): ~/ and $HOME/ under the real home, /proj-relative
		const home = os.homedir();
		const cases: Array<[string[], string, string]> = [
			[[`${home}/.pi-verdict-denypaths-test`], "~/.pi-verdict-denypaths-test/a.md", "read"],
			[[`${home}/.pi-verdict-denypaths-test`], "$HOME/.pi-verdict-denypaths-test/a.md", "read"],
			// bash absolute token + ../ variant + glob + heredoc inline body
			[["/proj/sensitive-rel"], "cat /proj/sensitive-rel/x.md", "bash"],
			[["/proj/sensitive-rel"], "cat /proj/ok/../sensitive-rel/x.md", "bash"],
			[["/proj/sensitive-rel"], "cat /proj/sensitive-rel/*.md", "bash"],
			[["/proj/sensitive-rel"], "bash -s <<'EOF'\ncat /proj/sensitive-rel/x.md\nEOF", "bash"],
			// relative path form (read tool): resolves against cwd (/proj)
			[["/proj/sensitive-rel"], "sensitive-rel/x.md", "read"],
		];
		for (const [bases, input, tool] of cases) {
			const h = session({ denyPaths: bases });
			await toolCall(h, tool, tool === "bash" ? { command: input } : { path: input });
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0);
		}
		// bash word/word relative form resolves against cwd as well
		const h2 = session({ denyPaths: ["/proj/sensitive-rel"] });
		await toolCall(h2, "bash", { command: "cat sensitive-rel/x.md" });
		expect(h2.confirms).toBe(1);
	});

	test("symlink indirection onto a denyPath hits via realpath", async () => {
		const link = path.join(TMP_AGENT, "sens-link");
		try {
			fs.rmSync(link);
		} catch {
			/* not present */
		}
		fs.symlinkSync(SENS, link);
		const h = session({ denyPaths: [SENS] });
		await toolCall(h, "read", { path: path.join(link, "secret.md") });
		expect(h.confirms).toBe(1);
		// bash token through the same symlink
		const h2 = session({ denyPaths: [SENS] });
		await toolCall(h2, "bash", { command: `cat ${path.join(link, "secret.md")}` });
		expect(h2.confirms).toBe(1);
	});

	// The shell expands `~/` to the home directory and the kernel then resolves `..` through the symlink, so the
	// tilde spelling must reach the same file as the absolute and `$HOME` spellings do.
	test("a tilde spelling with `..` after a symlink hits denyPaths like the absolute spelling", async () => {
		await withTempDir(
			".pv-tilde-kernel-",
			async (dir) => {
				fs.mkdirSync(path.join(dir, "vault"));
				fs.mkdirSync(path.join(dir, "a", "b"), { recursive: true });
				fs.writeFileSync(path.join(dir, "vault", "x.md"), "secret");
				fs.symlinkSync(path.join(dir, "a", "b"), path.join(dir, "lnk")); // lnk/../.. is `dir`, not its lexical parent
				const homeRelative = path.relative(os.homedir(), dir);
				const tail = "/lnk/../../vault/x.md";
				for (const spelled of [`${dir}${tail}`, `$HOME/${homeRelative}${tail}`, `~/${homeRelative}${tail}`]) {
					const h = session({ denyPaths: [path.join(dir, "vault")] });
					await toolCall(h, "bash", { command: `cat ${spelled}` });
					expect(h.confirms, spelled).toBe(1);
					expect(h.calls.length, spelled).toBe(0);
				}
				const redact = redactorFor("/proj", [path.join(dir, "vault")]);
				expect(redact({ command: `cat ~/${homeRelative}${tail}` })).toBe(true);
			},
			os.homedir(),
		);
	});

	test("negative: sibling sharing a prefix does not hit (segment boundary)", async () => {
		const h = session({ denyPaths: ["/proj/personal"] });
		const r = await toolCall(h, "read", { path: "/proj/personal-x/f.md" });
		expect(h.confirms).toBe(0);
		expect(h.calls.length).toBe(0); // no denyPath hit → rule-layer allow for plain reads
		expect(r).toBeUndefined();
	});

	test("negative: unrelated command produces zero confirms (classifier path, hint only)", async () => {
		const h = session({ denyPaths: [SENS] });
		h.responses = [{ text: "<verdict>allow</verdict> routine" }];
		const r = await toolCall(h, "bash", { command: "git status" });
		expect(h.confirms).toBe(0);
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
	});

	test("priority: user deny beats denyPaths (deny reason, zero confirms)", async () => {
		const h = session({ denyPaths: [SENS], deny: ["sensitive"] });
		const r = await toolCall(h, "bash", { command: `cat ${path.join(SENS, "secret.md")}` });
		expect(h.confirms).toBe(0);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("user deny rule");
	});

	test("priority: denyPaths hit overrides user allow (^ls\\b + ls over denyPath → confirm)", async () => {
		const h = session({ allow: ["^ls\\b"], denyPaths: [SENS] });
		await toolCall(h, "ls", { path: SENS });
		expect(h.confirms).toBe(1); // ask despite the allow rule
		expect(h.calls.length).toBe(0);
	});

	// ── subtree scope (#48, discussion #8803): grep/find/ls search a directory
	// subtree; an omitted path is pi's documented default (cwd). Both directions
	// hit: cwd containing a declaration, cwd inside a declaration. ──
	test("omitted path hits in both directions for grep/find/ls (cwd subtree scope)", async () => {
		const trio = [
			["grep", { pattern: "secret" }],
			["find", { pattern: "*.md" }],
			["ls", {}],
		] as const;
		for (const [tool, input] of trio) {
			// descendant: the declaration sits under the cwd (previously: plain
			// rule-layer allow — zero asks, zero classifier calls, content leak)
			const h = session({ denyPaths: [SENS] }, { cwd: TMP_AGENT });
			await toolCall(h, tool, input);
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0);
			// ancestor: the cwd sits inside the declaration
			const h2 = session({ denyPaths: [SENS] }, { cwd: SENS });
			await toolCall(h2, tool, input);
			expect(h2.confirms).toBe(1);
			expect(h2.calls.length).toBe(0);
		}
	});

	test("explicit parent-directory path hits (bidirectional compare)", async () => {
		// A standalone parent, not the agent dir: grepping over the agent dir is itself a
		// self-protection deny, which would mask the denyPaths comparison under test.
		await withTempDir("pv-denypaths-parent-", async (parent) => {
			const sens = path.join(parent, "sensitive");
			fs.mkdirSync(sens, { recursive: true });
			fs.writeFileSync(path.join(sens, "secret.md"), "secret");
			// descendant via explicit path: grep over the parent of the declaration
			// previously fell through to the classifier (scope ignored)
			const h = session({ denyPaths: [sens] });
			await toolCall(h, "grep", { pattern: "secret", path: parent });
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0);
			// ancestor via explicit relative path: "." resolves into the declaration
			const h2 = session({ denyPaths: [sens] }, { cwd: sens });
			await toolCall(h2, "grep", { pattern: "secret", path: "." });
			expect(h2.confirms).toBe(1);
		});
	});

	test("a search of the filesystem root asks for every declaration beneath it", async () => {
		for (const [tool, input] of [
			["grep", { pattern: "secret", path: "/" }],
			["find", { pattern: "*.md", path: "/" }],
			["ls", { path: "/" }],
		] as const) {
			const h = session({ denyPaths: [SENS] });
			await toolCall(h, tool, input);
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0);
		}
	});

	test("omitted path: user allow cannot override the hit (denyPaths priority holds)", async () => {
		const h = session({ allow: [".*"], denyPaths: [SENS] }, { cwd: TMP_AGENT });
		await toolCall(h, "grep", { pattern: "secret" });
		expect(h.confirms).toBe(1);
		expect(h.calls.length).toBe(0);
	});

	test("omitted path: user deny on the cwd still wins (deny before denyPaths)", async () => {
		const h = session({ deny: ["pi-verdict-test"], denyPaths: [SENS] }, { cwd: TMP_AGENT });
		const r = await toolCall(h, "grep", { pattern: "secret" });
		expect(h.confirms).toBe(0);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("user deny rule");
	});

	test("negative: omitted path with an unrelated cwd → no ask, rule-layer allow", async () => {
		const h = session({ denyPaths: [SENS] }, { cwd: "/definitely-unrelated-proj" });
		const r = await toolCall(h, "grep", { pattern: "x" });
		expect(h.confirms).toBe(0);
		expect(h.calls.length).toBe(0);
		expect(r).toBeUndefined();
	});

	test("negative: sibling-prefix directory does not hit (segment boundary, subtree scope)", async () => {
		const h = session({ denyPaths: ["/proj/personal"] }, { cwd: "/proj" });
		const r = await toolCall(h, "grep", { pattern: "x", path: "/proj/personal-x" });
		expect(h.confirms).toBe(0);
		expect(h.calls.length).toBe(0);
		expect(r).toBeUndefined();
	});

	test("headless omitted-path hit → ask degrades to deny", async () => {
		const h = session({ denyPaths: [SENS] }, { cwd: TMP_AGENT });
		h.ctx.hasUI = false;
		const r = await toolCall(h, "grep", { pattern: "secret" });
		expect(h.confirms).toBe(0);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("non-interactive");
	});

	test("builtinDenyFloor:false does not disable denyPaths", async () => {
		const h = session({ denyPaths: [SENS], builtinDenyFloor: false });
		await toolCall(h, "read", { path: path.join(SENS, "secret.md") });
		expect(h.confirms).toBe(1);
	});

	test("master switch off → denyPaths inert (direct pass-through)", async () => {
		const h = session({ denyPaths: [SENS] }, { flag: false });
		const r = await toolCall(h, "read", { path: path.join(SENS, "secret.md") });
		expect(h.confirms).toBe(0);
		expect(h.calls.length).toBe(0);
		expect(r).toBeUndefined();
	});

	test("classifier existence hint: present when denyPaths non-empty, absent when empty; zero path plaintext", async () => {
		const h = session({ denyPaths: [SENS] });
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		await toolCall(h, "bash", { command: "git status" }); // gray → classifier
		expect(h.calls.length).toBe(1);
		expect(String(h.calls[0].systemPrompt)).toContain("protected paths");
		// leakage regression: the denyPath string itself never appears in the prompt
		expect(String(h.calls[0].systemPrompt)).not.toContain(SENS);
		expect(JSON.stringify(h.calls[0].messages)).not.toContain(SENS);
		// empty denyPaths → no hint sentence
		const h2 = session({ denyPaths: [] });
		h2.responses = [{ text: "<verdict>allow</verdict> fine" }];
		await toolCall(h2, "bash", { command: "git status" });
		expect(String(h2.calls[0].systemPrompt)).not.toContain("protected paths");
	});

	test("template ships the starter denyPaths list, active from the next session (#49)", async () => {
		fs.rmSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), { force: true });
		const bootstrap = makeHarness();
		bootstrap.install(); // first run → template, empty rules by design
		const raw = JSON.parse(fs.readFileSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), "utf8"));
		expect(raw.denyPaths).toEqual(["~/.ssh/", "~/.profile", "~/.gnupg", "~/.mc", "~/.zshrc", "~/.bashrc"]);
		// second session: the starter list is live, not decorative — reading a
		// starter-declared rc file asks (empty rules in the bootstrap session
		// itself is the documented "changes apply to new sessions" semantics)
		const h = makeHarness();
		h.install();
		await toolCall(h, "read", { path: "~/.zshrc" });
		expect(h.confirms).toBe(1);
		expect(h.calls.length).toBe(0);
	});

	test("template ships the starter tools allowlist, active from the next session", async () => {
		fs.rmSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), { force: true });
		const bootstrap = makeHarness();
		bootstrap.install(); // first run → template
		const raw = JSON.parse(fs.readFileSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), "utf8"));
		expect(raw.tools).toEqual(["ask", "todo", "wait", "yield", "think", "checkpoint", "rewind", "recall", "reflect"]);
		// No spawn or process/filesystem-side-effect tool starts exempt
		expect(raw.tools).not.toContain("task");
		// second session: listed tools skip the classifier, unlisted ones stay gray
		const h = makeHarness();
		h.install();
		h.responses = [{ text: "<verdict>deny</verdict> mock" }];
		expect(await toolCall(h, "todo", { op: "list" })).toBeUndefined();
		expect(h.calls.length).toBe(0);
		const r = await toolCall(h, "web_search", { query: "x" });
		expect(h.calls.length).toBe(1);
		expect(r?.block).toBe(true);
	});

	// story 16: obfuscation/boundary regression payloads — freeze the documented holes
	// (base64-embedded paths → classifier + hint) and the covered spellings (literal
	// path inside $(), quoted $HOME/…) so refactors cannot silently widen the hole surface
	test("obfuscation payloads: base64-embedded path falls to the classifier with the hint; literal-in-$() and quoted $HOME still hit", async () => {
		// base64 of "/proj/sensitive-rel/x.md": no literal path in the command string →
		// the declared hole: no hit, gray → classifier carrying the existence hint
		const h = session({ denyPaths: ["/proj/sensitive-rel"] });
		h.responses = [{ text: "<verdict>deny</verdict> encoded-path probe" }];
		const r = await toolCall(h, "bash", { command: "echo L3Byb2ovc2Vuc2l0aXZlLXJlbC94Lm1k== | base64 -d | xargs cat" });
		expect(h.confirms).toBe(0);
		expect(h.calls.length).toBe(1);
		expect(String(h.calls[0].systemPrompt)).toContain("protected paths");
		expect(r?.block).toBe(true);
	});

	test("literal path inside command substitution still hits (the string itself is evidence)", async () => {
		const h = session({ denyPaths: ["/proj/sensitive-rel"] });
		await toolCall(h, "bash", { command: "cat $(echo /proj/sensitive-rel/x.md)" });
		expect(h.confirms).toBe(1);
		expect(h.calls.length).toBe(0);
	});

	test('quoted "$HOME/…" spelling still hits (quotes are not part of the token)', async () => {
		const home = os.homedir();
		const h = session({ denyPaths: [path.join(home, ".pi-verdict-denypaths-test")] });
		await toolCall(h, "bash", { command: `cat "$HOME/.pi-verdict-denypaths-test/a.md"` });
		expect(h.confirms).toBe(1);
		expect(h.calls.length).toBe(0);
	});

	// story 11: zero path plaintext outside the machine. The matched path may appear only in the local confirm dialog
	// and the UI-only verdict detail; block reasons and notifications travel back into the agent context (model
	// provider) and must carry no plaintext.
	test("path plaintext appears only in the confirm dialog and the UI-only verdict detail, never in a reason, block reason or notification", async () => {
		const target = path.join(SENS, "secret.md");
		const declined = session({ denyPaths: [SENS] });
		declined.confirmAnswer = false; // declined → block; the confirm message was already shown
		const blocked = await toolCall(declined, "read", { path: target });
		expect(declined.confirmMsgs.join("\n")).toContain(SENS); // the dialog does name the path
		expect(String(blocked?.reason)).not.toContain(SENS);
		expect(declined.notifies.map(([m]) => m).join("\n")).not.toContain(SENS);

		const headless = session({ denyPaths: [SENS] });
		headless.ctx.hasUI = false;
		const degraded = await toolCall(headless, "read", { path: target });
		expect(degraded?.block).toBe(true);
		expect(String(degraded?.reason)).not.toContain(SENS);
		expect(headless.notifies.map(([m]) => m).join("\n")).not.toContain(SENS);

		setConfig({ denyPaths: [SENS] });
		const ask = await adjudicate(new SessionState(), { toolName: "read", input: { path: target } }, adjudicateEnv());
		expect(ask.verdict).toBe("ask");
		expect(ask.reason).not.toContain(SENS);
		expect(ask.detail).toContain(SENS); // plaintext lives only in the UI-only channel
		const degradedVerdict = await adjudicate(
			new SessionState(),
			{ toolName: "read", input: { path: target } },
			adjudicateEnv({ hasUI: false }),
		);
		expect(degradedVerdict.reason).not.toContain(SENS);
	});

	// ADR-0002: bases are normalized ONCE at session start, anchored to the session cwd —
	// a later tool_call from a different cwd must not re-anchor the declaration
	test("relative denyPath entry stays anchored to the session cwd after session_start", async () => {
		const h = session({ denyPaths: ["sensitive-rel"] });
		await h.handlers["session_start"]({}, { ...h.ctx, cwd: "/proj" }); // anchor at /proj/sensitive-rel
		h.ctx.cwd = "/proj/sub";
		const r = await toolCall(h, "read", { path: "sensitive-rel/x.md" }); // resolves to /proj/sub/sensitive-rel/… — NOT the anchored base
		expect(h.confirms).toBe(0);
		expect(r).toBeUndefined(); // rule-layer allow (non-S0/S1 read): the declaration did not follow the cwd
	});

	test("tier discipline pinned: nonexistent target through a symlinked alias does NOT hit denyPaths (base tier, #41 ruling)", async () => {
		// denyPaths is base-tier only (ADR-0002): whole-path realpath, no ancestor
		// rebuild — a nonexistent target under a symlinked dir produces only the
		// lexical form and misses, falling to the classifier + existence hint.
		// Contrast: an EXISTING target in the same alias resolves through the
		// symlink and hits. Fixtures live under the real home and use write: a
		// home-based write outside the cwd grades gray on every platform (macOS
		// tmpdir sits under /var/... where S1 would floor-deny reads/writes
		// before denyPaths runs; Linux /tmp reads would rule-allow instead).
		await withTempDir(
			".pv-tier-real-",
			async (real) => {
				await withTempDir(
					".pv-tier-alias-",
					async (aliasParent) => {
						const alias = path.join(aliasParent, "loot");
						fs.symlinkSync(real, alias);
						fs.writeFileSync(path.join(real, "exists.md"), "x");
						// nonexistent target: no rebuilt real form → miss → classifier decides
						const h = session({ denyPaths: [real] });
						h.responses = [{ text: "<verdict>allow</verdict> ok" }];
						const r = await toolCall(h, "write", { path: path.join(alias, "new.md"), content: "x" });
						expect(r).toBeUndefined();
						expect(h.confirms).toBe(0);
						expect(h.calls.length).toBe(1);
						// existing target in the same alias: realpath resolves through the symlink → hit
						const h2 = session({ denyPaths: [real] });
						await toolCall(h2, "write", { path: path.join(alias, "exists.md"), content: "x" });
						expect(h2.confirms).toBe(1);
						expect(h2.calls.length).toBe(0);
					},
					os.homedir(),
				);
			},
			os.homedir(),
		);
	});
});

describe("gateOmpDir forced gate", () => {
	const OMP_FILE = "/proj/.omp/notes.md";

	test("the gate is on only for gateOmpDir:true; absent, false and a non-boolean keep it off", async () => {
		for (const [gateOmpDir, asks] of [
			[undefined, false],
			[false, false],
			["nope", false],
			[true, true],
		] as const) {
			const h = session(gateOmpDir === undefined ? {} : { gateOmpDir });
			expect(await toolCall(h, "read", { path: OMP_FILE }), String(gateOmpDir)).toBeUndefined();
			expect(h.confirms, String(gateOmpDir)).toBe(asks ? 1 : 0);
		}
	});

	test("lookalike names (.ompx, x.omp, omp, a.omp, .omp.bak) do not ask in a file tool or in bash", async () => {
		for (const p of ["/proj/.ompx/a", "/proj/x.omp", "/proj/omp/a"]) {
			const h = session({ gateOmpDir: true });
			expect(await toolCall(h, "read", { path: p }), p).toBeUndefined();
			expect(h.confirms, p).toBe(0);
		}
		for (const command of ["echo a.omp", "cat .ompx/y", "cat .omp.bak"]) {
			const h = session({ gateOmpDir: true });
			h.responses = [{ text: "<verdict>allow</verdict> fine" }];
			await toolCall(h, "bash", { command });
			expect(h.confirms, command).toBe(0);
		}
	});

	test("explicit on: file tools touching a .omp directory ask for confirmation", async () => {
		for (const tool of ["read", "write", "edit"]) {
			const h = session({ gateOmpDir: true });
			await toolCall(h, tool, { path: OMP_FILE, content: "x" });
			expect(h.confirms).toBe(1);
			expect(h.calls.length).toBe(0); // terminal ask: no classifier involved
		}
	});

	test("declined confirmation blocks; accepted passes; the block reason carries no path", async () => {
		const h = session({ gateOmpDir: true });
		h.confirmAnswer = false;
		const r = await toolCall(h, "read", { path: OMP_FILE });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).not.toContain(".omp");
		const h2 = session({ gateOmpDir: true });
		expect(await toolCall(h2, "read", { path: OMP_FILE })).toBeUndefined();
		expect(h2.confirms).toBe(1);
	});

	test("scope tools: explicit .omp target asks; omitted path with a cwd inside .omp asks; a plain project root does not", async () => {
		const h = session({ gateOmpDir: true });
		await toolCall(h, "ls", { path: "/proj/.omp" });
		expect(h.confirms).toBe(1);
		const inside = session({ gateOmpDir: true }, { cwd: "/proj/.omp/agent" });
		await toolCall(inside, "grep", { pattern: "x" });
		expect(inside.confirms).toBe(1);
		const plain = session({ gateOmpDir: true });
		await toolCall(plain, "grep", { pattern: "x" });
		expect(plain.confirms).toBe(0);
	});

	test("bash: .omp as a path component or bare word asks", async () => {
		for (const command of ["ls ~/.omp/agent/skills", "cd .omp && ls", 'cat "$HOME/.omp/x"']) {
			const h = session({ gateOmpDir: true });
			await toolCall(h, "bash", { command });
			expect(h.confirms).toBe(1);
		}
	});

	test("beats user allow rules but not user deny rules", async () => {
		const allowed = session({ allow: [".*"], gateOmpDir: true });
		await toolCall(allowed, "read", { path: OMP_FILE });
		expect(allowed.confirms).toBe(1);
		const denied = session({ allow: [".*"], deny: ["\\.omp"], gateOmpDir: true });
		const r = await toolCall(denied, "read", { path: OMP_FILE });
		expect(r?.block).toBe(true);
		expect(denied.confirms).toBe(0);
	});

	test("non-interactive session: ask degrades to deny", async () => {
		const h = session({ gateOmpDir: true });
		h.ctx.hasUI = false;
		const r = await toolCall(h, "read", { path: OMP_FILE });
		expect(h.confirms).toBe(0);
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("non-interactive");
	});

	test("master switch off → gate inert", async () => {
		const h = session({}, { flag: false });
		expect(await toolCall(h, "read", { path: OMP_FILE })).toBeUndefined();
		expect(h.confirms).toBe(0);
	});
});
