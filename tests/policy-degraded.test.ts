/** A degraded policy, floor overrides and command rules (ADR-0010, ADR-0013). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { verifyRulebook } from "../dev-tools/rules-verify.ts";
import { newArgBudget, parseRulebook } from "../extensions/pi-verdict/command-rules.ts";
import { SessionState } from "../extensions/pi-verdict/index.ts";
import { clearAudit, type Harness, makeHarness, readAudit, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { makeTempDir, plannedTempDir, withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("policyDegraded", () => {
	const CFG = path.join(TMP_AGENT, "config", "pi-verdict.json");
	/** Writes raw config text, creating the config dir first (an isolated test run never
	 *  passes through setConfig, which is what normally creates it). Mirrors the
	 *  malformed-config test's direct-write setup. */
	const writeRaw = (text: string): void => {
		fs.mkdirSync(path.dirname(CFG), { recursive: true });
		fs.writeFileSync(CFG, text);
	};

	test("a config parse failure warns at session_start and withholds every model-originated allow (headless)", async () => {
		writeRaw('{"allow": ["^ls\\b",}'); // invalid JSON — parse failure (EMPTY_RULES.audit is false here, so no audit record is expected)
		const h = makeHarness();
		h.install();
		await h.handlers["session_start"]({}, h.ctx);
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("policy degraded"))).toBe(true); // primary signal (ADR-0010)

		h.ctx.hasUI = false; // headless: the withheld ask degrades to a deny
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "echo hi" });
		expect(r?.block).toBe(true);
		expect(h.calls.length).toBe(1); // it did reach the classifier — the allow was withheld after, not before
		expect(r?.reason).toContain("policy degraded"); // every block reason names the state
	});

	test("a skipped deny entry marks degraded; the withheld classifier allow reaches a confirm, headless degrades to a degraded-policy deny", async () => {
		// valid JSON, but deny carries an invalid regex → compile() skips it → degraded
		writeRaw(JSON.stringify({ allow: ["^echo hi"], deny: ["("], audit: true }));

		const h = makeHarness();
		h.install();
		await h.handlers["session_start"]({}, h.ctx);
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("policy degraded"))).toBe(true);

		// interactive: the classifier allow becomes a confirm instead of a silent pass —
		// the command must be GRAY (no allow rule matches it) or the rule layer allows
		// before the classifier is ever reached.
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		h.confirmAnswer = false; // decline
		const r = await toolCall(h, "bash", { command: "echo yo" });
		expect(h.calls.length).toBe(1);
		expect(h.confirms).toBe(1);
		expect(r?.block).toBe(true);
		expect(r?.reason).toContain("policy degraded"); // every block reason names the state

		// user allow is SUSPENDED while degraded (ADR-0010): `echo hi` matches the still-loaded
		// allow rule ["^echo hi"] but must NOT mechanically allow — it reaches the classifier,
		// whose allow is then withheld like any other model-originated allow.
		clearAudit();
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		h.confirmAnswer = false; // decline
		const allowed = await toolCall(h, "bash", { command: "echo hi" });
		expect(h.calls.length).toBe(2); // classifier reached — no rule-layer allow
		expect(h.confirms).toBe(2); // and withheld into a confirm, not silently passed
		expect(allowed?.block).toBe(true);
		expect(allowed?.reason).toContain("policy degraded");

		// headless: the same withheld ask degrades to a deny, recorded with the
		// degraded-policy origin (the AuditRecord `source`)
		clearAudit();
		h.ctx.hasUI = false;
		const headless = await toolCall(h, "bash", { command: "echo yo again" });
		expect(headless?.block).toBe(true);
		const rec = readAudit()[0];
		expect(rec.verdict).toBe("deny");
		expect(rec.source).toBe("degraded-policy");
	});

	test("a healthy config never sets the state: a classifier allow passes with no degradation", async () => {
		setConfig({ allow: ["^echo hi"] });
		const h = makeHarness();
		h.install();
		await h.handlers["session_start"]({}, h.ctx);
		expect(h.notifies.some(([m]) => m.includes("policy degraded"))).toBe(false);

		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "echo hi" });
		expect(r).toBeUndefined(); // allowed normally — nothing withheld
		expect(h.confirms).toBe(0);
	});

	test("/automode status names the state", async () => {
		writeRaw('{"allow": ["^ls\\b",}');
		const h = makeHarness();
		h.install();
		await h.handlers["session_start"]({}, h.ctx);
		const before = h.notifies.length;
		await h.commands.automode.handler("", h.ctx);
		// assert ONLY what the /automode call itself produced — the session-start warning
		// above already contains "policy degraded" and would satisfy a whole-array check
		// (a bare .some() here would not pin policyHint).
		const statusNotices = h.notifies.slice(before);
		expect(statusNotices).toHaveLength(1);
		expect(statusNotices[0]?.[0]).toContain("policy degraded");
	});

	// A type-invalid deny or denyPaths value is a protection the user wrote and the gate cannot apply: it is named and
	// degrades the policy (ADR-0010) rather than being skipped silently.
	const reload = (cfg: object): { skipped: string[]; degraded: boolean } => {
		fs.mkdirSync(path.join(TMP_AGENT, "config"), { recursive: true });
		fs.writeFileSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), JSON.stringify(cfg));
		const state = new SessionState(TMP_AGENT);
		const report = state.reloadRules(os.tmpdir());
		return { skipped: report.skipped, degraded: state.policyDegraded };
	};

	test("a type-invalid deny or denyPaths value or entry is named and degrades; a well-formed list does not", () => {
		const rows: Array<[cfg: object, degraded: boolean, named: string]> = [
			...["deny", "denyPaths"].flatMap(
				(key): Array<[object, boolean, string]> => [7, { a: 1 }, true].map((bad) => [{ [key]: bad }, true, key]),
			),
			[{ deny: ["^curl\\b", 42] }, true, "deny: 42"],
			[{ denyPaths: ["/ok/path", 42] }, true, "denyPaths"],
			[{ deny: ["^curl\\b"], denyPaths: ["/some/where"] }, false, ""],
		];
		for (const [cfg, degraded, named] of rows) {
			const r = reload(cfg);
			expect(r.degraded, JSON.stringify(cfg)).toBe(degraded);
			if (named) expect(r.skipped.join(" "), JSON.stringify(cfg)).toContain(named);
			else expect(r.skipped, JSON.stringify(cfg)).toEqual([]);
		}
	});

	test("a config whose top level is not an object is one failed load that degrades the policy (ADR-0010)", () => {
		const file = path.join(TMP_AGENT, "config", "pi-verdict.json");
		for (const cfg of [["^ls\\b"], "^ls", 7, true, null]) {
			const r = reload(cfg as never);
			expect(r.degraded, JSON.stringify(cfg)).toBe(true);
			expect(r.skipped, JSON.stringify(cfg)).toHaveLength(1); // one note, not one unknown key per index
			expect(r.skipped[0], JSON.stringify(cfg)).toContain(file);
			expect(r.skipped[0], JSON.stringify(cfg)).toContain("top level must be a JSON object");
		}
	});

	test("a single string is treated as a one-element list with a note and keeps its protection", async () => {
		const cwd = makeTempDir(os.homedir(), ".pv-str-");
		try {
			for (const key of ["deny", "denyPaths"]) {
				const r = reload({ [key]: "x" });
				expect(r.degraded).toBe(false);
				expect(r.skipped.join(" ")).toContain(key);
			}
			const h = session({ denyPaths: path.join(cwd, "secrets") } as never, { cwd });
			h.confirmAnswer = false;
			await h.handlers.session_start({}, h.ctx);
			expect(h.confirms).toBe(0);
			const w = await toolCall(h, "write", { path: path.join(cwd, "secrets", "x"), content: "y" });
			expect(h.confirms).toBe(1); // the protected-path ask
			expect(w?.block).toBe(true);
			const d = session({ deny: "^curl\\b" } as never, { cwd });
			await d.handlers.session_start({}, d.ctx);
			const c = await toolCall(d, "bash", { command: "curl https://example.com" });
			expect(c?.block).toBe(true);
			expect(d.calls).toHaveLength(0); // a rule deny, no classifier call
		} finally {
			fs.rmSync(cwd, { recursive: true, force: true });
		}
	});

	test("a string deny in a trusted project override is coerced too", async () => {
		await withTempDir("pv-proj-str-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ deny: "^echo marker" }));
			const trustFile = path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
			fs.rmSync(trustFile, { force: true });
			const h = session({}, { cwd: dir });
			(h as any).selectIndex = 0; // Trust
			try {
				await h.handlers.session_start({}, h.ctx);
				expect(h.notifies.some(([m]) => m.includes("policy degraded"))).toBe(false);
				expect((await toolCall(h, "bash", { command: "echo marker" }))?.block).toBe(true);
			} finally {
				fs.rmSync(trustFile, { force: true });
			}
		});
	});

	test("a trusted project override with a type-invalid deny entry degrades the policy", async () => {
		await withTempDir("pv-proj-invalid-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ deny: ["^echo marker", 42] }));
			const trustFile = path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
			fs.rmSync(trustFile, { force: true });
			const h = session({ deny: ["^echo user-deny"] }, { cwd: dir });
			(h as any).selectIndex = 0; // Trust
			try {
				await h.handlers.session_start({}, h.ctx);
				expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("policy degraded"))).toBe(true);
				expect((await toolCall(h, "bash", { command: "echo marker" }))?.block).toBe(true); // valid entry still applies
			} finally {
				fs.rmSync(trustFile, { force: true });
			}
		});
	});
});

describe("floorOverrides (ADR-0013)", () => {
	const BASE = plannedTempDir(os.tmpdir(), "pv-floor-overrides-");
	const PROJ = path.join(BASE, "proj");
	const KEYS = path.join(PROJ, "test-keys");
	const OUTSIDE = path.join(BASE, "outside");
	const PEM = "key." + "pem";
	beforeAll(() => {
		fs.mkdirSync(KEYS, { recursive: true });
		fs.mkdirSync(OUTSIDE, { recursive: true });
		fs.writeFileSync(path.join(KEYS, PEM), "test key");
		fs.writeFileSync(path.join(OUTSIDE, PEM), "test key");
		fs.symlinkSync(OUTSIDE, path.join(KEYS, "escape"));
	});
	afterAll(() => fs.rmSync(BASE, { recursive: true, force: true }));

	const headless = (floorOverrides: unknown, cfg: Parameters<typeof setConfig>[0] = {}, cwd: string = PROJ): Harness => {
		const h = session({ ...cfg, floorOverrides }, { cwd });
		h.ctx.hasUI = false;
		return h;
	};
	const reloadNotes = async (h: Harness): Promise<string> => {
		await h.handlers.session_start({}, h.ctx);
		return h.notifies.map(([m]) => m).join("\n");
	};

	test("a softened ask beats a user allow rule", async () => {
		const h = headless({ "S0:pem": "ask" }, { allow: [".*"] });
		expect(String((await toolCall(h, "read", { path: path.join(KEYS, PEM) }))?.reason)).toContain("softened to an ask");
	});

	test("a scoped bash override reads where a leading cd or git -C moves the command", async () => {
		const sudo = "su" + "do ls";
		const scoped = { sudo: { action: "ask", paths: [PROJ] }, "git-push-force": { action: "ask", paths: [PROJ] } };
		const reasonOf = async (command: string) => String((await toolCall(headless(scoped), "bash", { command }))?.reason);
		expect(await reasonOf(`cd ${KEYS} && ${sudo}`)).toContain("softened to an ask");
		expect(await reasonOf(`cd ${OUTSIDE} && ${sudo}`)).not.toContain("softened");
		expect(await reasonOf(`ls; cd ${KEYS}; ${sudo}`)).not.toContain("softened");
		expect(await reasonOf(`git -C ${OUTSIDE} push --force`)).not.toContain("softened");
		expect(await reasonOf(`git '-C' ${OUTSIDE} push --force`)).not.toContain("softened");
		expect(await reasonOf(`GIT_DIR=${OUTSIDE}/.git git push --force`)).not.toContain("softened");
		expect(await reasonOf(`env -C${OUTSIDE} git push --force`)).not.toContain("softened");
	});

	test("a scoped git override stays off once an earlier call exported a git variable", async () => {
		const h = headless({ "git-push-force": { action: "ask", paths: [PROJ] } });
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "bash", arguments: { command: "export GIT_WORK_TREE=$HOME" } }] },
		});
		expect(String((await toolCall(h, "bash", { command: "git push --force" }))?.reason)).not.toContain("softened");
	});

	test("rules that cannot be overridden stay on and are named: rm-root and the raw-text rm-recursive of a Python cell", async () => {
		for (const [rule, command] of [
			["rm-" + "root", "rm " + "-rf /"],
			["rm-" + "recursive", "rm " + "-rf ~/"],
		]) {
			const h = headless({ [rule]: "off" });
			expect(await reloadNotes(h), rule).toContain("this rule cannot be overridden");
			expect((await toolCall(h, "bash", { command }))?.block, rule).toBe(true);
		}
	});

	test("an unknown rule id is ignored and named, without degrading the policy", async () => {
		const notes = await reloadNotes(headless({ "S0:nope": "off" }));
		expect(notes).toContain("floorOverrides.S0:nope: unknown rule id");
		expect(notes).not.toContain("policy degraded");
	});

	test("a scope path that covers the home directory is refused", async () => {
		const notes = await reloadNotes(headless({ "S0:pem": { action: "off", paths: ["~"] } }));
		expect(notes).toContain("covers the home directory");
	});

	test("a scope path that is a symlink to the home directory is refused", async () => {
		const link = path.join(BASE, "home-link");
		fs.symlinkSync(os.homedir(), link);
		try {
			const h = headless({ "S0:pem": { action: "off", paths: [link] } });
			expect(await reloadNotes(h)).toContain("covers the home directory");
			expect((await toolCall(h, "read", { path: path.join(KEYS, PEM) }))?.block).toBe(true);
		} finally {
			fs.rmSync(link, { force: true });
		}
	});

	test("an entry with a key other than action and paths is refused, not widened to everywhere", async () => {
		const h = headless({ "S0:pem": { action: "off", path: [KEYS] } });
		expect(await reloadNotes(h)).toContain("floorOverrides.S0:pem");
		expect((await toolCall(h, "read", { path: path.join(OUTSIDE, PEM) }))?.block).toBe(true);
	});

	test("a scoped code-loading off lifts an in-scope write and asks where a form leaves the scope", async () => {
		const ompDir = path.join(PROJ, ".omp");
		const agentExt = path.join(BASE, "home", ".omp", "agent", "extensions");
		fs.mkdirSync(path.join(ompDir, "tools"), { recursive: true });
		fs.mkdirSync(agentExt, { recursive: true });
		fs.symlinkSync(agentExt, path.join(ompDir, "extensions"));
		try {
			const h = headless({ "code-loading": { action: "off", paths: [ompDir] } });
			h.responses = [{ text: "<verdict>allow</verdict> fine" }];
			const inScope = await toolCall(h, "write", { path: path.join(ompDir, "tools", "x.ts"), content: "x" });
			expect(String(inScope?.reason ?? "")).not.toContain("host code-loading location");
			const escaped = await toolCall(h, "write", { path: path.join(ompDir, "extensions", "new.ts"), content: "x" });
			expect(String(escaped?.reason)).toContain("host code-loading location");
		} finally {
			fs.rmSync(ompDir, { recursive: true, force: true });
		}
	});

	test("the audit names the lifted rule", async () => {
		clearAudit();
		const h = headless({ "S0:pem": "off" }, { audit: true });
		await toolCall(h, "read", { path: path.join(KEYS, PEM) });
		const record = readAudit().find((r: any) => r.kind === "rule");
		expect(record).toMatchObject({ verdict: "allow", rule: "path-read", overrides: ["override:S0:pem"] });
		clearAudit();
	});

	test("/automode and the footer name active overrides", async () => {
		const h = session({ floorOverrides: { "S0:pem": { action: "ask", paths: [KEYS] } } }, { cwd: PROJ });
		await h.commands.automode.handler("", h.ctx);
		expect(h.notifies.at(-1)?.[0]).toContain("floor overrides: S0:pem ask (scoped)");
		await h.handlers.session_start({}, h.ctx);
		expect(h.statusSets.some(([, t]) => t.includes("floor overrides 1"))).toBe(true);
	});

	test("a trusted project config cannot set floorOverrides", async () => {
		await withTempDir("pv-proj-overrides-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ floorOverrides: { "S0:pem": "off" } }));
			fs.writeFileSync(path.join(dir, PEM), "test key");
			const trustFile = path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
			fs.rmSync(trustFile, { force: true });
			const h = session({}, { cwd: dir });
			(h as any).selectIndex = 0; // Trust
			try {
				await h.handlers.session_start({}, h.ctx);
				expect(h.notifies.map(([m]) => m).join("\n")).toContain("floorOverrides: not overridable per project");
				expect((await toolCall(h, "read", { path: path.join(dir, PEM) }))?.block).toBe(true);
			} finally {
				fs.rmSync(trustFile, { force: true });
			}
		});
	});
});

describe("command rules (ADR-0013)", () => {
	const BASE = plannedTempDir(os.tmpdir(), "pv-command-rules-");
	const PROJ = path.join(BASE, "proj");
	const RULES_DIR = () => path.join(TMP_AGENT, "config", "pi-verdict-rules");
	beforeAll(() => fs.mkdirSync(PROJ, { recursive: true }));
	afterAll(() => {
		fs.rmSync(BASE, { recursive: true, force: true });
		fs.rmSync(RULES_DIR(), { recursive: true, force: true });
	});

	const BULK_ADD = {
		name: "no-bulk-add",
		command: "git",
		subcommand: "add",
		block_args: ["-A", "--all", "-u", "."],
		reason: "Name the paths.",
	};
	const RESTART = {
		name: "system-restart",
		command: "systemctl",
		match: { command_path: ["restart"], exclude_args: ["--user"] },
		action: "ask",
		reason: "Restarting a system unit changes the host.",
	};
	const headless = (cfg: Parameters<typeof setConfig>[0] = {}): Harness => {
		const h = session({ commandRules: [BULK_ADD, RESTART], ...cfg }, { cwd: PROJ });
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		return h;
	};
	const reason = async (command: string, cfg: Parameters<typeof setConfig>[0] = {}): Promise<string> =>
		String((await toolCall(headless(cfg), "bash", { command }))?.reason ?? "classifier allow");
	const notes = async (h: Harness): Promise<string> => {
		await h.handlers.session_start({}, h.ctx);
		return h.notifies.map(([m]) => m).join("\n");
	};

	test("a deny rule blocks its command with the rule's id and reason, without the classifier", async () => {
		const h = headless();
		const r = await toolCall(h, "bash", { command: "git add -A" });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("command rule user-command:no-bulk-add: Name the paths.");
		expect(h.calls).toHaveLength(0);
	});

	test("the rule reads past wrappers, git's global options, chains, sh -c, short bundles and continued lines", async () => {
		for (const command of ["timeout 5 git add --all", "ls && git add -u", "git add -vAn", "gi\\\nt add -A", "/usr/bin/git add ."]) {
			expect(await reason(command)).toContain("user-command:no-bulk-add");
		}
	});

	test("text the command never runs does not match", async () => {
		for (const command of ["echo git add -A", "git add -- src/a.ts", "git commit -Am fix", "grep -r 'git add .' docs"]) {
			expect(await reason(command)).toBe("classifier allow");
		}
	});

	test("past the word read limit every tripwire hit decides", async () => {
		const padded = `git add -A ${"git ".repeat(30000)}`;
		expect(await reason(padded)).toContain("user-command:no-bulk-add");
		expect(await reason(`git commit -m 'git add -A' ${"x".repeat(70000)}`)).toContain("user-command:no-bulk-add");
	});

	test("a rule applies to the shell lines of a Python cell", async () => {
		const h = headless();
		const r = await toolCall(h, "eval", { language: "py", code: "!git add -A" });
		expect(String(r?.reason)).toContain("user-command:no-bulk-add");
	});

	test("a rulebook file in the rules directory loads, and its hits carry the book name", async () => {
		fs.mkdirSync(RULES_DIR(), { recursive: true });
		fs.writeFileSync(
			path.join(RULES_DIR(), "local.json"),
			JSON.stringify({ name: "local", rulebook_version: 1, rules: [{ ...BULK_ADD, intent: "keep commits scoped" }] }),
		);
		expect(await reason("git add .", { commandRules: [], commandRuleFiles: ["local.json"] })).toContain("user-command:local/no-bulk-add");
	});

	test("a rule file outside the rules directory is skipped, named, and degrades the policy", async () => {
		const outside = path.join(BASE, "book.json");
		fs.writeFileSync(outside, JSON.stringify({ name: "outside", rulebook_version: 1, rules: [BULK_ADD] }));
		const h = headless({ commandRules: [], commandRuleFiles: [outside] });
		expect(await notes(h)).toContain("is outside");
		expect(String((await toolCall(h, "bash", { command: "git add ." }))?.reason)).not.toContain("command rule");
		expect(String(h.notifies.map(([m]) => m).join("\n"))).toContain("degraded");
	});

	test("an invalid rule is skipped, named, and degrades the policy", () => {
		fs.mkdirSync(path.join(TMP_AGENT, "config"), { recursive: true });
		fs.writeFileSync(
			path.join(TMP_AGENT, "config", "pi-verdict.json"),
			JSON.stringify({ commandRules: [{ ...BULK_ADD, extra: 1 }, BULK_ADD] }),
		);
		const state = new SessionState(TMP_AGENT);
		const report = state.reloadRules(PROJ);
		expect(state.policyDegraded).toBe(true);
		expect(report.skipped.join("\n")).toContain("unknown field extra");
		expect(state.userRules.commandRules.rules.map((r) => r.id)).toEqual(["user-command:no-bulk-add"]);
	});

	test("a trusted project may add inline rules but not name rule files", async () => {
		await withTempDir("pv-proj-command-rules-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			const project = {
				commandRules: [{ name: "no-rebase-pull", command: "git", subcommand: "pull", block_args: ["--rebase"], reason: "Merge instead." }],
			};
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ ...project, commandRuleFiles: ["x.json"] }));
			const trustFile = path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
			fs.rmSync(trustFile, { force: true });
			const h = session({ commandRules: [BULK_ADD] }, { cwd: dir });
			(h as any).selectIndex = 0; // Trust
			try {
				expect(await notes(h)).toContain("commandRuleFiles: not overridable per project");
				h.ctx.hasUI = false;
				expect(String((await toolCall(h, "bash", { command: "git pull --rebase" }))?.reason)).toContain("project-command:no-rebase-pull");
				expect(String((await toolCall(h, "bash", { command: "git add ." }))?.reason)).toContain("user-command:no-bulk-add");
			} finally {
				fs.rmSync(trustFile, { force: true });
			}
		});
	});

	test("self-protection denies agent writes to the rules directory", async () => {
		const h = headless();
		const write = await toolCall(h, "write", { path: path.join(RULES_DIR(), "local.json"), content: "{}" });
		expect(write?.block).toBe(true);
		expect(String(write?.reason)).toContain("self-protection");
		const shell = await toolCall(h, "bash", { command: `cd ${path.join(TMP_AGENT, "config")} && echo {} > pi-verdict-rules/local.json` });
		expect(shell?.block).toBe(true);
		expect(h.calls).toHaveLength(0);
	});

	test("the audit records the rule id of a command-rule deny and ask", async () => {
		clearAudit();
		const h = session({ commandRules: [BULK_ADD, RESTART], audit: true }, { cwd: PROJ });
		h.ctx.hasUI = false;
		await toolCall(h, "bash", { command: "git add -A" });
		await toolCall(h, "bash", { command: "systemctl restart nginx" });
		const rules = readAudit().map((r: any) => r.rule);
		expect(rules).toContain("user-command:no-bulk-add");
		expect(rules).toContain("user-command:system-restart");
		clearAudit();
	});

	test("rules-verify checks a rulebook's fixtures against the matcher", () => {
		const book = parseRulebook(
			JSON.stringify({
				name: "local",
				rulebook_version: 1,
				rules: [BULK_ADD],
				tests: [
					{ command: "git add -A", expect: "blocked", rule: "no-bulk-add" },
					{ command: "git add -- a.ts", expect: "allowed" },
					{ command: "git add a.ts", expect: "blocked", rule: "no-bulk-add" },
					{ command: "git add .", expect: "blocked" },
				],
			}),
			"user-command",
			newArgBudget(),
		);
		const problems = verifyRulebook(book);
		expect(problems).toHaveLength(1);
		expect(problems[0]).toContain("tests[2]");
	});
});
