/** User rules, agentDir self-anchoring, the /verdict config editor and the session_start diagnostics. */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BASH_MAX_MATCH_LEN, resolveAgentDir } from "../extensions/pi-verdict/index.ts";
import { type Harness, makeHarness, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("user rules (deny > allow > gray)", () => {
	test("user allow matches a simple command → zero-latency allow", async () => {
		const h = session({ allow: ["^ls\\b", "^git (status|log|diff)\\b"] });
		const r = await toolCall(h, "bash", { command: "git status" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0);
	});
	test("user allow does not admit a compound command (ADR-0008)", async () => {
		// Both halves match the anchors, but `&&` chains a second command the anchor did not intend.
		const h = session({ allow: ["^ls\\b", "^git (status|log|diff)\\b"] });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "git status && git log --oneline -3" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1); // reached the classifier, not a zero-call rule allow
	});
	test("user deny beats user allow", async () => {
		const h = session({ allow: ["^git"], deny: ["push"] });
		const r = await toolCall(h, "bash", { command: "git push origin main" });
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("user deny rule");
	});
	test("user deny beats path-based rule allow (directory semantics)", async () => {
		const h = session({ deny: ["^/proj/"] });
		const r = await toolCall(h, "write", { path: "/proj/a.ts", content: "x" });
		expect(r?.block).toBe(true);
	});
	test("user rules do not apply to uncovered tools (MCP stays gray)", async () => {
		const h = session({ allow: [".*"] });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "mcp__x__y", { a: 1 });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
	});
	test("invalid regexes are skipped, valid ones still apply", async () => {
		const h = session({ allow: ["^ls\\b"] }, ["[unclosed"]);
		const r = await toolCall(h, "bash", { command: "ls -la" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0); // Valid entry still applies
	});
	// #25: a malformed config must not silently disarm the user's rules
	test("malformed config JSON warns at session_start; floor unaffected", async () => {
		const p = path.join(TMP_AGENT, "config", "pi-verdict.json");
		fs.writeFileSync(p, '{"allow": ["^ls\\b",}');
		const h = makeHarness();
		h.install();
		await h.handlers["session_start"]({}, h.ctx);
		const warnings = h.notifies
			.filter(([, level]) => level === "warning")
			.map(([m]) => m)
			.join("\n");
		expect(warnings).toContain("parse");
		// the built-in floor still denies
		const r = await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" });
		expect(r?.block).toBe(true);
		expect(h.calls.length).toBe(0);
	});
	// #25: danger-regex matching is capped — self-DoS length commands cannot stall adjudication
	test("bash commands longer than the match cap: within-cap danger denies, beyond-cap asks", async () => {
		const head = "a".repeat(BASH_MAX_MATCH_LEN);
		// danger within the capped prefix → rule-layer deny, zero model calls
		const h = session({});
		const r1 = await toolCall(h, "bash", { command: "rm " + "-rf /opt/x && " + head });
		expect(r1?.block).toBe(true);
		expect(h.calls.length).toBe(0);
		// danger beyond the cap: the floor's own reading horizon never sees it (unchanged,
		// #25), but the whole action is itself over ACTION_LINE_MAX_CHARS → a deterministic
		// over-cap ask, never a mechanical pass-through to the classifier. Headless degrades
		// the ask to deny.
		const h2 = session({});
		h2.ctx.hasUI = false;
		h2.responses = [{ text: "<verdict>deny</verdict> mock" }];
		const r2 = await toolCall(h2, "bash", { command: head + " ; rm " + "-rf /opt/x" });
		expect(h2.calls.length).toBe(0);
		expect(r2?.block).toBe(true);
		expect(r2?.reason).toContain("too long");
	});
	test("builtinDenyFloor: false disables the whole built-in deny floor (risk accepted by user)", async () => {
		const h = session({ builtinDenyFloor: false });
		h.responses = [{ text: "<verdict>deny</verdict> floor off" }];
		const r = await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" }); // Dangerous regex is disabled
		expect(h.calls.length).toBe(1); // Send to classifier
		expect(r?.block).toBe(true); // Classifier verdict still applies
	});
	test("builtinDenyFloor: false downgrades S0 path deny to gray (never to allow)", async () => {
		const h = session({ builtinDenyFloor: false });
		h.responses = [{ text: "<verdict>deny</verdict> floor off" }];
		const r = await toolCall(h, "write", { path: "~/.ssh/authorized_keys", content: "x" });
		expect(h.calls.length).toBe(1); // Gray, not deny → classifier
		expect(r?.block).toBe(true);
	});
	test("builtinDenyFloor default true keeps the floor", async () => {
		const h = session({ allow: ["^rm"] });
		const r = await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" });
		expect(r?.block).toBe(true); // On by default: floor still takes precedence over user allow
		expect(h.calls.length).toBe(0);
	});

	test("first run generates config template", async () => {
		fs.rmSync(path.join(TMP_AGENT, "config"), { recursive: true, force: true });
		session({}); // Trigger loadUserRules → generate template
		const p = path.join(TMP_AGENT, "config", "pi-verdict.json");
		expect(fs.existsSync(p)).toBe(true);
	});

	test("an unknown user-config key warns and the rest still applies", async () => {
		setConfig({ deny: ["^echo ok"] });
		const p = path.join(TMP_AGENT, "config", "pi-verdict.json");
		const raw = JSON.parse(fs.readFileSync(p, "utf8"));
		raw.denyPathz = ["~/.ssh/"]; // misspelled denyPaths
		fs.writeFileSync(p, JSON.stringify(raw));
		const h = makeHarness();
		h.install();
		await h.handlers.session_start({}, h.ctx);
		const warns = h.notifies
			.filter(([, l]) => l === "warning")
			.map(([m]) => m)
			.join(" ");
		expect(warns).toContain("unknown key: denyPathz");
		expect((await toolCall(h, "bash", { command: "echo ok" }))?.block).toBe(true);
	});
});

describe("agentDir self-anchoring (#35)", () => {
	const HOME = path.join(path.sep, "home", "pv-fake");
	const under = (...parts: string[]) => path.join(HOME, ...parts);
	const PI_AGENT = under(".pi", "agent");
	const OMP_AGENT = under(".omp", "agent");

	test("each install form anchors to the agent dir of the host tree it lives in", () => {
		const rows: Array<[form: string, ownFile: string, expected: string]> = [
			["omp npm install", under(".omp", "agent", "plugins", "node_modules", "pi-verdict", "extensions", "pi-verdict.ts"), OMP_AGENT],
			[
				"omp scoped package (@scope/pkg)",
				under(".omp", "agent", "plugins", "node_modules", "@scope", "pi-verdict", "extensions", "pi-verdict.ts"),
				OMP_AGENT,
			],
			// omp 18.1+ installs npm plugins under <configRoot>/plugins/node_modules/, not under agent/
			["omp 18.1+ layout", under(".omp", "plugins", "node_modules", "pi-verdict", "extensions", "pi-verdict.ts"), OMP_AGENT],
			[
				"omp 18.1+ scoped package",
				under(".omp", "plugins", "node_modules", "@scope", "pi-verdict", "extensions", "pi-verdict.ts"),
				OMP_AGENT,
			],
			["pi single file", under(".pi", "agent", "extensions", "pi-verdict.ts"), PI_AGENT],
			["pi npm directory", under(".pi", "agent", "extensions", "pi-verdict", "extensions", "pi-verdict.ts"), PI_AGENT],
			["pi module directory", under(".pi", "agent", "extensions", "pi-verdict", "index.ts"), PI_AGENT],
			// the resolver never probes for host trees, so a ~/.omp tree cannot redirect a copy that lives under ~/.pi
			["dev checkout without an anchor falls back to the pi agent dir", "/repo/extensions/pi-verdict.ts", PI_AGENT],
		];
		for (const [form, ownFile, expected] of rows) expect(resolveAgentDir(ownFile, HOME, undefined), form).toBe(expected);
		expect(resolveAgentDir(null, HOME, undefined)).toBe(PI_AGENT);
	});

	test("PI_CODING_AGENT_DIR wins over anchoring", () => {
		const own = under(".omp", "agent", "plugins", "node_modules", "pi-verdict", "extensions", "pi-verdict.ts");
		expect(resolveAgentDir(own, HOME, "/custom/agent")).toBe("/custom/agent");
	});

	test("anchoring also works on the realpath form (symlinked agent tree)", async () => {
		// the lexical form carries no anchor; the realpath resolves through the symlink to <home>/<dot dir>/agent
		await withTempDir("pv-anchor-home-", async (tmp) => {
			const home = fs.realpathSync(tmp);
			const agent = path.join(home, ".pv-anchor", "agent");
			const linked = path.join(home, ".pv-anchor", "linked");
			fs.mkdirSync(path.join(agent, "extensions"), { recursive: true });
			fs.symlinkSync(agent, linked);
			const own = path.join(linked, "extensions", "pi-verdict.ts");
			fs.writeFileSync(own, "// stub");
			expect(resolveAgentDir(own, home, undefined)).toBe(agent);
		});
	});
});

describe("/verdict config editor", () => {
	const USER_FILE = () => path.join(TMP_AGENT, "config", "pi-verdict.json");
	const readUser = () => JSON.parse(fs.readFileSync(USER_FILE(), "utf8"));
	/** Open a session, then run `/verdict <arg>` against the scripted dialogs */
	async function run(
		h: Harness,
		arg: string,
		script: { picks: string[]; inputs?: Array<string | undefined>; editors?: Array<string | undefined> },
	): Promise<void> {
		await h.handlers.session_start({}, h.ctx);
		h.selectPicks = script.picks;
		h.inputs = script.inputs ?? [];
		h.editors = script.editors ?? [];
		await h.commands.verdict.handler(arg, h.ctx);
	}

	test("add persists to the user file and takes effect immediately (no classifier call)", async () => {
		const h = session({});
		await run(h, "user", { picks: ["allow", "+ Add", "← Back", "Done"], inputs: ["^ls\\b"] });
		expect(readUser().allow).toEqual(["^ls\\b"]);
		const r = await toolCall(h, "bash", { command: "ls -la" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0);
	});

	test("a denyPaths entry added while the classifier runs keeps the path out of the deny notification (ADR-0002)", async () => {
		const secret = path.join(os.homedir(), "pv-midcall-secret-dir");
		const h = session({});
		await h.handlers.session_start({}, h.ctx);
		const complete = h.ctx.modelRegistry.complete;
		h.ctx.modelRegistry.complete = async (m: any, req: any, opts: any) => {
			h.selectPicks = ["denyPaths", "+ Add", "← Back", "Done"];
			h.inputs = [secret];
			await h.commands.verdict.handler("user", h.ctx);
			return complete(m, req, opts);
		};
		h.responses = [{ text: "<verdict>deny</verdict> mock" }];
		const r = await toolCall(h, "bash", { command: `cat ${secret}/notes.txt` });
		expect(r?.block).toBe(true);
		expect(readUser().denyPaths).toContain(secret);
		const blocked = h.notifies.filter(([m]) => m.includes("Auto Mode blocked"));
		expect(blocked.length).toBe(1);
		expect(blocked[0][0]).toContain("<protected-path>");
		expect(h.notifies.some(([m]) => m.includes(secret))).toBe(false);
	});

	test("invalid regex is rejected: file unchanged, warning notified", async () => {
		const h = session({ allow: ["^keep"] });
		const before = fs.readFileSync(USER_FILE(), "utf8");
		await run(h, "user", { picks: ["allow", "+ Add", "← Back", "Done"], inputs: ["("] });
		expect(fs.readFileSync(USER_FILE(), "utf8")).toBe(before);
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("invalid regex"))).toBe(true);
	});

	test("remove deletes the chosen entry after confirmation", async () => {
		const h = session({ deny: ["rm "] });
		h.confirmAnswer = true;
		await run(h, "user", { picks: ["deny", "1.", "Remove", "← Back", "Done"] });
		expect(readUser().deny).toEqual([]);
	});

	test("edit replaces the entry and preserves untouched keys; trailing newline stripped", async () => {
		const h = session({ allow: ["^a"], classifierModel: "x/y" });
		await run(h, "user", { picks: ["allow", "1.", "Edit", "← Back", "Done"], editors: ["^b\n"] });
		const saved = readUser();
		expect(saved.allow).toEqual(["^b"]);
		expect(saved.classifierModel).toBe("x/y");
	});

	test("local: first add offers a copy of the global list and warns the project is untrusted", async () => {
		await withTempDir("pv-verdict-cmd-", async (dir) => {
			const h = session({ allow: ["^g"] }, { cwd: dir });
			await run(h, "local", { picks: ["allow", "+ Add", "Copy of global", "← Back", "Done"], inputs: ["^p"] });
			const dot = path.basename(path.dirname(TMP_AGENT)).startsWith(".") ? path.basename(path.dirname(TMP_AGENT)) : ".pi";
			const file = path.join(dir, dot, "pi-verdict.json");
			expect(fs.existsSync(file)).toBe(true);
			expect(JSON.parse(fs.readFileSync(file, "utf8")).allow).toEqual(["^g", "^p"]);
			expect(h.notifies.some(([m, l]) => l === "info" && m.includes("is not trusted"))).toBe(true);
		});
	});

	test("unknown argument → usage warning", async () => {
		const h = session({});
		await run(h, "bogus", { picks: [] });
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("Usage: /verdict [user|local]"))).toBe(true);
	});

	test("the gateOmpDir switch persists and applies at once, a local file can unset it, and a non-boolean value is left unedited with a warning", async () => {
		const h = session({});
		await run(h, "user", { picks: ["gateOmpDir", "Off", "Done"] });
		expect(readUser().gateOmpDir).toBe(false);
		expect(await toolCall(h, "read", { path: "/proj/.omp/notes.md" })).toBeUndefined();
		expect(h.confirms).toBe(0);
		h.selectPicks = ["gateOmpDir", "On", "Done"];
		await h.commands.verdict.handler("user", h.ctx);
		expect(readUser().gateOmpDir).toBe(true);
		await toolCall(h, "read", { path: "/proj/.omp/notes.md" });
		expect(h.confirms).toBe(1);

		await withTempDir("pv-verdict-gate-", async (dir) => {
			const local = session({}, { cwd: dir });
			const dot = path.basename(path.dirname(TMP_AGENT)).startsWith(".") ? path.basename(path.dirname(TMP_AGENT)) : ".pi";
			const file = path.join(dir, dot, "pi-verdict.json");
			await run(local, "local", { picks: ["gateOmpDir", "Off", "gateOmpDir", "× Unset", "Done"] });
			expect("gateOmpDir" in JSON.parse(fs.readFileSync(file, "utf8"))).toBe(false);
		});

		const invalid = session({ gateOmpDir: "nope" });
		const before = fs.readFileSync(USER_FILE(), "utf8");
		await run(invalid, "user", { picks: ["gateOmpDir", "Done"] });
		expect(fs.readFileSync(USER_FILE(), "utf8")).toBe(before);
		expect(invalid.notifies.some(([m, l]) => l === "warning" && m.includes("gateOmpDir") && m.includes("not a boolean"))).toBe(true);
	});
});

describe("session_start side-effecting tools warning", () => {
	test("tools listing a side-effecting tool warns once at session_start", async () => {
		const h = session({ tools: ["learn", "retain"] });
		await h.handlers.session_start({}, h.ctx);
		const note = h.notifies.find(([msg, level]: [string, string]) => level === "warning" && msg.includes("side-effecting"));
		expect(note).toBeDefined();
		expect(note?.[0]).toContain("learn");
		expect(note?.[0]).toContain("retain");
	});

	test("tools listing a path or command tool warns that the entry is ignored", async () => {
		const h = session({ tools: ["bash", "write", "todo"] });
		await h.handlers.session_start({}, h.ctx);
		const note = h.notifies.find(([msg, level]: [string, string]) => level === "warning" && msg.includes("are ignored"));
		expect(note?.[0]).toContain("bash, write");
		expect(note?.[0]).not.toContain("todo");
	});

	test("no warning when tools lists only non-side-effecting names", async () => {
		const h = session({ tools: ["read"] });
		await h.handlers.session_start({}, h.ctx);
		expect(h.notifies.some(([msg]: [string, string]) => msg.includes("side-effecting"))).toBe(false);
	});
});
