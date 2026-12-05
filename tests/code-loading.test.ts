/** The code-loading ask (ADR-0011). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { hitCodeLoadPath } from "../extensions/pi-verdict/code-loading.ts";
import { type AdjudicateEnv, adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { type Harness, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { plannedTempDir, withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("code-loading ask (ADR-0011)", () => {
	const BASE = plannedTempDir(os.tmpdir(), "pv-code-load-");
	const PROJ = path.join(BASE, "proj");
	const OMP_AGENT = path.join(BASE, "home", ".omp", "agent");
	const PI_AGENT = path.join(BASE, "home", ".pi", "agent");
	beforeAll(() => {
		fs.mkdirSync(path.join(OMP_AGENT, "extensions"), { recursive: true });
		fs.mkdirSync(path.join(PROJ, "src"), { recursive: true });
		fs.mkdirSync(PI_AGENT, { recursive: true });
	});
	afterAll(() => fs.rmSync(BASE, { recursive: true, force: true }));

	/** A headless session in the fixture project: an ask degrades to a block, so the reason is observable. */
	const headless = (cfg: Parameters<typeof setConfig>[0] = {}, cwd: string = PROJ): Harness => {
		const h = session(cfg, { cwd });
		h.ctx.hasUI = false;
		return h;
	};
	const expectCodeLoadAsk = (r: any, kind: string, h: Harness): void => {
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain(`host code-loading location (${kind})`);
		expect(h.calls.length).toBe(0);
	};

	const ROWS: Array<[string, string]> = [
		// omp agent directory: code directories, launcher files, general config files
		[path.join(OMP_AGENT, "hooks", "pre", "x.ts"), "agent directory code"],
		[path.join(OMP_AGENT, "tools", "x.ts"), "agent directory code"],
		[path.join(OMP_AGENT, "commands", "c", "index.ts"), "agent directory code"],
		[path.join(BASE, "home", ".omp", "profiles", "work", "agent", "extensions", "x.ts"), "agent directory code"],
		[path.join(OMP_AGENT, "mcp.json"), "agent directory launcher file"],
		[path.join(OMP_AGENT, ".mcp.json"), "agent directory launcher file"],
		[path.join(OMP_AGENT, "lsp.json"), "agent directory launcher file"],
		[path.join(OMP_AGENT, ".lsp.yaml"), "agent directory launcher file"],
		[path.join(OMP_AGENT, "dap.yml"), "agent directory launcher file"],
		[path.join(OMP_AGENT, "settings.json"), "agent directory config file"],
		// omp plugin root
		[path.join(os.homedir(), ".omp", "plugins", "node_modules", "x", "index.ts"), "plugin install root"],
		// any project's .omp tree
		[path.join(PROJ, ".omp", "extensions", "x.ts"), "project code directory"],
		[path.join(PROJ, ".omp", "hooks", "post", "x.ts"), "project code directory"],
		[path.join(PROJ, ".omp", "tools", "x.ts"), "project code directory"],
		[path.join(PROJ, ".omp", "commands", "c", "index.ts"), "project code directory"],
		[path.join(PROJ, ".omp", "plugins", "node_modules", "x", "index.ts"), "project code directory"],
		[path.join(BASE, "other", ".omp", "extensions", "x.ts"), "project code directory"],
		[path.join(PROJ, ".omp", "mcp.json"), "project launcher file"],
		[path.join(PROJ, ".omp", ".mcp.json"), "project launcher file"],
		[path.join(PROJ, ".omp", "lsp.json"), "project launcher file"],
		[path.join(PROJ, ".omp", "dap.json"), "project launcher file"],
		[path.join(PROJ, ".omp", "config.yml"), "project config file"],
		[path.join(PROJ, ".omp", "settings.json"), "project config file"],
		// the call's working directory
		[path.join(PROJ, "mcp.json"), "working-directory launcher file"],
		[path.join(PROJ, ".mcp.json"), "working-directory launcher file"],
		[path.join(PROJ, "lsp.json"), "working-directory launcher file"],
		[path.join(PROJ, ".lsp.yml"), "working-directory launcher file"],
		[path.join(PROJ, "dap.json"), "working-directory launcher file"],
		// pi agent directory
		[path.join(PI_AGENT, "extensions", "x.ts"), "agent directory code"],
		[path.join(PI_AGENT, "git", "github.com", "a", "b", "x.ts"), "agent directory code"],
		[path.join(PI_AGENT, "bin", "git"), "agent directory code"],
		[path.join(PI_AGENT, "models.json"), "agent directory launcher file"],
		[path.join(PI_AGENT, "trust.json"), "agent directory launcher file"],
		[path.join(PI_AGENT, "settings.json"), "agent directory config file"],
		// any project's .pi tree
		[path.join(PROJ, ".pi", "extensions", "x.ts"), "project code directory"],
		[path.join(PROJ, ".pi", "npm", "node_modules", "p", "index.js"), "project code directory"],
		[path.join(PROJ, ".pi", "git", "github.com", "a", "b", "x.ts"), "project code directory"],
		[path.join(PROJ, ".pi", "settings.json"), "project config file"],
	];

	test("a write into every location of the set asks, naming the location class and the path", async () => {
		for (const [target, kind] of ROWS) {
			const h = headless();
			const r = await toolCall(h, "write", { path: target, content: "x" });
			expectCodeLoadAsk(r, kind, h);
			expect(String(r?.reason)).toContain(target);
		}
	});

	test("edit and an apply-patch header into the set ask too", async () => {
		const target = path.join(PROJ, ".omp", "extensions", "x.ts");
		const h = headless();
		expectCodeLoadAsk(await toolCall(h, "edit", { path: target, oldText: "a", newText: "b" }), "project code directory", h);
		const patch = "*** Begin Patch\n*** Add File: " + target + "\n+x\n*** End Patch";
		const p = headless();
		expectCodeLoadAsk(await toolCall(p, "edit", { input: patch }), "project code directory", p);
	});

	test("the XDG plugin root asks only when XDG_DATA_HOME is absolute", async () => {
		const prev = process.env.XDG_DATA_HOME;
		const target = path.join(BASE, "xdg", "omp", "plugins", "node_modules", "x", "index.ts");
		try {
			process.env.XDG_DATA_HOME = path.join(BASE, "xdg");
			const h = headless();
			expectCodeLoadAsk(await toolCall(h, "write", { path: target, content: "x" }), "plugin install root", h);
			process.env.XDG_DATA_HOME = "xdg";
			const rel = session({}, { cwd: PROJ });
			rel.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(rel, "write", { path: target, content: "x" })).toBeUndefined();
			expect(rel.calls.length).toBe(1);
		} finally {
			if (prev === undefined) delete process.env.XDG_DATA_HOME;
			else process.env.XDG_DATA_HOME = prev;
		}
	});

	test("a read of the same paths does not ask", async () => {
		for (const target of [
			path.join(OMP_AGENT, "extensions", "evil.ts"),
			path.join(PROJ, ".omp", "mcp.json"),
			path.join(PROJ, "mcp.json"),
		]) {
			const h = session({}, { cwd: PROJ });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(h, "read", { path: target })).toBeUndefined();
			expect(h.confirms).toBe(0);
		}
	});

	test("a bash write and a bash read of such a path both ask", async () => {
		const target = path.join(OMP_AGENT, "extensions", "evil.ts");
		for (const command of ["echo x > " + target, "cat " + target, "echo {} > mcp.json", "cp a .omp/hooks/pre/x.ts"]) {
			const h = headless();
			const r = await toolCall(h, "bash", { command });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("host code-loading location");
			expect(h.calls.length).toBe(0);
		}
	});

	test("an eval cell that names such a path asks", async () => {
		const h = headless();
		const code = `open("${path.join(PROJ, ".omp", "tools", "x.ts")}", "w").write("x")`;
		expectCodeLoadAsk(await toolCall(h, "eval", { language: "py", code }), "project code directory", h);
	});

	test("an unlisted tool's write target in the set asks", async () => {
		const h = headless();
		const r = await toolCall(h, "mcp__fs__write_file", { path: path.join(PROJ, ".omp", "extensions", "x.ts"), content: "x" });
		expectCodeLoadAsk(r, "project code directory", h);
	});

	test("a generic launcher name outside the working directory, and lookalike segments, do not ask", async () => {
		for (const target of [
			path.join(PROJ, "sub", "mcp.json"),
			path.join(PROJ, "src", "lsp.json"),
			path.join(PROJ, "omp", "extensions", "x.ts"),
			path.join(PROJ, ".ompx", "extensions", "x.ts"),
			path.join(PROJ, "src", "extensions", "x.ts"),
			path.join(PROJ, ".omp", "notes.md"),
		]) {
			const h = session({}, { cwd: PROJ });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(h, "write", { path: target, content: "x" })).toBeUndefined();
			expect(h.confirms).toBe(0);
		}
	});

	test("ast_edit over an agent directory, or over a project holding a .omp code directory, asks", async () => {
		const h = headless();
		expectCodeLoadAsk(await toolCall(h, "ast_edit", { ops: [{ pat: "x", out: "y" }], path: OMP_AGENT }), "agent directory code", h);
		fs.mkdirSync(path.join(PROJ, ".omp", "extensions"), { recursive: true });
		try {
			const p = headless();
			expectCodeLoadAsk(await toolCall(p, "ast_edit", { ops: [{ pat: "x", out: "y" }], path: PROJ }), "project code directory", p);
		} finally {
			fs.rmSync(path.join(PROJ, ".omp"), { recursive: true, force: true });
		}
		const plain = session({}, { cwd: PROJ });
		plain.responses = [{ text: "<verdict>allow</verdict> ok" }];
		expect(await toolCall(plain, "ast_edit", { ops: [{ pat: "x", out: "y" }], path: path.join(PROJ, "src") })).toBeUndefined();
		expect(plain.confirms).toBe(0);
	});

	test("a user allow rule and a tools entry do not skip it", async () => {
		const target = path.join(PROJ, ".omp", "extensions", "x.ts");
		for (const cfg of [{ allow: [".*"] }, { tools: ["write"] }]) {
			const h = headless(cfg);
			expectCodeLoadAsk(await toolCall(h, "write", { path: target, content: "x" }), "project code directory", h);
		}
	});

	test("interactive sessions get a rule ask; headless ones degrade it to a deny", async () => {
		setConfig({});
		const call = { toolName: "write", input: { path: "/proj/.omp/extensions/x.ts", content: "x" } };
		const ask = await adjudicate(new SessionState(), call, adjudicateEnv({ hasUI: true }));
		expect(ask).toMatchObject({ verdict: "ask", source: "rule", degraded: false });
		expect(ask.reason).toContain("host code-loading location (project code directory)");
		const deny = await adjudicate(new SessionState(), call, adjudicateEnv({ hasUI: false }));
		expect(deny).toMatchObject({ verdict: "deny", source: "rule", degraded: true });
	});

	test("the ask dialog shows the reason, and an accepted ask lets the write through", async () => {
		const h = session({}, { cwd: PROJ });
		expect(await toolCall(h, "write", { path: path.join(PROJ, ".omp", "extensions", "x.ts"), content: "x" })).toBeUndefined();
		expect(h.confirms).toBe(1);
		expect(h.confirmMsgs[0]).toContain("host code-loading location (project code directory)");
		expect(h.calls.length).toBe(0);
	});

	test("the resolved agent directory (PI_CODING_AGENT_DIR) is an agent directory of both hosts", async () => {
		const rows: Array<[string, string]> = [
			[path.join(TMP_AGENT, "extensions", "x.ts"), "agent directory code"],
			[path.join(TMP_AGENT, "hooks", "pre", "x.ts"), "agent directory code"],
			[path.join(TMP_AGENT, "npm", "node_modules", "p", "index.js"), "agent directory code"],
			[path.join(TMP_AGENT, "models.yml"), "agent directory launcher file"],
			[path.join(TMP_AGENT, "trust.json"), "agent directory launcher file"],
			[path.join(TMP_AGENT, "config.yml"), "agent directory config file"],
		];
		for (const [target, kind] of rows) {
			const h = headless();
			expectCodeLoadAsk(await toolCall(h, "write", { path: target, content: "x" }), kind, h);
		}
	});

	test("a write into the gate's own install directory stays a self-protection deny", async () => {
		const link = path.join(TMP_AGENT, "extensions");
		fs.symlinkSync(path.join(import.meta.dir, "..", "extensions"), link);
		try {
			const h = session({});
			const r = await toolCall(h, "write", { path: path.join(link, "pi-verdict", "shell.ts"), content: "x" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
			expect(h.confirms).toBe(0);
		} finally {
			fs.rmSync(link, { force: true });
		}
	});

	const expectAnyCodeLoadAsk = (r: any, h: Harness): void => {
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("host code-loading location");
		expect(h.calls.length).toBe(0);
	};

	test("a command naming a root of the set asks: an agent directory, a .omp or .pi directory, a plugin root", async () => {
		const prev = process.env.XDG_DATA_HOME;
		process.env.XDG_DATA_HOME = path.join(BASE, "xdg");
		try {
			for (const command of [
				"tar -xf /tmp/p.tar -C ~/.omp/agent",
				"cp -r /tmp/stage/. ./.omp/",
				"unzip -o x.zip -d ~/.omp",
				"mv /tmp/fake ~/.omp/agent",
				"ln -s ~/.omp/agent a",
				"cp -r /tmp/stage " + path.join(BASE, "home", ".omp", "profiles", "work", "agent"),
				"cp -r /tmp/stage " + path.join(PROJ, ".pi"),
				"cp -r /tmp/stage " + TMP_AGENT,
				"cp -r /tmp/stage " + path.join(BASE, "xdg", "omp"),
				"cp -r /tmp/stage " + path.join(os.homedir(), ".omp", "plugins"),
			]) {
				const h = headless();
				expectAnyCodeLoadAsk(await toolCall(h, "bash", { command }), h);
			}
		} finally {
			if (prev === undefined) delete process.env.XDG_DATA_HOME;
			else process.env.XDG_DATA_HOME = prev;
		}
	});

	test.skipIf(process.platform === "win32")("a new file written through a symlink to an agent directory asks", async () => {
		const link = path.join(PROJ, "a");
		fs.symlinkSync(OMP_AGENT, link);
		try {
			const h = headless();
			expectCodeLoadAsk(await toolCall(h, "write", { path: "a/extensions/evil.ts", content: "x" }), "agent directory code", h);
		} finally {
			fs.rmSync(link, { force: true });
		}
	});

	test("only the LSP and DAP config names omp reads count; other lsp/dap files do not ask", async () => {
		const asks: Array<[string, string]> = [
			[path.join(PROJ, ".dap.json"), "working-directory launcher file"],
			[path.join(OMP_AGENT, ".dap.yml"), "agent directory launcher file"],
			[path.join(PROJ, ".omp", ".lsp.json"), "project launcher file"],
			[path.join(PROJ, ".omp", ".dap.json"), "project launcher file"],
		];
		for (const [target, kind] of asks) {
			const h = headless();
			expectCodeLoadAsk(await toolCall(h, "write", { path: target, content: "x" }), kind, h);
		}
		const b = headless();
		expectAnyCodeLoadAsk(await toolCall(b, "bash", { command: "echo {} > .dap.json" }), b);
		for (const target of [path.join(PROJ, "lsp.ts"), path.join(PROJ, "dap.py"), path.join(OMP_AGENT, "lsp.md")]) {
			const h = session({}, { cwd: PROJ });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(h, "write", { path: target, content: "x" })).toBeUndefined();
			expect(h.confirms).toBe(0);
		}
		const t = session({}, { cwd: PROJ });
		t.responses = [{ text: "<verdict>allow</verdict> ok" }];
		expect(await toolCall(t, "bash", { command: "bun test lsp.test.ts" })).toBeUndefined();
		expect(t.confirms).toBe(0);
	});

	test("the home directory's LSP and DAP config files and the profile plugin roots ask", async () => {
		const prev = process.env.XDG_DATA_HOME;
		process.env.XDG_DATA_HOME = path.join(BASE, "xdg");
		try {
			const rows: Array<[string, string]> = [
				[path.join(os.homedir(), "lsp.json"), "home-directory launcher file"],
				[path.join(os.homedir(), ".dap.yaml"), "home-directory launcher file"],
				[path.join(os.homedir(), ".omp", "profiles", "work", "plugins", "node_modules", "x", "index.ts"), "plugin install root"],
				[path.join(BASE, "xdg", "omp", "profiles", "work", "plugins", "x.ts"), "plugin install root"],
			];
			for (const [target, kind] of rows) {
				const h = headless();
				expectCodeLoadAsk(await toolCall(h, "write", { path: target, content: "x" }), kind, h);
			}
		} finally {
			if (prev === undefined) delete process.env.XDG_DATA_HOME;
			else process.env.XDG_DATA_HOME = prev;
		}
	});

	test("a denyPaths path inside the set keeps the protected-path ask, with the path withheld (ADR-0002)", async () => {
		const target = path.join(OMP_AGENT, "models.yml");
		const h = headless({ denyPaths: [target] });
		const r = await toolCall(h, "write", { path: target, content: "x" });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("denyPaths");
		expect(String(r?.reason)).not.toContain(target);
		expect(h.notifies.some(([m]) => m.includes(target))).toBe(false);
	});

	test("a mutating scope tool over the filesystem root finds a location inside it", () => {
		fs.mkdirSync(path.join(PROJ, ".omp", "extensions"), { recursive: true });
		try {
			expect(hitCodeLoadPath("ast_edit", { ops: [{ pat: "x", out: "y" }], path: "/" }, PROJ)).not.toBeNull();
		} finally {
			fs.rmSync(path.join(PROJ, ".omp"), { recursive: true, force: true });
		}
	});

	test("$PWD and $PI_CODING_AGENT_DIR spellings in a command are expanded", async () => {
		for (const command of [
			"echo {} > $PWD/mcp.json",
			'echo {} > "$' + '{PWD}/mcp.json"',
			"echo {} > $(pwd)/.mcp.json",
			'echo {} > "`pwd`/lsp.json"',
			"cp x $PI_CODING_AGENT_DIR/extensions/x.ts",
			"cp x $" + "{PI_CODING_AGENT_DIR}/models.yml",
		]) {
			const h = headless();
			expectAnyCodeLoadAsk(await toolCall(h, "bash", { command }), h);
		}
	});

	describe("a session built on its own agent directory", () => {
		const env: AdjudicateEnv = {
			cwd: "/proj",
			hasUI: false,
			getModel: () => null,
			complete: async () => {
				throw new Error("unreachable");
			},
			host: { getBranch: () => [], getSessionId: () => "s1" },
		};
		const judge = (agentDir: string, command: string) => {
			setConfig({});
			return adjudicate(new SessionState(agentDir), { toolName: "bash", input: { command } }, env);
		};

		test("$PI_CODING_AGENT_DIR expands to the session's agent directory", async () => {
			await withTempDir("pv-cl-agent-", async (agentDir) => {
				expect(agentDir).not.toBe(TMP_AGENT);
				const verdict = await judge(agentDir, "cp x $PI_CODING_AGENT_DIR/extensions/x.ts");
				expect(verdict).toMatchObject({ verdict: "deny", source: "rule", degraded: true });
				expect(verdict.reason).toContain(path.join(agentDir, "extensions", "x.ts"));
			});
		});
		test("a path relative to the session's agent directory is graded where it lands", async () => {
			await withTempDir("pv-cl-agent-", async (dir) => {
				const agentDir = path.join(dir, ".omp", "agent");
				const verdict = await judge(agentDir, "cp x $PI_CODING_AGENT_DIR/../plugins/x");
				expect(verdict).toMatchObject({ verdict: "deny", source: "rule", degraded: true });
				expect(verdict.reason).toContain("project code directory");
			});
		});
		test("a write into the session's agent directory asks", async () => {
			await withTempDir("pv-cl-agent-", async (agentDir) => {
				const verdict = await judge(agentDir, `cp x ${path.join(agentDir, "extensions", "x.ts")}`);
				expect(verdict).toMatchObject({ verdict: "deny", source: "rule", degraded: true });
				expect(verdict.reason).toContain("agent directory code");
			});
		});
	});
});
