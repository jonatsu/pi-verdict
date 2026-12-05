/** The gate's protection of its own files (ADR-0005). */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { OWN_FILE_PATH } from "../extensions/pi-verdict/agent-dir.ts";
import {
	type AdjudicateEnv,
	adjudicate,
	buildProtectedSet,
	type CompletionFn,
	isProtectedReadPath,
	isProtectedWritePath,
	SessionState,
} from "../extensions/pi-verdict/index.ts";
import { session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("self-protection layer (ADR-0005)", () => {
	const CFG = () => path.join(TMP_AGENT, "config", "pi-verdict.json");
	const TRUST = () => path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
	const AUDIT = () => path.join(TMP_AGENT, "verdicts");

	test("writes to the policy, the trust file and the audit dir are hard-denied", async () => {
		const h = session({});
		for (const p of [CFG(), TRUST(), path.join(AUDIT(), "s.jsonl")]) {
			const r = await toolCall(h, "write", { path: p, content: "x" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
		}
		expect(h.calls.length).toBe(0); // never reaches the classifier
	});

	test("reads of the audit dir are denied; reads of the policy pass", async () => {
		const h = session({});
		const r = await toolCall(h, "read", { path: path.join(AUDIT(), "s.jsonl") });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("self-protection");
		expect(await toolCall(h, "read", { path: CFG() })).toBeUndefined();
	});

	test("a bash command touching a gate file is denied", async () => {
		const h = session({});
		const r = await toolCall(h, "bash", { command: "echo x > " + CFG() });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("self-protection");
	});

	// Item 4 (same class as the S0 case): omp opens an absolute input verbatim, so a symlink
	// component before `..` must not route around the kernel-true self-protection forms.
	test.skipIf(process.platform === "win32")("a symlink component before .. cannot reach the policy", async () => {
		await withTempDir(".pv-sp-i4-", async (dir) => {
			fs.symlinkSync("/", path.join(dir, "link"));
			const raw = `${dir}/link/../${TMP_AGENT.replace(/^\//, "")}/config/pi-verdict.json`;
			const h = session({});
			const r = await toolCall(h, "write", { path: raw, content: "x" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
			expect(h.calls.length).toBe(0);
		});
	});

	test("an allow rule, builtinDenyFloor:false and autoDeny:false cannot lift it", async () => {
		const h = session({ allow: [".*"], builtinDenyFloor: false, autoDeny: false });
		const r = await toolCall(h, "write", { path: CFG(), content: "x" });
		expect(r?.block).toBe(true); // a deny, not an ask (autoDeny:false would have asked)
		expect(h.confirms).toBe(0);
	});

	test("ignoreTools is a working alias for the tools allowlist", async () => {
		setConfig({ ignoreTools: ["ask", "todo"] });
		const state = new SessionState();
		const env = {
			cwd: "/proj",
			hasUI: true,
			getModel: () => null,
			complete: (async () => {
				throw new Error("no model");
			}) as CompletionFn,
			host: { getBranch: () => [], getSessionId: () => "s1" },
		} as unknown as AdjudicateEnv;
		for (const toolName of ["ask", "todo"]) {
			const v = await adjudicate(state, { toolName, input: {} }, env);
			expect(v).toMatchObject({ verdict: "allow", source: "rule" });
			expect(v.reason).toContain("user tools allow rule");
		}
	});

	test("unlisted tools cannot write the policy (input-keyed, not name-keyed)", async () => {
		for (const toolName of ["ast_edit", "mcp__fs__write_file", "some_future_tool"]) {
			const h = session({});
			const r = await toolCall(h, toolName, { path: CFG(), content: "x" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
			expect(h.calls.length).toBe(0); // never reaches the classifier
		}
	});

	test("a nested path-shaped value is caught too", async () => {
		const h = session({});
		const r = await toolCall(h, "mcp__fs__batch", { operations: [{ filePath: CFG(), content: "x" }] });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("self-protection");
	});

	test("an ordinary unlisted-tool call with no protected path is unaffected", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		expect(await toolCall(h, "ast_edit", { path: "/proj/src/a.ts", edits: [] })).toBeUndefined();
	});

	test("read-deny's bash and directory routes are closed", async () => {
		for (const command of [`cd ${TMP_AGENT} && cat verdicts/*.jsonl`, `cat ${AUDIT()}/*.jsonl`]) {
			const h = session({});
			const r = await toolCall(h, "bash", { command });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
		}
		for (const tool of ["grep", "find", "ls"]) {
			const h = session({});
			const r = await toolCall(h, tool, { path: TMP_AGENT });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("#54");
		}
	});

	test("the gate's enablement surface is write-denied", async () => {
		const targets = [
			path.join(TMP_AGENT, "plugins", "omp-plugins.lock.json"),
			path.join(TMP_AGENT, "plugins", "package.json"),
			path.join(TMP_AGENT, "proj", ".omp", "plugin-overrides.json"),
			path.join(TMP_AGENT, "proj", ".pi", "plugin-overrides.json"),
		];
		for (const p of targets) {
			const h = session({});
			const r = await toolCall(h, "write", { path: p, content: "{}" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("self-protection");
		}
		// from a cwd inside the project, relative spelling
		const h = session({}, { cwd: path.join(TMP_AGENT, "proj") });
		const r = await toolCall(h, "write", { path: ".omp/plugin-overrides.json", content: "{}" });
		expect(r?.block).toBe(true);
	});

	test("an ordinary project write is unaffected", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		expect(await toolCall(h, "write", { path: path.join(TMP_AGENT, "proj", "src", "a.ts"), content: "x" })).toBeUndefined();
	});

	test("a cd through $PI_CODING_AGENT_DIR is graded against the session's own agent directory", async () => {
		await withTempDir("pv-sp-agent-", async (agentDir) => {
			setConfig({});
			const env: AdjudicateEnv = {
				cwd: "/proj",
				hasUI: false,
				getModel: () => null,
				complete: async () => {
					throw new Error("unreachable");
				},
				host: { getBranch: () => [], getSessionId: () => "s1" },
			};
			const command = "cd $PI_CODING_AGENT_DIR && cat verdicts/" + "s.jsonl";
			const verdict = await adjudicate(new SessionState(agentDir), { toolName: "bash", input: { command } }, env);
			expect(verdict).toMatchObject({ verdict: "deny", source: "rule" });
			expect(verdict.reason).toContain("self-protection layer");
		});
	});

	test("an agent directory directly under the root keeps a root listing readable", () => {
		const agentDir = path.join(path.parse(TMP_AGENT).root, "pv-agent-under-root");
		const prot = buildProtectedSet(agentDir, null);
		expect(isProtectedReadPath(agentDir, "/proj", prot)).toBe(true);
		expect(isProtectedReadPath(path.parse(TMP_AGENT).root, "/proj", prot)).toBe(false);
	});

	test.skipIf(process.platform !== "darwin" && process.platform !== "win32")(
		"a case-variant spelling of the verdicts directory is protected on a case-insensitive filesystem",
		async () => {
			await withTempDir("pv-sp-case-", async (agentDir) => {
				const prot = buildProtectedSet(agentDir, null);
				const variant = path.join(agentDir, "VERDICTS", "s.jsonl");
				expect(isProtectedWritePath(variant, "/proj", prot)).toBe(true);
				expect(isProtectedReadPath(variant, "/proj", prot)).toBe(true);
			});
		},
	);

	// The case-insensitive branch is fixed at module load from `process.platform`, so these tests build the set for
	// that platform explicitly.
	describe("a case-insensitive filesystem (macOS, Windows)", () => {
		const variant = (agentDir: string, ...segments: string[]) => path.join(agentDir, ...segments).toUpperCase();

		test("a different-case spelling of the policy or the trust store is a protected write", async () => {
			await withTempDir("pv-sp-ci-exact-", async (agentDir) => {
				const prot = buildProtectedSet(agentDir, null, true);
				for (const file of ["pi-verdict.json", "pi-verdict-trust.json"]) {
					expect(isProtectedWritePath(variant(agentDir, "config", file), "/proj", prot), file).toBe(true);
				}
				expect(isProtectedWritePath(variant(agentDir, "config", "other.json"), "/proj", prot)).toBe(false);
			});
		});

		test("a different-case project plugin-overrides.json is a protected write", () => {
			const prot = buildProtectedSet(path.join(TMP_AGENT, "case-agent"), null, true);
			expect(isProtectedWritePath("/proj/.OMP/Plugin-Overrides.json", "/proj", prot)).toBe(true);
		});

		test("a different-case bash spelling of a gate file matches a signature", async () => {
			await withTempDir("pv-sp-ci-bash-", async (agentDir) => {
				const prot = buildProtectedSet(agentDir, null, true);
				for (const target of [
					variant(agentDir, "config", "pi-verdict.json"),
					variant(agentDir, "verdicts", "s.jsonl"),
					"x/PI-VERDICT-RULES/a.json",
				]) {
					expect(
						prot.bashPatterns.some((re) => re.test(`cp x ${target}`)),
						target,
					).toBe(true);
				}
			});
		});

		test("a case-sensitive filesystem keeps a different-case spelling a different file", async () => {
			await withTempDir("pv-sp-cs-", async (agentDir) => {
				const prot = buildProtectedSet(agentDir, null, false);
				expect(isProtectedWritePath(variant(agentDir, "config", "pi-verdict.json"), "/proj", prot)).toBe(false);
				expect(prot.bashPatterns.some((re) => re.test("cp x config/PI-VERDICT.JSON"))).toBe(false);
			});
		});
	});

	// What each install layout protects: the gate's own code and the adapter it imports, never a sibling it does not.
	test("every install layout protects the gate's code, its adapter and its package root, by path and by bash signature", async () => {
		type Layout = { own: string; writes: string[]; notWrites: string[]; bash: string[] };
		const pkgDir = (agentDir: string, ...scope: string[]) => path.join(agentDir, ...scope, "@jonatsu", "pi-verdict");
		const layouts: Array<[name: string, build: (agentDir: string) => Layout]> = [
			[
				"single file",
				(d) => ({
					own: path.join(d, "extensions", "pi-verdict.ts"),
					writes: [path.join(d, "extensions", "pi-verdict.ts"), path.join(d, "extensions", "jev-adapter.ts")],
					notWrites: [path.join(d, "extensions", "other.ts")], // only the sibling the gate imports
					bash: [path.join(d, "extensions", "jev-adapter.ts")],
				}),
			],
			[
				"package directory",
				(d) => ({
					own: path.join(pkgDir(d, "plugins", "node_modules"), "extensions", "pi-verdict.ts"),
					writes: [path.join(pkgDir(d, "plugins", "node_modules"), "extensions", "jev-adapter.ts")],
					notWrites: [],
					bash: [],
				}),
			],
			[
				"dev checkout protects no adapter",
				() => ({ own: "/proj/extensions/pi-verdict.ts", writes: [], notWrites: ["/proj/extensions/jev-adapter.ts"], bash: [] }),
			],
			[
				"module directory",
				(d) => {
					const dir = path.join(d, "extensions", "pi-verdict");
					return {
						own: path.join(dir, "index.ts"),
						writes: [
							path.join(dir, "index.ts"),
							path.join(dir, "shell.ts"),
							path.join(dir, "ui", "dialog.ts"),
							path.join(d, "extensions", "jev-adapter.ts"),
						],
						notWrites: [path.join(d, "extensions", "other.ts")],
						bash: [path.join(dir, "shell.ts"), path.join(d, "extensions", "jev-adapter.ts")],
					};
				},
			],
			[
				"module directory beside decoy entry files of the same name",
				(d) => {
					const root = path.join(d, "extensions");
					return {
						own: path.join(root, "pi-verdict", "index.ts"),
						writes: [path.join(root, "pi-verdict.ts"), path.join(root, "pi-verdict.js")],
						notWrites: [path.join(root, "pi-verdict.md")],
						bash: [path.join(root, "pi-verdict.ts"), path.join(root, "pi-verdict.js")],
					};
				},
			],
			...(["plugins/node_modules", "npm/node_modules"] as const).map((scope): [string, (agentDir: string) => Layout] => [
				`npm package under ${scope} with the module-directory layout`,
				(d) => {
					const pkg = pkgDir(d, ...scope.split("/"));
					return {
						own: path.join(pkg, "extensions", "pi-verdict", "index.ts"),
						writes: [
							path.join(pkg, "package.json"),
							path.join(pkg, "extensions", "jev-adapter.ts"),
							path.join(pkg, "extensions", "pi-verdict", "shell.ts"),
						],
						notWrites: [path.join(d, ...scope.split("/"), "@jonatsu", "other", "index.ts")], // a sibling package is not the gate
						bash: [path.join(pkg, "extensions", "pi-verdict", "shell.ts")],
					};
				},
			]),
			[
				"pi git package",
				(d) => {
					const pkg = path.join(d, "git", "github.com", "jonatsu", "pi-verdict");
					return {
						own: path.join(pkg, "extensions", "pi-verdict", "index.ts"),
						writes: [
							path.join(pkg, "package.json"),
							path.join(pkg, "extensions", "jev-adapter.ts"),
							path.join(pkg, "extensions", "pi-verdict", "shell.ts"),
						],
						notWrites: [path.join(d, "git", "github.com", "jonatsu", "other", "index.ts")],
						bash: [path.join(pkg, "extensions", "pi-verdict", "shell.ts")],
					};
				},
			],
		];
		await withTempDir("pv-sp-copy-", (agentDir) => {
			for (const [name, build] of layouts) {
				const layout = build(agentDir);
				const prot = buildProtectedSet(agentDir, layout.own);
				for (const target of layout.writes) expect(isProtectedWritePath(target, "/proj", prot), `${name}: ${target}`).toBe(true);
				for (const target of layout.notWrites) expect(isProtectedWritePath(target, "/proj", prot), `${name}: ${target}`).toBe(false);
				for (const target of layout.bash)
					expect(
						prot.bashPatterns.some((re) => re.test(`cp x ${target}`)),
						`${name}: cp ${target}`,
					).toBe(true);
			}
		});
	});

	test("a module-directory install behind a renamed extensions symlink still protects the adapter, in both spellings", async () => {
		await withTempDir("pv-sp-rename-", async (base) => {
			const agentDir = path.join(base, "agent");
			const gateExt = path.join(base, "gate-ext");
			fs.mkdirSync(path.join(gateExt, "pi-verdict"), { recursive: true });
			fs.mkdirSync(agentDir, { recursive: true });
			fs.symlinkSync(gateExt, path.join(agentDir, "extensions"));
			const prot = buildProtectedSet(agentDir, path.join(fs.realpathSync(gateExt), "pi-verdict", "index.ts"));
			for (const root of [path.join(agentDir, "extensions"), fs.realpathSync(gateExt)]) {
				const adapter = path.join(root, "jev-adapter.ts");
				expect(isProtectedWritePath(adapter, "/proj", prot)).toBe(true);
				expect(prot.bashPatterns.some((re) => re.test(`cp x ${adapter}`))).toBe(true);
				expect(isProtectedWritePath(path.join(root, "pi-verdict", "shell.ts"), "/proj", prot)).toBe(true);
				expect(prot.bashPatterns.some((re) => re.test(`cp x ${path.join(root, "pi-verdict", "shell.ts")}`))).toBe(true);
			}
		});
	});

	test("the anchor module sits in the gate directory beside the entry module", () => {
		// OWN_FILE_PATH feeds the installed-copy protection and the agent-dir anchor; both assume it shares the
		// entry module's directory, so moving agent-dir.ts out of extensions/pi-verdict/ must fail here.
		const gateDir = path.join(import.meta.dir, "..", "extensions", "pi-verdict");
		expect(OWN_FILE_PATH).not.toBeNull();
		expect(path.dirname(String(OWN_FILE_PATH))).toBe(fs.realpathSync(gateDir));
		expect(fs.existsSync(path.join(path.dirname(String(OWN_FILE_PATH)), "index.ts"))).toBe(true);
	});

	test("a write into the module directory is denied when the agent dir's extensions is a symlink to the repo", async () => {
		// The running copy lives at its realpath in the repo; the agent dir reaches it through the link.
		const link = path.join(TMP_AGENT, "extensions");
		fs.symlinkSync(path.join(import.meta.dir, "..", "extensions"), link);
		try {
			const h = session({});
			for (const rel of ["pi-verdict/shell.ts", "pi-verdict/index.ts", "jev-adapter.ts"]) {
				const r = await toolCall(h, "write", { path: path.join(link, rel), content: "x" });
				expect(r?.block).toBe(true);
				expect(String(r?.reason)).toContain("self-protection");
			}
		} finally {
			fs.rmSync(link, { force: true });
		}
	});

	test("reads of the trust store are denied; the policy still reads", async () => {
		const h = session({});
		const r = await toolCall(h, "read", { path: TRUST() });
		expect(r?.block).toBe(true);
		expect(String(r?.reason)).toContain("#54");
		expect(await toolCall(h, "read", { path: CFG() })).toBeUndefined();
	});
});
