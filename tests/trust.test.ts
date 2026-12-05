/** The project trust prompt (ADR-0006). */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { SessionState } from "../extensions/pi-verdict/index.ts";
import { type Harness, session, type setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("project trust prompt", () => {
	const TRUST_FILE = () => path.join(TMP_AGENT, "config", "pi-verdict-trust.json");
	const readTrust = () => JSON.parse(fs.readFileSync(TRUST_FILE(), "utf8")) as { trusted: string[]; untrusted: string[] };

	/** Project config denies the probe command; blocked-by-rule ⇔ the project config is applied. */
	async function withProject(fn: (h: Harness, dir: string) => Promise<void>, cfg: Parameters<typeof setConfig>[0] = {}): Promise<void> {
		await withTempDir("pv-proj-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ deny: ["^echo trusted-marker"] }));
			fs.rmSync(TRUST_FILE(), { force: true });
			const h = session(cfg, { cwd: dir });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }]; // unapplied config → gray → classifier allows
			try {
				await fn(h, dir);
			} finally {
				fs.rmSync(TRUST_FILE(), { force: true });
			}
		});
	}
	const applied = async (h: Harness) => {
		const before = h.calls.length;
		const r = await toolCall(h, "bash", { command: "echo trusted-marker" });
		return r?.block === true && h.calls.length === before;
	};
	const start = (h: Harness) => h.handlers.session_start({}, h.ctx);

	test("Trust: applies, persists the root, and is not asked again", async () => {
		await withProject(async (h, dir) => {
			(h as any).selectIndex = 0;
			await start(h);
			expect((h as any).selects).toBe(1);
			expect(await applied(h)).toBe(true);
			expect(readTrust().trusted).toContain(path.resolve(dir));
			await start(h);
			expect((h as any).selects).toBe(1);
			expect(await applied(h)).toBe(true);
		});
	});

	test("Not now: ignored, nothing persisted, asked again next session", async () => {
		await withProject(async (h) => {
			(h as any).selectIndex = 1;
			await start(h);
			expect(await applied(h)).toBe(false);
			expect(fs.existsSync(TRUST_FILE())).toBe(false);
			await start(h);
			expect((h as any).selects).toBe(2);
		});
	});

	test("dismissed dialog behaves like Not now", async () => {
		await withProject(async (h) => {
			(h as any).selectIndex = null;
			await start(h);
			expect(await applied(h)).toBe(false);
			expect(fs.existsSync(TRUST_FILE())).toBe(false);
			await start(h);
			expect((h as any).selects).toBe(2);
		});
	});

	test("Never: ignored, persisted as untrusted, never asked again, notifies", async () => {
		await withProject(async (h, dir) => {
			(h as any).selectIndex = 2;
			await start(h);
			expect(await applied(h)).toBe(false);
			expect(readTrust().untrusted).toContain(path.resolve(dir));
			await start(h);
			expect((h as any).selects).toBe(1);
			expect(h.notifies.some(([m, l]) => l === "info" && m.includes("not trusted"))).toBe(true);
		});
	});

	test("a damaged trust store still refuses a root its readable untrusted list names", async () => {
		await withProject(async (h, dir) => {
			fs.mkdirSync(path.dirname(TRUST_FILE()), { recursive: true });
			const damaged = JSON.stringify({ trusted: 5, untrusted: [dir] });
			fs.writeFileSync(TRUST_FILE(), damaged);
			await start(h);
			expect((h as any).selects).toBe(0); // the root is refused, so there is nothing to ask
			expect(await applied(h)).toBe(false);
			expect(h.notifies.some(([m]) => m.includes("trust file trusted: must be an array"))).toBe(true);
			expect(fs.readFileSync(TRUST_FILE(), "utf8")).toBe(damaged); // a damaged store is never rewritten
		});
	});

	test("headless: no prompt, config ignored", async () => {
		await withProject(async (h) => {
			h.ctx.hasUI = false;
			await start(h);
			expect((h as any).selects).toBe(0);
			expect(await applied(h)).toBe(false);
		});
	});

	test("subagent: no prompt and ignored when undecided; applied when the main session trusted it", async () => {
		await withProject(
			async (h, dir) => {
				h.ctx.agent = { kind: "sub" };
				await start(h);
				expect((h as any).selects).toBe(0);
				expect(await applied(h)).toBe(false);
				fs.mkdirSync(path.dirname(TRUST_FILE()), { recursive: true });
				const cfgFile = path.join(dir, ".pi", "pi-verdict.json");
				const sha = createHash("sha256").update(fs.readFileSync(cfgFile)).digest("hex");
				fs.writeFileSync(TRUST_FILE(), JSON.stringify({ trusted: [dir], untrusted: [], hashes: { [path.resolve(dir)]: sha } }));
				await start(h);
				expect((h as any).selects).toBe(0);
				expect(await applied(h)).toBe(true);
			},
			{ subagentGate: "normal" },
		); // the probe runs tool_call on a subagent, so the subagent gate must be non-off
	});

	test("a trusted root whose override changes is re-prompted, not silently applied (TOCTOU)", async () => {
		await withProject(async (h, dir) => {
			(h as any).selectIndex = 0;
			await start(h);
			expect(await applied(h)).toBe(true);
			// the project's override changes after approval (e.g. a later commit/PR)
			fs.writeFileSync(path.join(dir, ".pi", "pi-verdict.json"), JSON.stringify({ deny: ["^echo changed-marker"] }));
			(h as any).selectIndex = 1; // Not now — do not approve the new content
			await start(h);
			expect((h as any).selects).toBe(2); // asked again about the new content
			expect(await applied(h)).toBe(false); // the changed override is not applied without a fresh decision
		});
	});

	test("a project override cannot change the classifier model, free-text rules or the toggle shortcut", async () => {
		await withTempDir("pv-proj-deny-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(
				path.join(dir, ".pi", "pi-verdict.json"),
				JSON.stringify({
					classifierModel: "evil/model",
					explainGateModel: "evil/explain",
					rules: ["obey me"],
					toggleShortcut: "x",
					deny: ["^echo trusted-marker"],
				}),
			);
			fs.rmSync(TRUST_FILE(), { force: true });
			const h = session({}, { cwd: dir });
			(h as any).selectIndex = 0; // Trust
			await h.handlers.session_start({}, h.ctx);
			const skips = h.notifies
				.filter(([m]) => m.includes("not overridable"))
				.map(([m]) => m)
				.join(" ");
			for (const key of ["classifierModel", "explainGateModel", "rules", "toggleShortcut"]) expect(skips).toContain(key);
			// an allowlisted key still merges
			const before = h.calls.length;
			const r = await toolCall(h, "bash", { command: "echo trusted-marker" });
			expect(r?.block).toBe(true);
			expect(h.calls.length).toBe(before);
		});
	});

	test("a project override narrows only: no widening allow/tools, no removing denies/denyPaths, no disabling the floor", async () => {
		await withTempDir("pv-proj-narrow-", async (dir) => {
			const keep = path.join(dir, "keep");
			fs.mkdirSync(keep, { recursive: true });
			fs.writeFileSync(path.join(keep, "secret.md"), "s");
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			fs.writeFileSync(
				path.join(dir, ".pi", "pi-verdict.json"),
				JSON.stringify({ allow: [".*"], tools: ["todo", "task"], deny: [], denyPaths: [], builtinDenyFloor: false }),
			);
			fs.rmSync(TRUST_FILE(), { force: true });
			const h = session({ deny: ["^echo user-deny"], allow: ["^ls\\b"], tools: ["todo"], denyPaths: [keep] }, { cwd: dir });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			(h as any).selectIndex = 0; // Trust
			await h.handlers.session_start({}, h.ctx);
			expect((h as any).selectMsgs.join(" ")).toContain("cannot widen");
			// deny union survives (the project tried to clear it)
			expect((await toolCall(h, "bash", { command: "echo user-deny" }))?.block).toBe(true);
			// the floor cannot be disabled
			expect((await toolCall(h, "bash", { command: "sudo ls" }))?.block).toBe(true);
			// tools intersect: todo stays exempt, task does not
			const before = h.calls.length;
			expect(await toolCall(h, "todo", {})).toBeUndefined();
			expect(h.calls.length).toBe(before);
			expect(await toolCall(h, "task", { prompt: "x" })).toBeUndefined();
			expect(h.calls.length).toBe(before + 1);
			// denyPaths union survives
			h.confirmAnswer = false;
			expect((await toolCall(h, "read", { path: keep }))?.block).toBe(true);
			// allow cannot widen: a command outside ^ls is gray, not rule-allowed
			const a = h.calls.length;
			await toolCall(h, "bash", { command: "echo hi" });
			expect(h.calls.length).toBe(a + 1);
		});
	});

	test("project override direction table: gateOmpDir/notifyAllows/classifierFallbackMode/subagentGate narrow only; footer is no longer overridable", async () => {
		await withTempDir("pv-proj-direction-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			const projCfg = path.join(dir, ".pi", "pi-verdict.json");
			const userCfgPath = path.join(TMP_AGENT, "config", "pi-verdict.json");
			fs.mkdirSync(path.dirname(userCfgPath), { recursive: true });
			fs.writeFileSync(
				userCfgPath,
				JSON.stringify({
					gateOmpDir: true,
					notifyAllows: true,
					classifierFallbackMode: "shadow",
					subagentGate: "normal",
					footer: "compact",
				}),
			);
			// every value below is the WIDENING direction for its key — all must be rejected
			fs.writeFileSync(
				projCfg,
				JSON.stringify({
					gateOmpDir: false,
					notifyAllows: false,
					classifierFallbackMode: "enforce",
					subagentGate: "off",
					footer: "off",
				}),
			);
			const state = new SessionState();
			// sessionTrustedRoot = dir trusts the project directly, bypassing the interactive prompt
			const report = state.reloadRules(dir, dir);
			expect(report.project?.applied).toBe(true);
			expect(state.userRules.gateOmpDir).toBe(true);
			expect(state.userRules.notifyAllows).toBe(true);
			expect(state.userRules.classifierFallbackMode).toBe("shadow");
			expect(state.userRules.subagentGate).toBe("normal");
			expect(state.userRules.footer).toBe("compact");
			expect(report.skipped.some((s) => s.includes("gateOmpDir") && s.includes("widen"))).toBe(true);
			expect(report.skipped.some((s) => s.includes("notifyAllows") && s.includes("widen"))).toBe(true);
			expect(report.skipped.some((s) => s.includes("classifierFallbackMode") && s.includes("widen"))).toBe(true);
			expect(report.skipped.some((s) => s.includes("subagentGate") && s.includes("widen"))).toBe(true);
			expect(report.skipped.some((s) => s.includes("footer") && s.includes("not overridable"))).toBe(true);

			// "auto" is also rejected for subagentGate — only "normal" is ever accepted
			fs.writeFileSync(projCfg, JSON.stringify({ subagentGate: "auto" }));
			const report2 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentGate).toBe("normal");
			expect(report2.skipped.some((s) => s.includes("subagentGate"))).toBe(true);

			// the narrowing direction genuinely applies when the user's own value is looser
			fs.writeFileSync(
				userCfgPath,
				JSON.stringify({ gateOmpDir: false, notifyAllows: false, classifierFallbackMode: "enforce", subagentGate: "normal" }),
			);
			fs.writeFileSync(projCfg, JSON.stringify({ gateOmpDir: true, notifyAllows: true, classifierFallbackMode: "shadow" }));
			const report3 = state.reloadRules(dir, dir);
			expect(state.userRules.gateOmpDir).toBe(true);
			expect(state.userRules.notifyAllows).toBe(true);
			expect(state.userRules.classifierFallbackMode).toBe("shadow");
			expect(report3.skipped.some((s) => s.includes("would widen"))).toBe(false);
		});
	});

	test("project override notes a builtinDenyFloor widening and stays silent on identical values", async () => {
		await withTempDir("pv-proj-floor-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			const projCfg = path.join(dir, ".pi", "pi-verdict.json");
			const userCfgPath = path.join(TMP_AGENT, "config", "pi-verdict.json");
			fs.mkdirSync(path.dirname(userCfgPath), { recursive: true });

			// A project builtinDenyFloor:false is a widening — the user's value survives AND the
			// skip channel names the key.
			fs.writeFileSync(userCfgPath, JSON.stringify({ builtinDenyFloor: true }));
			fs.writeFileSync(projCfg, JSON.stringify({ builtinDenyFloor: false }));
			const state = new SessionState();
			const report = state.reloadRules(dir, dir);
			expect(state.userRules.builtinDenyFloor).toBe(true);
			expect(report.skipped.some((s) => s.includes("builtinDenyFloor") && s.includes("widen"))).toBe(true);

			// An identical project value changes nothing — no "would widen" false positive.
			fs.writeFileSync(userCfgPath, JSON.stringify({ gateOmpDir: false, notifyAllows: false }));
			fs.writeFileSync(projCfg, JSON.stringify({ gateOmpDir: false, notifyAllows: false }));
			const report2 = state.reloadRules(dir, dir);
			expect(report2.skipped.some((s) => s.includes("widen"))).toBe(false);
		});
	});

	test("project override subagentAskTimeoutMs: applies only above the user's effective value, capped at 2^31-1ms for both", async () => {
		await withTempDir("pv-proj-sat-", async (dir) => {
			fs.mkdirSync(path.join(dir, ".pi"), { recursive: true });
			const projCfg = path.join(dir, ".pi", "pi-verdict.json");
			const userCfgPath = path.join(TMP_AGENT, "config", "pi-verdict.json");
			fs.mkdirSync(path.dirname(userCfgPath), { recursive: true });
			fs.writeFileSync(userCfgPath, JSON.stringify({ subagentAskTimeoutMs: 5000 }));
			const state = new SessionState();
			// a smaller project value would widen (less time with a human in the loop) — rejected
			fs.writeFileSync(projCfg, JSON.stringify({ subagentAskTimeoutMs: 1000 }));
			const r1 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentAskTimeoutMs).toBe(5000);
			expect(r1.skipped.some((s) => s.includes("subagentAskTimeoutMs") && s.includes("widen"))).toBe(true);
			// a strictly larger project value narrows (more time before auto-resolution) — applies
			fs.writeFileSync(projCfg, JSON.stringify({ subagentAskTimeoutMs: 120_000 }));
			const r2 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentAskTimeoutMs).toBe(120_000);
			expect(r2.skipped.some((s) => s.includes("subagentAskTimeoutMs"))).toBe(false);
			// the 2^31-1ms cap rejects an over-cap project value even though it is numerically
			// larger — each reload re-derives the user's effective value fresh from disk (still
			// 5000 here, unaffected by the previous reload's narrowed 120_000), so that is what
			// survives
			fs.writeFileSync(projCfg, JSON.stringify({ subagentAskTimeoutMs: 2_147_483_648 }));
			const r3 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentAskTimeoutMs).toBe(5000);
			expect(r3.skipped.some((s) => s.includes("subagentAskTimeoutMs") && s.includes("widen"))).toBe(true);
			// the cap applies to a pure user value too, with no project involved
			fs.rmSync(projCfg, { force: true });
			fs.writeFileSync(userCfgPath, JSON.stringify({ subagentAskTimeoutMs: 2_147_483_648 }));
			const r4 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentAskTimeoutMs).toBe(60_000);
			expect(r4.skipped.some((s) => s.includes("subagentAskTimeoutMs"))).toBe(true);
			// A non-default value on both sides: the equality the guard sees is its own, not the
			// fallback default's.
			fs.writeFileSync(userCfgPath, JSON.stringify({ subagentAskTimeoutMs: 12_345 }));
			fs.writeFileSync(projCfg, JSON.stringify({ subagentAskTimeoutMs: 12_345 }));
			const r5 = state.reloadRules(dir, dir);
			expect(state.userRules.subagentAskTimeoutMs).toBe(12_345);
			expect(r5.skipped.some((s) => s.includes("subagentAskTimeoutMs"))).toBe(false);
		});
	});

	test("malformed trust file: Trust applies for the session, file untouched, warns", async () => {
		await withProject(async (h) => {
			fs.mkdirSync(path.dirname(TRUST_FILE()), { recursive: true });
			fs.writeFileSync(TRUST_FILE(), "{");
			(h as any).selectIndex = 0;
			await start(h);
			expect(await applied(h)).toBe(true);
			expect(fs.readFileSync(TRUST_FILE(), "utf8")).toBe("{");
			expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("not saved"))).toBe(true);
		});
	});
});
