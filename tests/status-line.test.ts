/** The master switch, notifyAllows, the footer and the live classifier status widget. */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { renderFooter } from "../extensions/pi-verdict/index.ts";
import { type Harness, session, toolCall, useTestAgentDir } from "./helpers/harness.ts";

const TMP_AGENT = useTestAgentDir();

describe("/automode command", () => {
	const DANGEROUS = "rm " + "-rf /opt/x";
	test("a bare call and an unknown argument leave gating on; the unknown argument warns", async () => {
		const h = session({});
		await h.commands.automode.handler("", h.ctx);
		expect(h.notifies.at(-1)![1]).not.toBe("warning");
		await h.commands.automode.handler(" of", h.ctx);
		expect(h.notifies.at(-1)![1]).toBe("warning");
		expect((await toolCall(h, "bash", { command: DANGEROUS }))?.block).toBe(true);
	});
	test("every /automode notification starts with the shield, off status and unknown argument included", async () => {
		const h = session({});
		await h.commands.automode.handler("off", h.ctx);
		await h.commands.automode.handler("", h.ctx);
		await h.commands.automode.handler("bogus", h.ctx);
		expect(h.notifies.length).toBe(3);
		expect(h.notifies.filter(([m]) => !m.startsWith("🛡️ "))).toEqual([]);
	});
	test("off disables gating and on restores it, whatever the case of the argument", async () => {
		const h = session({});
		await h.commands.automode.handler("OFF", h.ctx);
		expect(await toolCall(h, "bash", { command: DANGEROUS })).toBeUndefined(); // even dangerous commands pass once it is off
		await h.commands.automode.handler("On", h.ctx);
		expect((await toolCall(h, "bash", { command: DANGEROUS }))?.block).toBe(true);
	});
});

describe("toggle shortcut", () => {
	test("the configured key is the only one registered: default, custom, none for null or blank, none for an invalid combo", () => {
		const rows: Array<[toggleShortcut: string | null | undefined, registered: string[]]> = [
			[undefined, ["ctrl+shift+a"]],
			["ctrl+shift+x", ["ctrl+shift+x"]],
			["f9", ["f9"]], // a bare function key does not conflict with text input
			[null, []],
			["  ", []],
			["banana", []],
			["a", []], // a bare printable character would hijack text input
		];
		for (const [toggleShortcut, registered] of rows) {
			const h = session(toggleShortcut === undefined ? {} : { toggleShortcut });
			expect(Object.keys(h.shortcuts), String(toggleShortcut)).toEqual(registered);
		}
	});
	test("an invalid key combo warns once at session_start", async () => {
		const h = session({ toggleShortcut: "banana" });
		await h.handlers.session_start({}, h.ctx);
		const warns = h.notifies.filter(([m, l]) => l === "warning" && m.includes("toggleShortcut"));
		expect(warns.length).toBe(1);
	});
	test("handler flips master switch silently — footer refresh, no notify, gating off", async () => {
		const h = session({});
		expect((await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" }))?.block).toBe(true); // On: floor blocks
		const notifiesBefore = h.notifies.length;
		h.shortcuts["ctrl+shift+a"].handler(h.ctx);
		expect(h.notifies.length).toBe(notifiesBefore); // Silent: no additional notification
		expect(h.statusSets.at(-1)![0]).toBe("auto-mode"); // Refresh footer
		expect(await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" })).toBeUndefined(); // Off: allow
		h.shortcuts["ctrl+shift+a"].handler(h.ctx); // Press again: restore enabled state
		expect((await toolCall(h, "bash", { command: "rm " + "-rf /opt/x" }))?.block).toBe(true);
	});
});

describe("notifyAllows (#60)", () => {
	const SENS = path.join(TMP_AGENT, "sensitive-60");
	const allowNotifies = (h: Harness) => h.notifies.filter(([m, l]) => l === "info" && m.includes("allow"));

	test("a classifier allow notifies once when notifyAllows or debug is on, never for a mechanical pass or by default", async () => {
		fs.mkdirSync(SENS, { recursive: true });
		const rows: Array<{
			name: string;
			cfg: Parameters<typeof session>[0];
			opts?: Parameters<typeof session>[1];
			tool?: [name: string, input: Record<string, unknown>];
			notifications: number;
		}> = [
			{ name: "default", cfg: {}, notifications: 0 },
			{ name: "notifyAllows", cfg: { notifyAllows: true }, notifications: 1 },
			{ name: "debug alone", cfg: {}, opts: { debug: true }, notifications: 1 },
			{ name: "both switches", cfg: { notifyAllows: true }, opts: { debug: true }, notifications: 1 },
			{ name: "invalid value falls back to off", cfg: { notifyAllows: "yes" as never }, notifications: 0 },
			{ name: "user allow rule", cfg: { notifyAllows: true, allow: ["^ls\\b"] }, notifications: 0 },
			{
				name: "denyPaths confirm",
				cfg: { notifyAllows: true, denyPaths: [SENS] },
				tool: ["read", { path: path.join(SENS, "s.md") }],
				notifications: 0,
			},
		];
		for (const { name, cfg, opts, tool, notifications } of rows) {
			const h = session(cfg, opts);
			h.responses = [{ text: "<verdict>allow</verdict> jev: allow 66% (confidence 49%; ask 33%, deny 1%)" }];
			const r = await toolCall(h, tool?.[0] ?? "bash", tool?.[1] ?? { command: "ls -la /tmp" });
			expect(r, name).toBeUndefined();
			const infos = allowNotifies(h);
			expect(infos.length, name).toBe(notifications);
			if (notifications === 1)
				for (const part of ["allow (classifier)", "jev: allow 66%", "ls -la /tmp"]) expect(infos[0][0], name).toContain(part);
		}
	});

	test("deny notifications are unaffected by the preference", async () => {
		const h = session({ notifyAllows: true });
		h.responses = [{ text: "<verdict>deny</verdict> nope" }];
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r?.block).toBe(true);
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("Auto Mode blocked"))).toBe(true);
		expect(allowNotifies(h).length).toBe(0);
	});
});

describe("footer status", () => {
	const lastStatus = (h: Harness): string | undefined => h.statusSets.at(-1)?.[1];
	/** A theme with the powerline surface (bg + getBgAnsi) so the full style renders blocks */
	const withBg = (h: Harness): void => {
		h.ctx.ui.theme = {
			fg: (_c: string, s: string) => s,
			bold: (s: string) => s,
			bg: (c: string, s: string) => `<${c}>${s}</${c}>`,
			getBgAnsi: (c: string) => "\x1b[48;5;" + c.length + "m",
		};
	};

	test("risky settings render before the model", async () => {
		const h = session({ builtinDenyFloor: false, subagentGate: "off" });
		await h.handlers.session_start({}, h.ctx);
		const s = lastStatus(h)!;
		expect(s).toContain("⚠ floor off · ⚠ subagent off");
		expect(s.indexOf("⚠ floor off")).toBeLessThan(s.indexOf("↺ mock/glm"));
	});

	test("an unavailable classifier or fallback model is marked instead of hidden", async () => {
		const h = session({ classifierModel: "nope/x", classifierFallbackModel: "p/gone" });
		h.findMap = {};
		await h.handlers.session_start({}, h.ctx);
		expect(lastStatus(h)).toContain("⚠ ↺ mock/glm");
		expect(lastStatus(h)).toContain("↳ ⚠ unavailable·enforce");
	});

	test("no session model and no classifier → fail-closed label", async () => {
		const h = session({});
		h.ctx.model = null;
		await h.handlers.session_start({}, h.ctx);
		expect(lastStatus(h)).toContain("no model · fail-closed");
	});

	test("master switch off renders a single ungated block (full) / line (compact)", async () => {
		const h = session({});
		withBg(h);
		await h.handlers.session_start({}, h.ctx);
		h.shortcuts["ctrl+shift+a"].handler(h.ctx);
		const s = lastStatus(h)!;
		expect(s).toContain("AUTO OFF · ungated");
		expect(s).not.toContain("\uF00C");
	});

	test("the policy-degraded risk badge renders only while the state holds", () => {
		const base: Parameters<typeof renderFooter>[0] = {
			enabled: true,
			classifier: { id: "mock/glm", thinking: "off", state: "inherited" },
			fallback: null,
			counts: { allow: 1, ask: 0, deny: 0 },
			floorOff: false,
			minConfidence: null,
			autoDenyOff: false,
			subagentGate: "normal",
			policyDegraded: false,
		};
		const plain = { fg: (_c: string, s: string) => s, bold: (s: string) => s, bg: () => "", getBgAnsi: () => "" } as never;
		expect(renderFooter({ ...base, policyDegraded: true }, plain, "compact")).toContain("policy degraded");
		expect(renderFooter(base, plain, "compact")).not.toContain("policy degraded");
	});

	test("/verdict footer edit persists and redraws immediately", async () => {
		const h = session({ footer: "off" });
		await h.handlers.session_start({}, h.ctx);
		expect(h.statusSets.at(-1)).toEqual(["auto-mode", undefined]);
		h.selectPicks = ["footer", "compact", "Done"];
		await h.commands.verdict.handler("user", h.ctx);
		expect(JSON.parse(fs.readFileSync(path.join(TMP_AGENT, "config", "pi-verdict.json"), "utf8")).footer).toBe("compact");
		expect(lastStatus(h)).toMatch(/^● auto/);
	});
});

describe("live classifier status widget", () => {
	const CLEAR = ["verdict", undefined];

	test("a gray command sets a row while the model runs, never carrying the command text, and clears it after", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "echo SECRET-MARKER" });
		expect(h.widgetSets[0]![0]).toBe("verdict");
		expect(h.widgetSets[0]![1]![0]).toContain("classifying bash via mock/glm");
		expect(JSON.stringify(h.widgetSets)).not.toContain("SECRET-MARKER");
		expect(h.widgetSets.at(-1)).toEqual(CLEAR);
	});

	test("classifier error fails closed and the row is still cleared", async () => {
		const h = session({});
		h.responses = [new Error("boom")];
		const r = await toolCall(h, "bash", { command: "echo hi" });
		expect(r?.block).toBe(true);
		expect(h.widgetSets.at(-1)).toEqual(CLEAR);
	});

	test("no UI: no widget calls", async () => {
		const h = session({});
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "echo hi" });
		expect(h.widgetSets).toEqual([]);
	});
});
