/** The classifier confidence floor and the cascade to the fallback model (#67, ADR-0004). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { clearAudit, readAudit, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";

const TMP_AGENT = useTestAgentDir();

describe("confidence floor + cascade (#67)", () => {
	const JEV_ALLOW_49 = "<verdict>allow</verdict> jev: allow 66% (confidence 49%; ask 33%, deny 1%)";
	const JEV_ALLOW_50 = "<verdict>allow</verdict> jev: allow 92% (confidence 50%; ask 7%, deny 1%)";
	const JEV_ALLOW_80 = "<verdict>allow</verdict> jev: allow 90% (confidence 80%; ask 9%, deny 1%)";
	const JEV_DENY_29 = "<verdict>deny</verdict> jev: deny 64% (confidence 29%; allow 36%)";
	const JEV_ASK_45 = "<verdict>ask</verdict> jev: ask 63% (confidence 45%; allow 35%, deny 2%)";

	beforeAll(clearAudit);
	afterAll(clearAudit);

	test("floor off by default: low-confidence verdicts stay autonomous, fallback idle", async () => {
		clearAudit();
		const h = session({ audit: true, classifierFallbackModel: "mock/fb" });
		h.findMap = { "mock/fb": { id: "fb-model" } };
		h.responses = [{ text: JEV_ALLOW_49 }];
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
		expect(h.confirms).toBe(0);
		const recs = readAudit();
		expect(recs.length).toBe(1);
		expect(recs[0].demoted).toBeUndefined();
		expect(recs[0].fallback).toBeUndefined();
	});

	test("min set, no fallback: below-floor demotes to ask with ground truth; at the floor stays autonomous", async () => {
		clearAudit();
		const h1 = session({ audit: true, classifierMinConfidence: 50 });
		h1.responses = [{ text: JEV_ALLOW_49 }];
		h1.confirmAnswer = false;
		const r1 = await toolCall(h1, "bash", { command: "ls -la /tmp" });
		expect(r1?.block).toBe(true);
		expect(r1.reason).toContain("user-declined");
		expect(h1.confirms).toBe(1);
		expect(h1.calls.length).toBe(1);
		const recs = readAudit();
		expect(recs.length).toBe(1);
		expect(recs[0]).toMatchObject({ verdict: "allow", demoted: true, userAnswer: "declined" });
		expect(recs[0].fallback).toBeUndefined();
		const h2 = session({ audit: true, classifierMinConfidence: 50 });
		h2.responses = [{ text: JEV_ALLOW_50 }];
		const r2 = await toolCall(h2, "bash", { command: "cat /etc/hosts" });
		expect(r2).toBeUndefined();
		expect(h2.confirms).toBe(0);
		expect(readAudit()[1].demoted).toBeUndefined();
	});

	test("non-jev reasons never demote (LLM first layer: floor inert)", async () => {
		const h = session({ audit: true, classifierMinConfidence: 90 });
		h.responses = [{ text: "<verdict>allow</verdict> looks fine" }];
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		expect(h.confirms).toBe(0);
	});

	test("carve-out: demoted ask plus fallback allow still asks the human", async () => {
		clearAudit();
		const h = session({ audit: true, classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: "enforce" });
		h.findMap = { "mock/fb": { id: "fb-model" } };
		h.responses = [{ text: JEV_ASK_45 }, { text: "<verdict>allow</verdict> fallback allows" }];
		h.confirmAnswer = true;
		const result = await toolCall(h, "bash", { command: "cargo build" });
		expect(result).toBeUndefined();
		expect(h.confirms).toBe(1);
		expect(h.confirmMsgs[0]).toContain("first layer said ask");
		expect(readAudit()[0].fallback).toMatchObject({ verdict: "allow", effective: "ask" });
	});

	test("a demoted allow: shadow records the fallback's opinion and leaves the decision to the human; enforce lets it adjudicate", async () => {
		type Row = { mode: "shadow" | "enforce"; fallback: string; confirms: number; blocked: boolean; recorded: Record<string, unknown> };
		const rows: Row[] = [
			{
				mode: "shadow",
				fallback: "<verdict>deny</verdict> unsafe",
				confirms: 1,
				blocked: false,
				recorded: { mode: "shadow", triggeredBy: "confidence", confidence: 49, verdict: "deny" },
			},
			{
				mode: "enforce",
				fallback: "<verdict>allow</verdict> clearly fine",
				confirms: 0,
				blocked: false,
				recorded: { verdict: "allow", effective: "allow" },
			},
			{
				mode: "enforce",
				fallback: "<verdict>deny</verdict> destructive",
				confirms: 0,
				blocked: true,
				recorded: { verdict: "deny", effective: "deny" },
			},
			{
				mode: "enforce",
				fallback: "<verdict>ask</verdict> borderline",
				confirms: 1,
				blocked: false,
				recorded: { verdict: "ask", effective: "ask" },
			},
		];
		for (const { mode, fallback, confirms, blocked, recorded } of rows) {
			clearAudit();
			const name = `${mode}: ${fallback}`;
			const h = session({ audit: true, classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: mode });
			h.findMap = { "mock/fb": { id: "fb-model" } };
			h.responses = [{ text: JEV_ALLOW_49 }, { text: fallback }];
			h.confirmAnswer = true;
			const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
			expect(r?.block === true, name).toBe(blocked);
			expect(h.confirms, name).toBe(confirms);
			expect(h.calls.length, name).toBe(2);
			expect(readAudit()[0], name).toMatchObject({ verdict: "allow", demoted: true });
			expect(readAudit()[0].fallback, name).toMatchObject(recorded);
			if (mode === "shadow") expect(readAudit()[0].fallback.effective, name).toBeUndefined();
		}
	});

	test("carve-out: a demoted deny + fallback allow asks the human; headless degrades to deny", async () => {
		clearAudit();
		const h = session({ audit: true, classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: "enforce" });
		h.findMap = { "mock/fb": { id: "fb-model" } };
		h.responses = [{ text: JEV_DENY_29 }, { text: "<verdict>allow</verdict> fine actually" }];
		h.confirmAnswer = false;
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r?.block).toBe(true); // never an automatic allow
		expect(h.confirms).toBe(1);
		expect(h.confirmMsgs[0]).toContain("second opinion allows");
		const recs = readAudit();
		expect(recs[0]).toMatchObject({ verdict: "deny", demoted: true, userAnswer: "declined" });
		expect(recs[0].fallback).toMatchObject({ verdict: "allow", effective: "ask" });
		const h2 = session({ audit: true, classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: "enforce" });
		h2.findMap = { "mock/fb": { id: "fb-model" } };
		h2.ctx.hasUI = false;
		h2.responses = [{ text: JEV_DENY_29 }, { text: "<verdict>allow</verdict> fine actually" }];
		const r2 = await toolCall(h2, "bash", { command: "cargo build" });
		expect(r2?.block).toBe(true);
		expect(readAudit()[1]).toMatchObject({ verdict: "deny", degraded: true, demoted: true });
	});

	test("enforce fallback failure/unresolvable on a demotion falls to the human (headless → deny)", async () => {
		clearAudit();
		const h1 = session({ audit: true, classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: "enforce" });
		h1.findMap = { "mock/fb": { id: "fb-model" } };
		h1.responses = [{ text: JEV_ALLOW_49 }, { text: "" }, new Error("fb boom")];
		h1.confirmAnswer = true;
		const r1 = await toolCall(h1, "bash", { command: "ls -la /tmp" });
		expect(r1).toBeUndefined(); // the adjudicating tier is down → the user decides
		expect(h1.confirms).toBe(1);
		expect(readAudit()[0]).toMatchObject({ verdict: "allow", demoted: true, userAnswer: "allowed" });
		expect(readAudit()[0].fallback).toMatchObject({ verdict: null, effective: "ask", error: expect.stringContaining("fail-closed") });
		const h2 = session({
			audit: true,
			classifierMinConfidence: 50,
			classifierFallbackModel: "mock/ghost",
			classifierFallbackMode: "enforce",
		});
		h2.findMap = {};
		h2.responses = [{ text: JEV_ALLOW_49 }, { text: JEV_ALLOW_80 }];
		await toolCall(h2, "bash", { command: "ls -la /tmp" }); // below floor → asked
		await toolCall(h2, "bash", { command: "cat /etc/hosts" }); // above floor → autonomous
		expect(h2.confirms).toBe(1);
		const warns = h2.notifies.filter(([m, l]) => l === "warning" && m.includes("fallback model")).map(([m]) => m);
		expect(warns.length).toBe(1);
	});

	test("a failed first layer: shadow records the fallback's opinion and keeps the deny; enforce rescues; no fallback denies", async () => {
		type Row = { name: string; failure: "both attempts fail" | "no model"; fallback: "shadow" | "enforce" | null; blocked: boolean };
		const rows: Row[] = [
			{ name: "shadow", failure: "both attempts fail", fallback: "shadow", blocked: true },
			{ name: "enforce", failure: "both attempts fail", fallback: "enforce", blocked: false },
			{ name: "enforce, no model", failure: "no model", fallback: "enforce", blocked: false },
			{ name: "no fallback, no model", failure: "no model", fallback: null, blocked: true },
		];
		for (const { name, failure, fallback, blocked } of rows) {
			clearAudit();
			const h = session({ audit: true, ...(fallback ? { classifierFallbackModel: "mock/fb", classifierFallbackMode: fallback } : {}) });
			h.findMap = { "mock/fb": { id: "fb-model" } };
			const rescue = { text: "<verdict>allow</verdict> fb says fine" };
			if (failure === "no model") {
				h.ctx.model = null;
				h.responses = [rescue];
			} else {
				h.responses = [{ text: "" }, new Error("boom"), rescue];
			}
			const r = await toolCall(h, "bash", { command: "cargo build" });
			expect(r?.block === true, name).toBe(blocked);
			const rec = readAudit()[0];
			expect(rec.source, name).toBe("fail-closed");
			if (fallback === "shadow") expect(rec.fallback, name).toMatchObject({ triggeredBy: "fail-closed", verdict: "allow" });
			if (fallback === "enforce") {
				expect(rec, name).toMatchObject({ verdict: "allow", reason: "fb says fine", degraded: false });
				expect(rec.fallback, name).toMatchObject({ triggeredBy: "fail-closed", verdict: "allow", effective: "allow" });
			}
		}
	});

	test("headless no-model fallback asks are marked degraded; fallback denies are not", async () => {
		clearAudit();
		setConfig({ audit: true, classifierFallbackModel: "mock/fb", classifierFallbackMode: "enforce" });
		const fallback = { model: { id: "fb-model" }, thinking: "off" };
		const askState = new SessionState(TMP_AGENT);
		const ask = await adjudicate(
			askState,
			{ toolName: "bash", input: { command: "cargo build" } },
			adjudicateEnv({ hasUI: false, failModel: true, fallback, text: "<verdict>ask</verdict> fallback needs a human" }),
		);
		expect(ask).toMatchObject({ verdict: "deny", source: "classifier", degraded: true });
		const denyState = new SessionState(TMP_AGENT);
		const deny = await adjudicate(
			denyState,
			{ toolName: "bash", input: { command: "cargo build" } },
			adjudicateEnv({ hasUI: false, failModel: true, fallback, text: "<verdict>deny</verdict> fallback denies" }),
		);
		expect(deny).toMatchObject({ verdict: "deny", source: "classifier", degraded: false });
		expect(readAudit()).toMatchObject([
			{ source: "fail-closed", verdict: "deny", reason: "fallback needs a human", degraded: true },
			{ source: "fail-closed", verdict: "deny", reason: "fallback denies", degraded: false },
		]);
	});

	test("invalid classifierMinConfidence warns; the old key reports the rename", async () => {
		const h = session({
			classifierFallbackModel: "mock/fb",
			classifierMinConfidence: "high" as unknown,
			classifierFallbackConfidence: 60 as unknown,
		});
		h.findMap = { "mock/fb": { id: "fb-model" } };
		await h.handlers.session_start({}, h.ctx);
		const warnings = h.notifies
			.filter(([m, l]) => l === "warning" && m.includes("skipped"))
			.map(([m]) => m)
			.join(" ");
		expect(warnings).toContain("classifierMinConfidence");
		expect(warnings).toContain("renamed to classifierMinConfidence");
	});

	test("aborted signal aborts the fallback attempt; both modes fall to the human", async () => {
		const run = async (mode: "shadow" | "enforce") => {
			setConfig({ classifierMinConfidence: 50, classifierFallbackModel: "mock/fb", classifierFallbackMode: mode });
			const state = new SessionState();
			const ctrl = new AbortController();
			const env = {
				cwd: "/proj",
				hasUI: true,
				getModel: () => ({ model: { id: "glm" }, thinking: "off" as const }),
				getFallbackModel: () => ({ model: { id: "fb-model" }, thinking: "off" as const }),
				signal: ctrl.signal,
				complete: (async () => {
					ctrl.abort();
					return { content: [{ type: "text", text: JEV_ALLOW_49 }], stopReason: "stop" };
				}) as any,
				host: { getBranch: () => [], getSessionId: () => "s1" },
			};
			return adjudicate(state, { toolName: "bash", input: { command: "ls" } }, env as any);
		};
		expect((await run("shadow")).verdict).toBe("ask");
		expect((await run("enforce")).verdict).toBe("ask");
	});

	// ADR-0004: the cascade may absorb a demoted allow, but a first-layer deny or ask never becomes an automatic allow,
	// and a call that needed a human never passes when no human can be asked. The expected outcomes come from those
	// rules, not from the pipeline: the property runs every trigger x mode x fallback outcome in three UI situations.
	test("over every confidence x mode x fallback outcome, a first-layer deny or ask is never auto-allowed and an ask never passes headless", async () => {
		const reason = (verdict: string, confidence: number | null): string =>
			`<verdict>${verdict}</verdict> ${confidence === null ? "plain reason" : `jev: ${verdict} 66% (confidence ${confidence}%; ask 33%, deny 1%)`}`;
		const fallbackVerdicts: Array<string | Error> = ["allow", "ask", "deny", "", new Error("fb boom")];
		type Fallback = { mode: "shadow" | "enforce"; outcome: string | Error } | null;
		const fallbacks: Fallback[] = [
			null,
			...(["shadow", "enforce"] as const).flatMap((mode) => fallbackVerdicts.map((outcome) => ({ mode, outcome }))),
		];
		const run = async (first: string, floor: number | null, fallback: Fallback, ui: "allows" | "declines" | "none") => {
			const h = session({
				...(floor === null ? {} : { classifierMinConfidence: floor }),
				...(fallback ? { classifierFallbackModel: "mock/fb", classifierFallbackMode: fallback.mode } : {}),
			});
			h.findMap = { "mock/fb": { id: "fb-model" } };
			h.ctx.hasUI = ui !== "none";
			h.confirmAnswer = ui === "allows";
			const answer = fallback?.outcome;
			h.responses = [
				{ text: first },
				typeof answer === "string" ? { text: answer === "" ? "" : `<verdict>${answer}</verdict> fb` } : (answer ?? { text: "" }),
			];
			const r = await toolCall(h, "bash", { command: "cargo build" });
			return { autoAllowed: r === undefined && h.confirms === 0, passed: r === undefined, asked: h.confirms > 0, calls: h.calls.length };
		};
		const wrong: string[] = [];
		for (const verdict of ["allow", "ask", "deny"]) {
			for (const confidence of [null, 29, 49, 50, 80]) {
				for (const floor of [null, 50]) {
					for (const fallback of fallbacks) {
						const label = `${verdict} confidence=${confidence} floor=${floor} fallback=${fallback ? `${fallback.mode}:${String(fallback.outcome) || "empty"}` : "none"}`;
						const first = reason(verdict, confidence);
						const demoted = floor !== null && confidence !== null && confidence < floor;
						const interactive = await run(first, floor, fallback, "allows");
						const declined = await run(first, floor, fallback, "declines");
						const headless = await run(first, floor, fallback, "none");
						if (verdict !== "allow") {
							for (const [ui, outcome] of [
								["allows", interactive],
								["declines", declined],
								["none", headless],
							] as const) {
								if (outcome.autoAllowed) wrong.push(`${label}: auto-allowed (${ui})`);
							}
						}
						if (interactive.asked && headless.passed) wrong.push(`${label}: asked interactively but passed headless`);
						if (!demoted && fallback && interactive.calls !== 1) wrong.push(`${label}: an undemoted verdict spent a fallback call`);
						if (demoted && !fallback && !interactive.asked) wrong.push(`${label}: a demoted verdict with no fallback did not ask`);
					}
				}
			}
		}
		expect(wrong).toEqual([]);
	});
});
