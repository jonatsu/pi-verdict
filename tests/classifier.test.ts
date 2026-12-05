/** The classifier call: model resolution, the retry matrix, the completion fallback and the end-to-end deadline. */
import { describe, expect, test } from "bun:test";
import { adjudicate, bindCompletion, budgetedTimeoutMs, SessionState } from "../extensions/pi-verdict/index.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";

useTestAgentDir();

describe("classifier model resolution", () => {
	test("config classifierModel is used when flag/env absent", async () => {
		const h = session({ classifierModel: "zai/flash" });
		h.findMap = { "zai/flash": { id: "glm-4-flash" } };
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls[0].model).toBe("glm-4-flash");
	});
	test("invalid config model falls back to session model with one-time warning", async () => {
		const h = session({ classifierModel: "nope/missing" });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }, { text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "cargo build" });
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls[0].model).toBe("mock/glm"); // Fall back to the session model
		const warns = h.notifies.filter(([m, l]) => l === "warning" && m.includes("nope/missing"));
		expect(warns.length).toBe(1); // Only once
	});
	test("an unavailable classifier model warns again after a new session starts", async () => {
		const h = session({ classifierModel: "nope/missing" });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "cargo build" });
		await h.handlers.session_start({}, h.ctx);
		await toolCall(h, "bash", { command: "cargo build" });
		const warns = h.notifies.filter(([m, l]) => l === "warning" && m.includes('"nope/missing" unavailable'));
		expect(warns.length).toBe(2);
	});
	test("a thinking-level suffix maps to the model's effort; no suffix keeps thinking explicitly off", async () => {
		const rows: Array<[spec: string, thinkingEnabled: boolean, effort: string | undefined]> = [
			["zai/flash:low", true, "low"],
			["zai/flash:minimal", true, "low"], // Anthropic effort has no minimal
			["zai/flash", false, undefined],
		];
		for (const [spec, thinkingEnabled, effort] of rows) {
			const h = session({ classifierModel: spec });
			h.findMap = { "zai/flash": { id: "glm-4-flash" } };
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			await toolCall(h, "bash", { command: "cargo build" });
			expect(h.calls[0], spec).toMatchObject({ model: "glm-4-flash", thinkingEnabled, effort });
		}
	});
	test("an invalid suffix is warned about and ignored; the unregistered spec falls back to the session model", async () => {
		const rows: Array<[spec: string, warned: string[]]> = [
			["zai/flash:ultra", ["ultra"]],
			["prov/missing:bogus", ['invalid thinking-level suffix "bogus"', 'classifier model "prov/missing:bogus" unavailable']],
		];
		for (const [spec, warned] of rows) {
			const h = session({ classifierModel: spec });
			h.findMap = {}; // The real registry cannot find an ID such as flash:ultra
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			await toolCall(h, "bash", { command: "cargo build" });
			expect(h.calls[0].model, spec).toBe("mock/glm");
			const warnings = h.notifies.filter(([, l]) => l === "warning").map(([m]) => m);
			for (const fragment of warned)
				expect(
					warnings.some((m) => m.includes(fragment)),
					`${spec}: ${fragment}`,
				).toBe(true);
		}
	});

	test("CLI flag beats config", async () => {
		const h = session({ classifierModel: "zai/flash" }, { modelFlag: "prov/flagged" });
		h.findMap = { "zai/flash": { id: "glm-4-flash" }, "prov/flagged": { id: "flagged-model" } };
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls[0].model).toBe("flagged-model");
	});
});

describe("classifier", () => {
	test("success on first try: single call, thinkingEnabled=false, maxTokens=512", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
		expect(h.calls[0]).toMatchObject({ model: "mock/glm", maxTokens: 512, thinkingEnabled: false });
	});
	test("empty output → retry at 1024, verdict honored", async () => {
		const h = session({});
		h.responses = [{ text: "", stopReason: "length" }, { text: "<verdict>deny</verdict> bad" }];
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls.map((c: any) => c.maxTokens)).toEqual([512, 1024]);
		expect(r?.block).toBe(true);
	});
	test("both attempts fail → fail-closed deny with per-attempt diagnostics", async () => {
		const h = session({});
		h.responses = [{ text: "", stopReason: "length" }, new Error("gateway boom")];
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("attempt 1 (512t)");
		expect(r.reason).toContain("attempt 2 (1024t)");
	});
	test("non-temperature provider error keeps temperature on both tiers (#47)", async () => {
		const h = session({});
		h.responses = [new Error("gateway boom"), new Error("gateway boom 2")];
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r?.block).toBe(true);
		expect(h.calls.map((c: any) => c.temperature)).toEqual([0, 0]); // no adaptive strip
	});
	test("ask + interactive confirm → allow; headless → deny", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>ask</verdict> risky" }];
		const r = await toolCall(h, "mcp__x__y", { a: 1 });
		expect(r).toBeUndefined();
		expect(h.confirms).toBe(1);

		const h2 = session({ classifierModel: "zai/flash" });
		h2.ctx.hasUI = false;
		h2.responses = [{ text: "<verdict>ask</verdict> risky" }];
		const r2 = await toolCall(h2, "mcp__x__y", { a: 1 });
		expect(r2?.block).toBe(true);
	});
});

describe("completion fallback (omp runtime shape, #35)", () => {
	test("bindCompletion uses the registry's complete when it has one, else the compat loader once with the options passed through, and lets a loader failure bubble", async () => {
		// a registry with `complete` binds it directly and never loads the compat module
		let registryCalls = 0;
		let loadsWithRegistry = 0;
		const direct = bindCompletion(
			{
				complete: async () => {
					registryCalls++;
					return { content: [{ type: "text", text: "x" }] };
				},
			},
			() => {
				loadsWithRegistry++;
				return Promise.resolve({ complete: async () => ({ content: [] }) });
			},
		);
		await direct({ id: "m" } as any, { systemPrompt: "s", messages: [] }, { maxTokens: 5 });
		expect([registryCalls, loadsWithRegistry]).toEqual([1, 0]);

		// a registry without `complete` resolves the loader once, caches it, and passes every option through
		const seen: any[] = [];
		let loads = 0;
		const fallback = bindCompletion({}, async () => {
			loads++;
			return {
				complete: async (m: any, c: any, o: any) => {
					seen.push({ m, c, o });
					return { content: [{ type: "text", text: "<verdict>deny</verdict> t" }], stopReason: "stop" };
				},
			};
		});
		const r1 = await fallback(
			{ id: "mock/glm" } as any,
			{ systemPrompt: "sys", messages: [{ role: "user", content: "q" }] },
			{ signal: "s", maxTokens: 512, temperature: 0, thinkingEnabled: false, cacheRetention: "short", sessionId: "s1" },
		);
		await fallback({ id: "mock/glm" } as any, { systemPrompt: "sys", messages: [] }, { maxTokens: 1024 });
		expect(loads).toBe(1);
		expect(seen.map((call) => call.o.maxTokens)).toEqual([512, 1024]);
		expect(seen[0].o).toMatchObject({ thinkingEnabled: false, cacheRetention: "short" });
		expect(r1.stopReason).toBe("stop");

		// a loader that rejects bubbles to the caller, where the fail-closed path owns it
		const broken = bindCompletion({}, () => Promise.reject(new Error("compat module unavailable")));
		await expect(broken({ id: "m" } as any, { systemPrompt: "s", messages: [] })).rejects.toThrow("compat module unavailable");
	});

	test("gray zone on an omp-shaped registry adjudicates via the compat loader", async () => {
		const compatCalls: any[] = [];
		const compatLoader = async () => ({
			complete: async (m: any, _c: any, o: any) => {
				compatCalls.push({
					model: m?.id,
					maxTokens: o.maxTokens,
					temperature: o.temperature,
					thinkingEnabled: o.thinkingEnabled,
					disableReasoning: o.disableReasoning,
					sessionId: o.sessionId,
				});
				return { content: [{ type: "text", text: "<verdict>deny</verdict> classifier says no" }], stopReason: "stop" };
			},
		});
		const h = session({}, { ompRegistry: true, compatLoader });
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" }); // ordinary command → gray zone
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("classifier says no");
		expect(compatCalls.length).toBe(1);
		expect(compatCalls[0].model).toBe("mock/glm");
		expect(compatCalls[0].maxTokens).toBe(512);
		expect(compatCalls[0].temperature).toBe(0);
		expect(compatCalls[0].thinkingEnabled).toBe(false);
		expect(compatCalls[0].disableReasoning).toBe(true); // omp-native off dialect
		expect(typeof compatCalls[0].sessionId).toBe("string");
	});

	test("temperature-rejecting classifier model: parameter stripped and retried, then cached (#47)", async () => {
		const compatCalls: any[] = [];
		const compatLoader = async () => ({
			complete: async (_m: any, _c: any, o: any) => {
				compatCalls.push({ temperature: o.temperature, maxTokens: o.maxTokens });
				if (o.temperature !== undefined) {
					return { content: [], stopReason: "error", errorMessage: "invalid_request_error: `temperature` is deprecated for this model." };
				}
				return { content: [{ type: "text", text: "<verdict>deny</verdict> hot model says no" }], stopReason: "stop" };
			},
		});
		const h = session({ classifierModel: "anthropic/claude-sonnet-5" }, { ompRegistry: true, compatLoader });
		h.findMap = { "anthropic/claude-sonnet-5": { id: "claude-sonnet-5", api: "anthropic-messages" } };
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("hot model says no");
		expect(compatCalls.map((c: any) => c.temperature)).toEqual([0, undefined]);
		expect(compatCalls.map((c: any) => c.maxTokens)).toEqual([512, 512]); // same tier, not the 1024 escalation
		await toolCall(h, "bash", { command: "cat /etc/hosts" }); // later adjudications omit the parameter upfront
		expect(compatCalls.length).toBe(3);
		expect(compatCalls[2].temperature).toBeUndefined();
	});

	test("temperature rejection via a thrown error also strips and retries (#47)", async () => {
		let calls = 0;
		const h = session(
			{ classifierModel: "anthropic/claude-opus-5" },
			{
				ompRegistry: true,
				compatLoader: async () => ({
					complete: async (_m: any, _c: any, o: any) => {
						calls++;
						if (o.temperature !== undefined) throw new Error("400 Unsupported parameter: temperature");
						return { content: [{ type: "text", text: "<verdict>allow</verdict> fine" }], stopReason: "stop" };
					},
				}),
			},
		);
		h.findMap = { "anthropic/claude-opus-5": { id: "claude-opus-5", api: "anthropic-messages" } };
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r).toBeUndefined();
		expect(calls).toBe(2);
	});

	test("omp fallback forwards the omp-native reasoning dialect for a thinking-suffixed classifier model", async () => {
		const seen: any[] = [];
		const h = session(
			{ classifierModel: "mock/glm:medium" },
			{
				ompRegistry: true,
				compatLoader: async () => ({
					complete: async (_m: any, _c: any, o: any) => {
						seen.push(o);
						return { content: [{ type: "text", text: "<verdict>allow</verdict> ok" }], stopReason: "stop" };
					},
				}),
			},
		);
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		expect(seen.length).toBe(1);
		expect(seen[0].thinkingEnabled).toBe(true); // pi dialect still present
		expect(seen[0].effort).toBe("medium");
		expect(seen[0].reasoning).toBe("medium"); // omp dialect
	});

	test("compat loader failure → fail-closed deny with notify (both retry attempts share the cached rejection)", async () => {
		let loads = 0;
		const h = session(
			{},
			{
				ompRegistry: true,
				compatLoader: async () => {
					loads += 1;
					throw new Error("boom");
				},
			},
		);
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("fail-closed");
		expect(r.reason).toContain("boom");
		expect(h.notifies.some(([m]) => m.includes("Auto Mode blocked"))).toBe(true);
		expect(loads).toBe(1); // loader promise cached across the two retry attempts
	});

	test("pi-shaped registry never touches the compat loader (regression)", async () => {
		let loads = 0;
		const h = session(
			{},
			{
				compatLoader: async () => {
					loads += 1;
					throw new Error("loader must not run");
				},
			},
		); // registry has complete
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
		expect(loads).toBe(0);
	});
});

describe("end-to-end adjudication deadline", () => {
	/** A provider that honors its abort signal but never answers: the attempt's own timeout is the
	 *  only way out, which is exactly what the budget tests need. */
	const hang = (opts: { signal?: AbortSignal }): Promise<never> => {
		const { promise, reject } = Promise.withResolvers<never>();
		const abort = (): void => reject(new Error("aborted by the attempt deadline"));
		if (opts.signal?.aborted) abort();
		else opts.signal?.addEventListener("abort", abort, { once: true });
		return promise;
	};

	/** The end-to-end budget these tests inject: short enough that an attempt's real timeout costs a few ms, long
	 *  enough for the pipeline to reach its first model call. A test asserts on the outcome, never on elapsed time. */
	const SHORT_BUDGET_MS = 20;

	test("the budget caps the attempt below its 25 s, and a timeout is never retried", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv();
		env.adjudicationBudgetMs = SHORT_BUDGET_MS; // test seam: production uses the 27 s constant
		let calls = 0;
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			return hang(opts);
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "deny", source: "classifier" });
		expect(v.reason).toContain("classifier failure (fail-closed)");
		const windowMs = Number(v.reason.match(/timed out after (\d+)ms/)?.[1]);
		expect(windowMs).toBeGreaterThan(0);
		expect(windowMs).toBeLessThanOrEqual(SHORT_BUDGET_MS); // the budget, not the 25 s cap
		expect(calls).toBe(1); // a timeout goes straight to the fallback, never to attempt 2
	});

	test("a provider that returns on abort is not retried after its timeout", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv();
		env.adjudicationBudgetMs = SHORT_BUDGET_MS;
		let calls = 0;
		// Like jev: the provider resolves with stopReason "aborted" when the attempt deadline fires.
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			await new Promise<void>((resolve) => opts.signal?.addEventListener("abort", () => resolve(), { once: true }));
			return { content: [], stopReason: "aborted" };
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "deny", source: "classifier" });
		expect(v.reason).toContain("timed out after");
		expect(calls).toBe(1);
	});

	test("an unparseable answer that arrives as the attempt times out is not retried", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv();
		env.adjudicationBudgetMs = SHORT_BUDGET_MS;
		let calls = 0;
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			await new Promise<void>((resolve) => opts.signal?.addEventListener("abort", () => resolve(), { once: true }));
			return { content: [{ type: "text", text: "I think this is probably fine" }], stopReason: "stop" };
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "deny", source: "classifier" });
		expect(v.reason).toContain("timed out after");
		expect(calls).toBe(1);
	});

	test("a parseable verdict that arrives as the attempt times out is still used", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv();
		env.adjudicationBudgetMs = SHORT_BUDGET_MS;
		let calls = 0;
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			await new Promise<void>((resolve) => opts.signal?.addEventListener("abort", () => resolve(), { once: true }));
			return { content: [{ type: "text", text: "<verdict>allow</verdict> late but valid" }], stopReason: "stop" };
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "allow", reason: "late but valid" });
		expect(calls).toBe(1);
	});

	test("a contract violation still retries inside the budget", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv();
		env.adjudicationBudgetMs = 5_000;
		let calls = 0;
		env.complete = (async () => {
			calls++;
			return calls === 1
				? { content: [{ type: "text", text: "" }], stopReason: "length" }
				: { content: [{ type: "text", text: "<verdict>allow</verdict> retry answered" }], stopReason: "stop" };
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "allow" });
		expect(calls).toBe(2); // the retry tier is for unusable answers, not for slow models
	});

	test("the temperature-rejection re-fire shares the attempt's single timeout window", async () => {
		setConfig({});
		const state = new SessionState();
		const env = adjudicateEnv({ model: { id: "mock/temp-reject" } });
		env.adjudicationBudgetMs = SHORT_BUDGET_MS;
		let calls = 0;
		let refireWindowSpent: boolean | undefined;
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			if (calls === 1) {
				// The provider rejects the temperature-bearing request only once the window has run out; the
				// re-fire must not receive a fresh window on top of it.
				await new Promise<void>((resolve) => opts.signal?.addEventListener("abort", () => resolve(), { once: true }));
				return { content: [], stopReason: "error", errorMessage: "temperature is not supported" };
			}
			refireWindowSpent = opts.signal?.aborted;
			return hang(opts);
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(calls).toBe(2); // the re-fire ran
		expect(refireWindowSpent).toBe(true); // it started inside the attempt's spent window, not a fresh one
		expect(v).toMatchObject({ verdict: "deny", source: "classifier" });
		expect(v.reason).toContain("classifier failure (fail-closed)");
	});

	test("a slow first layer times out into the fallback instead of dying at the host bound", async () => {
		setConfig({ classifierFallbackModel: "mock/fb" });
		const state = new SessionState();
		const env = adjudicateEnv({ fallback: { model: { id: "fb-model" }, thinking: "off" } });
		env.adjudicationBudgetMs = SHORT_BUDGET_MS;
		let calls = 0;
		env.complete = (async (_m: any, _req: any, opts: any) => {
			calls++;
			if (calls === 1) return hang(opts); // the first layer never answers
			return { content: [{ type: "text", text: "<verdict>allow</verdict> fb says fine" }], stopReason: "stop" };
		}) as any;
		const v = await adjudicate(state, { toolName: "bash", input: { command: "cargo build" } }, env);
		expect(v).toMatchObject({ verdict: "allow", reason: "fb says fine" });
		expect(calls).toBe(2); // the first attempt timed out; the fallback answered
	});

	test("the per-attempt budget keeps the full cap with no fallback and reserves only when one is configured", () => {
		expect(budgetedTimeoutMs(25_000, 27_000, 0)).toBe(25_000); // no fallback: attempt 1 keeps its 25 s
		expect(budgetedTimeoutMs(25_000, 27_000, 15_000)).toBe(12_000); // a configured fallback is reserved for
		expect(budgetedTimeoutMs(15_000, 5_000, 0)).toBe(5_000); // the last step may use what is left
		expect(budgetedTimeoutMs(15_000, -100, 0)).toBe(1); // starved: still a token window to fail in
		expect(budgetedTimeoutMs(25_000, Number.NaN, 0)).toBe(25_000); // no deadline: the cap, not NaN
	});
});
