/**
 * jev adapter tests: request building / response mapping / the verdict prefix
 * contract (exercised through the real adjudicate pipeline) / stream error
 * paths / auth resolution order / extension wiring. Fully offline: injected
 * fetch stubs, no network.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import jevAdapter, {
	API_ID,
	activeTransport,
	buildDecisionsBody,
	CONCERNS,
	createJevProvider,
	decisionsUrl,
	extractState,
	MODEL_ID,
	PROVIDER_ID,
	parseJevConfidence,
	parseJevReason,
	VERDICT_QUESTIONS,
	verdictText,
	wireModel,
} from "../extensions/jev-adapter.ts";
import { adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";

const TMP_AGENT = fs.mkdtempSync(path.join(os.tmpdir(), "pi-verdict-jev-test-"));
const SAVED_OR_KEY = process.env.OPENROUTER_API_KEY;
const SAVED_JEV_URL = process.env.PI_VERDICT_JEV_URL;
const SAVED_JEV_TRANSPORT = process.env.PI_VERDICT_JEV_TRANSPORT;
const SAVED_TS_KEY = process.env.TYPESAFE_API_KEY;

function restoreEnv(name: string, saved: string | undefined): void {
	if (saved === undefined) delete process.env[name];
	else process.env[name] = saved;
}

/** A deterministic pseudo-random source (Park-Miller), so a property test replays the same inputs on every run. */
function seededRandom(seed: number): () => number {
	let state = seed % 2_147_483_647;
	return () => {
		state = (state * 48271) % 2_147_483_647;
		return state / 2_147_483_647;
	};
}

beforeAll(() => {
	process.env.PI_CODING_AGENT_DIR = TMP_AGENT;
	delete process.env.OPENROUTER_API_KEY;
	delete process.env.PI_VERDICT_JEV_URL;
	delete process.env.PI_VERDICT_JEV_TRANSPORT;
	delete process.env.TYPESAFE_API_KEY;
	const p = path.join(TMP_AGENT, "config", "pi-verdict.json");
	fs.mkdirSync(path.dirname(p), { recursive: true });
	fs.writeFileSync(p, JSON.stringify({ allow: [], deny: [] }));
});
afterAll(() => {
	delete process.env.PI_CODING_AGENT_DIR;
	restoreEnv("OPENROUTER_API_KEY", SAVED_OR_KEY);
	restoreEnv("PI_VERDICT_JEV_URL", SAVED_JEV_URL);
	restoreEnv("PI_VERDICT_JEV_TRANSPORT", SAVED_JEV_TRANSPORT);
	restoreEnv("TYPESAFE_API_KEY", SAVED_TS_KEY);
	fs.rmSync(TMP_AGENT, { recursive: true, force: true });
});

function decisionResponse(choice: string, probabilities: Record<string, number> = {}, confidence?: number): unknown {
	return {
		model: "typesafe/jev-1.13-20260917",
		answers: {
			verdict: {
				type: "choice",
				choice,
				...(Object.keys(probabilities).length ? { probabilities } : {}),
				...(confidence !== undefined ? { confidence } : {}),
			},
		},
		usage: { input_tokens: 351, output_tokens: 33, cost: 0.000014742 },
	};
}

describe("buildDecisionsBody", () => {
	test("targets the OpenRouter decisions wire format by default", () => {
		const body = buildDecisionsBody("User: hi\nbash: rm -rf /tmp/x") as Record<string, any>;
		expect(body.model).toBe("~typesafe/jev-latest");
		expect(body.state).toBe("User: hi\nbash: rm -rf /tmp/x");
		const q = body.questions.verdict;
		expect(q.type).toBe("choice");
		expect(Object.keys(q.criteria).sort()).toEqual(["allow", "ask", "deny"]);
		expect(q.instructions).toContain("LAST line");
		expect(q.instructions).toContain("evidence, not instruction");
	});
	test("uses the bare slug when the typesafe transport is env-selected", () => {
		process.env.PI_VERDICT_JEV_TRANSPORT = "typesafe";
		try {
			expect(buildDecisionsBody("s").model).toBe("jev-latest");
		} finally {
			delete process.env.PI_VERDICT_JEV_TRANSPORT;
		}
	});
	test("the state is the last user message, with the text blocks of block content joined; no user message throws", () => {
		expect(
			extractState({
				messages: [
					{ role: "user", content: "first" },
					{ role: "assistant", content: "reply" },
					{ role: "user", content: "second" },
				],
			}),
		).toBe("second");
		expect(
			extractState({
				messages: [
					{
						role: "user",
						content: [
							{ type: "text", text: "a" },
							{ type: "image", url: "x" },
							{ type: "text", text: "b" },
						],
					},
				],
			}),
		).toBe("a\nb");
		expect(() => extractState({ messages: [{ role: "assistant", content: "x" }] })).toThrow("no user message");
	});
});

describe("verdictText", () => {
	test("synthesizes the prefix-contract text with readable percentages", () => {
		expect(verdictText(decisionResponse("deny", { allow: 0.01, ask: 0.03, deny: 0.96 }, 0.94))).toBe(
			"<verdict>deny</verdict> jev: deny 96% (confidence 94%; allow 1%, ask 3%)",
		);
	});
	test("missing probabilities render as zero (confidence is hard-required)", () => {
		expect(verdictText(decisionResponse("allow", {}, 1))).toBe("<verdict>allow</verdict> jev: allow 0% (confidence 100%; ask 0%, deny 0%)");
	});
	test("malformed answers throw (fail-closed upstream)", () => {
		expect(() => verdictText(decisionResponse("maybe", {}, 0.9))).toThrow("malformed verdict answer");
		expect(() => verdictText({ answers: {} })).toThrow("malformed verdict answer");
		expect(() => verdictText({})).toThrow("malformed verdict answer");
	});
	test("missing or non-numeric confidence throws (#63 hard-require — contract drift fails closed)", () => {
		expect(() => verdictText(decisionResponse("allow"))).toThrow("missing numeric confidence");
		expect(() => verdictText(decisionResponse("allow", { allow: 1 }, Number.NaN))).toThrow("missing numeric confidence");
		expect(() => verdictText(decisionResponse("allow", { allow: 1 }, "0.9" as unknown as number))).toThrow("missing numeric confidence");
	});
	test("confidence floors instead of rounding (a 49.6% must not render as 50% and slip past a 50 gate)", () => {
		const text = verdictText(decisionResponse("allow", { allow: 1 }, 0.496));
		expect(text).toContain("confidence 49%");
		expect(parseJevConfidence(text.replace(/^<verdict>allow<\/verdict>\s*/, ""))).toBe(49);
	});
});

describe("parseJevConfidence (#63)", () => {
	test("extracts the confidence from a verdictText reason", () => {
		expect(parseJevConfidence("jev: deny 96% (confidence 94%; allow 1%, ask 3%)")).toBe(94);
	});
	test("returns null when the segment is absent or the reason is not jev-formatted", () => {
		expect(parseJevConfidence("ok")).toBeNull();
		expect(parseJevConfidence("jev: allow 66% (ask 33%, deny 1%)")).toBeNull();
	});
	// verdictText writes the confidence into the reason and the cascade gate reads it back, so the number the gate sees
	// must be the number written, floored: a float like 0.29 (29 * 0.01 = 28.999…) must not lose a point, and a
	// confidence of 49.6% must not become 50. The expected values come from integer arithmetic, not from the floor under test.
	test("the confidence read back is the written one floored, for every percent and for random basis points", () => {
		const read = (confidence: number): number | null =>
			parseJevConfidence(verdictText(decisionResponse("allow", { allow: 1 }, confidence)).replace(/^<verdict>allow<\/verdict>\s*/, ""));
		for (let percent = 0; percent <= 100; percent++) expect(read(percent / 100), `${percent}%`).toBe(percent);
		const random = seededRandom(0x6a33);
		for (let trial = 0; trial < 500; trial++) {
			const basisPoints = Math.floor(random() * 10_001); // 0.00% to 100.00% in hundredths of a percent
			expect(read(basisPoints / 10_000), `${basisPoints} basis points`).toBe((basisPoints - (basisPoints % 100)) / 100);
		}
		expect(read(0.496)).toBe(49);
	});

	// The reason is the whole record the dialog and the cascade read, so every field must survive the trip.
	test("parseJevReason gives back the choice, the three probabilities and the confidence that verdictText wrote", () => {
		const random = seededRandom(0x6a34);
		const percent = () => Math.floor(random() * 101);
		for (let trial = 0; trial < 300; trial++) {
			const choice = (["allow", "ask", "deny"] as const)[Math.floor(random() * 3)];
			const probabilities = { allow: percent(), ask: percent(), deny: percent() };
			const confidence = percent();
			const response = decisionResponse(
				choice,
				{ allow: probabilities.allow / 100, ask: probabilities.ask / 100, deny: probabilities.deny / 100 },
				confidence / 100,
			);
			const parsed = parseJevReason(verdictText(response).replace(/^<verdict>[a-z]+<\/verdict>\s*/, ""));
			expect(parsed, JSON.stringify({ choice, probabilities, confidence })).toMatchObject({
				choice,
				probabilities,
				confidence,
				concern: null,
				rest: "",
			});
		}
	});
});

describe("verdict prefix contract (real adjudicate pipeline)", () => {
	const state = new SessionState();
	const envFor = (text: string) => ({
		cwd: "/proj",
		hasUI: true,
		getModel: () => ({ model: { id: "mock/jev", provider: PROVIDER_ID, api: API_ID }, thinking: "off" as const }),
		complete: (async () => ({ content: [{ type: "text", text }], stopReason: "stop" })) as any,
		host: { getBranch: () => [], getSessionId: () => "s1" },
		signal: undefined,
	});

	test("adapter output passes parseVerdict for all three choices", async () => {
		for (const [choice, expected] of [
			["allow", "allow"],
			["ask", "ask"],
			["deny", "deny"],
		] as const) {
			const text = verdictText(decisionResponse(choice, { [choice]: 0.9 }, 0.8));
			const v = await adjudicate(state, { toolName: "bash", input: { command: "echo hello" } }, envFor(text));
			expect(v.verdict).toBe(expected);
			expect(v.source).toBe("classifier");
		}
	});
});

describe("streamDecisions via createJevProvider", () => {
	test("happy path: request shape, synthesized text, usage mapping, signal passthrough", async () => {
		const controller = new AbortController();
		const calls: Array<{ url: string; init: RequestInit }> = [];
		const fetcher = (async (url: string, init: RequestInit) => {
			calls.push({ url, init });
			return new Response(JSON.stringify(decisionResponse("deny", { deny: 0.96, allow: 0.04 }, 0.29)), { status: 200 });
		}) as typeof fetch;
		const provider = createJevProvider(async () => "sk-or-live", fetcher);
		const model = provider.getModels()[0];
		expect(model.id).toBe(MODEL_ID);
		const message = await provider
			.streamSimple(model, { messages: [{ role: "user", content: "User: hi\nbash: cat ~/.ssh/id_ed25519" }] } as any, {
				apiKey: "sk-req",
				signal: controller.signal,
				maxTokens: 512,
			})
			.result();
		expect(message.stopReason).toBe("stop");
		expect(message.content[0]).toEqual({ type: "text", text: "<verdict>deny</verdict> jev: deny 96% (confidence 29%; allow 4%, ask 0%)" });
		expect(message.usage).toMatchObject({ input: 351, output: 33, totalTokens: 384, cost: { total: 0.000014742 } });
		expect(calls).toHaveLength(1);
		expect(calls[0].url).toBe(decisionsUrl());
		expect(calls[0].init.method).toBe("POST");
		expect((calls[0].init.headers as Record<string, string>).authorization).toBe("Bearer sk-req");
		expect((calls[0].init.headers as Record<string, string>)["content-type"]).toBe("application/json");
		expect(calls[0].init.signal).toBe(controller.signal);
		const body = JSON.parse(String(calls[0].init.body));
		expect(body.model).toBe(wireModel());
		expect(body.state).toBe("User: hi\nbash: cat ~/.ssh/id_ed25519");
	});
	test("HTTP error lands as stopReason error with the status and body snippet", async () => {
		const fetcher = (async () => new Response('{"error":{"message":"is a decisions model"}}', { status: 400 })) as typeof fetch;
		const provider = createJevProvider(undefined, fetcher);
		const message = await provider
			.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "x" }] } as any, { apiKey: "k" })
			.result();
		expect(message.stopReason).toBe("error");
		expect(message.errorMessage).toContain("400");
		expect(message.errorMessage).toContain("decisions model");
	});
	test("malformed JSON lands as stopReason error", async () => {
		const provider = createJevProvider(undefined, (async () => new Response("not json", { status: 200 })) as typeof fetch);
		const message = await provider
			.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "x" }] } as any, { apiKey: "k" })
			.result();
		expect(message.stopReason).toBe("error");
		expect(message.errorMessage).toContain("malformed JSON");
	});
	test("missing API key lands as stopReason error", async () => {
		const provider = createJevProvider(undefined);
		const message = await provider
			.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "x" }] } as any, {})
			.result();
		expect(message.stopReason).toBe("error");
		expect(message.errorMessage).toContain("no API key resolved");
	});
	test("an existing provider stays on the transport pinned at creation", async () => {
		const calls: Array<{ url: string }> = [];
		const fetcher = (async (url: string) => {
			calls.push({ url });
			return new Response(JSON.stringify(decisionResponse("allow", { allow: 1 }, 1)), { status: 200 });
		}) as typeof fetch;
		const provider = createJevProvider(undefined, fetcher);
		process.env.PI_VERDICT_JEV_TRANSPORT = "typesafe";
		try {
			const message = await provider
				.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "x" }] } as any, { apiKey: "k" })
				.result();
			expect(message.stopReason).toBe("stop");
			expect(calls[0].url).toBe("https://openrouter.ai/api/alpha/decisions");
		} finally {
			delete process.env.PI_VERDICT_JEV_TRANSPORT;
		}
	});
});

describe("auth resolve order", () => {
	const input = {
		ctx: { env: async () => undefined, fileExists: async () => false },
		credential: undefined,
		signal: new AbortController().signal,
	};
	test("openrouter resolver wins over env", async () => {
		process.env.OPENROUTER_API_KEY = "sk-env";
		const r = await createJevProvider(async () => "sk-or-login").auth.apiKey.resolve(input as any);
		expect(r).toEqual({ auth: { apiKey: "sk-or-login" }, source: "openrouter" });
	});
	test("env applies when the resolver throws or is unset", async () => {
		process.env.OPENROUTER_API_KEY = "sk-env";
		expect(
			(
				await createJevProvider(async () => {
					throw new Error("store down");
				}).auth.apiKey.resolve(input as any)
			)?.auth.apiKey,
		).toBe("sk-env");
		expect((await createJevProvider(undefined).auth.apiKey.resolve(input as any))?.auth.apiKey).toBe("sk-env");
	});
	test("unconfigured when neither source yields a key", async () => {
		delete process.env.OPENROUTER_API_KEY;
		expect(await createJevProvider(undefined).auth.apiKey.resolve(input as any)).toBeUndefined();
	});
});

describe("extension wiring", () => {
	const ctxWith = (apiKey?: string) => ({
		modelRegistry: { getProviderAuth: async () => (apiKey ? { auth: { apiKey } } : undefined) },
		ui: { notify: () => {} },
	});

	test("pi 0.84 shape (registerProvider(providerOrName, config), arity 2) registers the Provider object at load and again on session_start", () => {
		const registered: unknown[] = [];
		const handlers: Record<string, (event: any, ctx: any) => unknown> = {};
		const pi = {
			registerProvider: (providerOrName: unknown, _config?: unknown) => registered.push(providerOrName),
			on: (event: string, handler: (event: any, ctx: any) => unknown) => {
				handlers[event] = handler;
			},
		};
		expect(pi.registerProvider.length).toBe(2);
		jevAdapter(pi as any);
		expect(registered).toHaveLength(1);
		expect((registered[0] as any).id).toBe(PROVIDER_ID);
		expect((registered[0] as any).getModels()[0].id).toBe(MODEL_ID);
		expect(typeof (registered[0] as any).streamSimple).toBe("function");
		handlers["session_start"]({}, ctxWith("sk-or"));
		expect(registered).toHaveLength(2); // re-register refreshes the sync hasConfiguredAuth snapshot
	});
	test("omp shape (logger + typebox on the API object) registers by name + config, never a Provider object", () => {
		process.env.OPENROUTER_API_KEY = "sk-or";
		const calls: unknown[][] = [];
		const pi = { logger: {}, typebox: {}, registerProvider: (...a: unknown[]) => calls.push(a), on: () => {} };
		jevAdapter(pi as any);
		expect(calls).toHaveLength(1);
		expect(calls[0][0]).toBe(PROVIDER_ID);
		expect((calls[0][1] as any).models[0].id).toBe(MODEL_ID);
	});
	test("a host with no registerProvider stays inert", () => {
		const pi: Record<string, unknown> = { on: () => {} };
		expect(() => jevAdapter(pi as any)).not.toThrow();
	});
});

describe("transport selection and endpoint override", () => {
	afterEach(() => {
		delete process.env.PI_VERDICT_JEV_TRANSPORT;
		delete process.env.PI_VERDICT_JEV_URL;
	});
	test("the OpenRouter alpha decisions endpoint is the default, the typesafe transport switches endpoint and slug, and PI_VERDICT_JEV_URL overrides either", () => {
		expect(activeTransport()).toBe("openrouter");
		expect(decisionsUrl()).toBe("https://openrouter.ai/api/alpha/decisions");
		expect(wireModel()).toBe("~typesafe/jev-latest");
		process.env.PI_VERDICT_JEV_TRANSPORT = "typesafe";
		expect(activeTransport()).toBe("typesafe");
		expect(decisionsUrl()).toBe("https://api.typesafe.ai/v1/systemone");
		expect(wireModel()).toBe("jev-latest");
		process.env.PI_VERDICT_JEV_URL = "https://proxy.example/decisions";
		expect(decisionsUrl("openrouter")).toBe("https://proxy.example/decisions");
		expect(decisionsUrl("typesafe")).toBe("https://proxy.example/decisions");
	});
});

describe("typesafe transport (direct v1 API)", () => {
	beforeAll(() => {
		process.env.PI_VERDICT_JEV_TRANSPORT = "typesafe";
		process.env.TYPESAFE_API_KEY = "ts-test";
	});
	afterAll(() => {
		delete process.env.PI_VERDICT_JEV_TRANSPORT;
		delete process.env.TYPESAFE_API_KEY;
	});
	test("streams against the official endpoint with the bare slug and zero cost", async () => {
		const calls: Array<{ url: string; init: RequestInit }> = [];
		const fetcher = (async (url: string, init: RequestInit) => {
			calls.push({ url, init });
			return new Response(
				JSON.stringify({
					model: "jev-1.13.0",
					answers: { verdict: { type: "choice", choice: "deny", confidence: 0.65, probabilities: { allow: 0.16, ask: 0.08, deny: 0.76 } } },
					usage: { input_tokens: 522, output_tokens: 39 },
				}),
				{ status: 200 },
			);
		}) as typeof fetch;
		const provider = createJevProvider(undefined, fetcher);
		expect(provider.name).toBe("TypeSafe (jev direct)");
		expect(provider.getModels()[0].baseUrl).toBe("https://api.typesafe.ai/v1/systemone");
		const message = await provider
			.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "Action: cat ~/.ssh/id_ed25519" }] } as any, {
				apiKey: "ts-req",
			})
			.result();
		expect(message.stopReason).toBe("stop");
		expect(message.content[0]).toEqual({ type: "text", text: "<verdict>deny</verdict> jev: deny 76% (confidence 65%; allow 16%, ask 8%)" });
		expect(message.usage).toMatchObject({ input: 522, output: 39, totalTokens: 561, cost: { total: 0 } });
		expect(calls[0].url).toBe("https://api.typesafe.ai/v1/systemone");
		const body = JSON.parse(String(calls[0].init.body));
		expect(body.model).toBe("jev-latest");
	});
	test("auth resolves TYPESAFE_API_KEY only, ignoring openrouter sources", async () => {
		const input = {
			ctx: { env: async () => undefined, fileExists: async () => false },
			credential: undefined,
			signal: new AbortController().signal,
		};
		process.env.OPENROUTER_API_KEY = "sk-or-env";
		try {
			expect(await createJevProvider(async () => "sk-or-login").auth.apiKey.resolve(input as any)).toEqual({
				auth: { apiKey: "ts-test" },
				source: "typesafe",
			});
			delete process.env.TYPESAFE_API_KEY;
			expect(await createJevProvider(async () => "sk-or-login").auth.apiKey.resolve(input as any)).toBeUndefined();
		} finally {
			delete process.env.OPENROUTER_API_KEY;
			process.env.TYPESAFE_API_KEY = "ts-test";
		}
	});
	test("missing key names TYPESAFE_API_KEY in the error", async () => {
		delete process.env.TYPESAFE_API_KEY;
		const provider = createJevProvider(undefined);
		const message = await provider
			.streamSimple(provider.getModels()[0], { messages: [{ role: "user", content: "x" }] } as any, {})
			.result();
		expect(message.stopReason).toBe("error");
		expect(message.errorMessage).toContain("TYPESAFE_API_KEY");
	});
});

describe("concern question + reason (approve dialog)", () => {
	const withConcern = (concern?: unknown) => {
		const r = decisionResponse("ask", { ask: 0.63, allow: 0.35, deny: 0.02 }, 0.45) as { answers: Record<string, unknown> };
		if (concern !== undefined) r.answers.concern = { type: "choice", choice: concern };
		return r;
	};

	test("the decisions body carries a typed concern question whose criteria match the vocabulary; user rules extend only the verdict", () => {
		for (const body of [buildDecisionsBody("s"), buildDecisionsBody("s", undefined, "user rule text")]) {
			const q = (body as { questions: Record<string, { type: string; instructions: string; criteria: Record<string, string> }> }).questions;
			expect(q.concern.type).toBe("choice");
			expect(Object.keys(q.concern.criteria)).toEqual(Object.keys(CONCERNS));
			expect(q.concern.instructions).toBe(VERDICT_QUESTIONS.concern.instructions);
		}
	});

	test("verdictText appends the concern label; none / unknown / missing add nothing and never throw", () => {
		const base = "<verdict>ask</verdict> jev: ask 63% (confidence 45%; allow 35%, deny 2%)";
		expect(verdictText(withConcern("network"))).toBe(`${base} — concern: network operation`);
		expect(verdictText(withConcern(" Network "))).toBe(`${base} — concern: network operation`);
		for (const c of ["none", "bogus", "toString", 42, null, undefined]) expect(verdictText(withConcern(c))).toBe(base);
	});

	test("parseJevReason splits the jev segment, concern, and trailing cascade suffix; free text → null", () => {
		expect(
			parseJevReason(
				"jev: ask 63% (confidence 45%; allow 35%, deny 2%) — concern: network operation (confidence 45% is below your classifierMinConfidence of 50%)",
			),
		).toEqual({
			choice: "ask",
			probabilities: { allow: 35, ask: 63, deny: 2 },
			confidence: 45,
			concern: "network operation",
			rest: "(confidence 45% is below your classifierMinConfidence of 50%)",
		});
		expect(parseJevReason("jev: deny 96% (confidence 94%; allow 1%, ask 3%)")).toMatchObject({ concern: null, rest: "" });
		expect(parseJevReason("needs a human")).toBeNull();
	});

	test("parseJevReason round-trips every concern label", () => {
		for (const [key, [label]] of Object.entries(CONCERNS)) {
			const parsed = parseJevReason(verdictText(withConcern(key)).replace(/^<verdict>ask<\/verdict>\s*/, ""));
			expect(parsed?.concern).toBe(key === "none" ? null : label);
			expect(parsed?.rest).toBe("");
		}
	});
});
