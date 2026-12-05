/** The subagent gate (omp `ctx.agent.kind` = sub): asks routed to the root UI, the second model and the host budget. */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { HOST_BUDGET_MARGIN_MS, MIN_SUBAGENT_DIALOG_MS } from "../extensions/pi-verdict/subagent.ts";
import { withBridge } from "./helpers/bridge.ts";
import type { FakeClock } from "./helpers/fake-clock.ts";
import { clearAudit, type Harness, readAudit, session, toolCall, useTestAgentDir } from "./helpers/harness.ts";

const TMP_AGENT = useTestAgentDir();

describe("subagent gate (omp ctx.agent.kind = sub)", () => {
	const SENS = path.join(TMP_AGENT, "sensitive-sg");
	fs.mkdirSync(SENS, { recursive: true });
	const ASK = { text: "<verdict>ask</verdict> not sure" };
	const ALLOW = { text: "<verdict>allow</verdict> fine" };
	const DENY = { text: "<verdict>deny</verdict> unsafe" };
	const JEV_ALLOW_49 = "<verdict>allow</verdict> jev: allow 66% (confidence 49%; ask 33%, deny 1%)";
	const JEV_DENY_29 = "<verdict>deny</verdict> jev: deny 64% (confidence 29%; allow 36%)";
	const LABEL = "[subagent Scout1 (scout)]";

	/** Yield microtasks until `cond` holds (bounded) — no wall-clock waiting */
	const flush = async (cond: () => boolean): Promise<void> => {
		for (let i = 0; i < 200 && !cond(); i++) await Promise.resolve();
	};

	/** Yields to the event loop until `cond` holds, then asserts it did: a stuck ask fails here, not at the test timeout. */
	const until = async (cond: () => boolean): Promise<void> => {
		for (let i = 0; i < 1_000 && !cond(); i++) await Bun.sleep(0);
		expect(cond()).toBe(true);
	};

	/** Runs a subagent call until its ask is open on the root UI, then lets the ask window of `windowMs` run out on
	 *  the injected clock, so no test waits on a real timer. */
	const runPastWindow = async <T>(root: Harness, clock: FakeClock, windowMs: number, start: () => Promise<T>): Promise<T> => {
		const opened = root.confirms + 1;
		const pending = start();
		await until(() => root.confirms >= opened);
		clock.advance(windowMs);
		return pending;
	};

	/** Root confirm that never answers: resolves only when the dialog's signal aborts */
	const hangUntilAbort = (root: Harness): void => {
		root.ctx.ui.confirm = (_t: string, m: string, o?: { signal?: AbortSignal }) => {
			root.confirms++;
			root.confirmMsgs.push(m);
			const { promise, resolve } = Promise.withResolvers<boolean>();
			o?.signal?.addEventListener("abort", () => resolve(false), { once: true });
			return promise;
		};
	};

	test("normal: a classifier ask prompts the root UI, not the subagent's; the answer decides", async () => {
		await withBridge({}, async (root, sub) => {
			sub.responses = [ASK];
			const ok = await toolCall(sub, "bash", { command: "cargo build" });
			expect(ok).toBeUndefined();
			expect(root.confirms).toBe(1);
			expect(sub.confirms).toBe(0);
			expect(root.confirmMsgs[0]).toContain("cargo build");
			root.confirmAnswer = false;
			const no = await toolCall(sub, "bash", { command: "cargo build" });
			expect(no?.block).toBe(true);
			expect(String(no.reason)).toContain("user-declined");
		});
	});

	test("normal: notifications land on the root UI with the subagent label", async () => {
		await withBridge({}, async (root, sub) => {
			sub.responses = [DENY];
			const r = await toolCall(sub, "bash", { command: "cargo build" });
			expect(r?.block).toBe(true);
			expect(root.notifies.some(([m]) => m.includes(`🛡️ ${LABEL} Auto Mode blocked`))).toBe(true);
			expect(sub.notifies.length).toBe(0);
		});
	});

	test("normal: unanswered past subagentAskTimeoutMs → second model decides; only an explicit allow permits", async () => {
		await withBridge({ subagentAskTimeoutMs: 30, classifierFallbackModel: "mock/fb" }, async (root, sub, clock) => {
			hangUntilAbort(root);
			sub.responses = [ASK, ALLOW];
			expect(await runPastWindow(root, clock, 30, () => toolCall(sub, "bash", { command: "cargo build" }))).toBeUndefined();
			expect(sub.calls.length).toBe(2);
			sub.calls.length = 0;
			sub.responses = [ASK, DENY];
			const r = await runPastWindow(root, clock, 30, () => toolCall(sub, "bash", { command: "cargo build" }));
			expect(r?.block).toBe(true);
			expect(String(r.reason)).toContain("subagent-auto");
			expect(String(r.reason)).toContain("second model did not approve");
		});
	});

	test("normal: the default clock closes the ask window by itself", async () => {
		// No injected clock: this pins the production wiring (`SYSTEM_CLOCK` through `createRuntime`), with a real 30 ms window.
		await withBridge(
			{ subagentAskTimeoutMs: 30, classifierFallbackModel: "mock/fb" },
			async (root, sub) => {
				hangUntilAbort(root);
				sub.responses = [ASK, ALLOW];
				expect(await toolCall(sub, "bash", { command: "cargo build" })).toBeUndefined();
				expect(root.confirms).toBe(1);
				expect(sub.calls.length).toBe(2); // the first layer asked, then the second model allowed after the window
			},
			{ realClock: true },
		);
	});

	test("normal: a cancelled subagent run closes the root dialog, blocks, and never consults the second model", async () => {
		await withBridge({ subagentAskTimeoutMs: 60_000, classifierFallbackModel: "mock/fb" }, async (root, sub) => {
			hangUntilAbort(root);
			const ctrl = new AbortController();
			sub.ctx.signal = ctrl.signal;
			sub.responses = [ASK, ALLOW];
			const pending = toolCall(sub, "bash", { command: "cargo build" });
			await flush(() => root.confirms > 0);
			ctrl.abort();
			const r = await pending;
			expect(r?.block).toBe(true);
			expect(String(r.reason)).toContain("subagent-cancelled");
			expect(sub.calls.length).toBe(1);
		});
	});

	test("auto: never prompts; the second model decides; no second model configured → deny", async () => {
		await withBridge({ subagentGate: "auto", classifierFallbackModel: "mock/fb" }, async (root, sub) => {
			sub.responses = [ASK, ALLOW];
			expect(await toolCall(sub, "bash", { command: "cargo build" })).toBeUndefined();
			sub.responses = [ASK, DENY];
			sub.calls.length = 0;
			const r = await toolCall(sub, "bash", { command: "cargo build" });
			expect(r?.block).toBe(true);
			expect(root.confirms).toBe(0);
		});
		await withBridge({ subagentGate: "auto" }, async (root, sub) => {
			sub.responses = [ASK];
			const r = await toolCall(sub, "bash", { command: "cargo build" });
			expect(r?.block).toBe(true);
			expect(String(r.reason)).toContain("no second model configured");
			expect(root.confirms).toBe(0);
		});
	});

	test("asks that did not come from the classifier never auto-allow (protected path, .omp, autoDeny:false)", async () => {
		await withBridge(
			{ subagentGate: "auto", denyPaths: [SENS], gateOmpDir: true, classifierFallbackModel: "mock/fb" },
			async (root, sub) => {
				sub.responses = [ALLOW];
				const r = await toolCall(sub, "read", { path: path.join(SENS, "secret.md") });
				expect(r?.block).toBe(true);
				expect(sub.calls.length).toBe(0);
				expect(root.notifies.map(([m]) => m).join("\n")).not.toContain(path.basename(SENS));
				expect(String(r.reason)).not.toContain(path.basename(SENS));
				const omp = await toolCall(sub, "read", { path: "/proj/.omp/x" });
				expect(omp?.block).toBe(true);
				expect(sub.calls.length).toBe(0);
			},
		);
		await withBridge({ subagentGate: "auto", autoDeny: false, classifierFallbackModel: "mock/fb" }, async (_root, sub) => {
			sub.responses = [DENY, ALLOW];
			const r = await toolCall(sub, "bash", { command: "cargo build" });
			expect(r?.block).toBe(true);
			expect(sub.calls.length).toBe(1); // the second model was never asked
		});
	});

	test("ADR-0004 carve-out holds for subagents: a demoted first-layer deny is never auto-allowed", async () => {
		const cfg = { subagentGate: "auto", classifierMinConfidence: 50, classifierFallbackModel: "mock/fb" };
		await withBridge(cfg, async (_root, sub) => {
			sub.responses = [{ text: JEV_DENY_29 }, ALLOW];
			const r = await toolCall(sub, "bash", { command: "cargo build" });
			expect(r?.block).toBe(true);
		});
		// control: a demoted allow with a second-model allow passes
		await withBridge(cfg, async (_root, sub) => {
			sub.responses = [{ text: JEV_ALLOW_49 }, ALLOW];
			expect(await toolCall(sub, "bash", { command: "cargo build" })).toBeUndefined();
		});
	});

	test("ADR-0004 carve-out holds for subagents: a demoted first-layer ask is never auto-allowed", async () => {
		const jevAsk40 = { text: "<verdict>ask</verdict> jev: ask 60% (confidence 40%; allow 30%, deny 10%)" };
		const cfg = { classifierMinConfidence: 50, classifierFallbackModel: "mock/fb" };
		for (const gate of ["auto", "normal"] as const) {
			// "normal" with no root UI resolves without a human, like "auto"
			await withBridge(
				{ ...cfg, subagentGate: gate },
				async (_root, sub) => {
					sub.responses = [jevAsk40, ALLOW];
					const r = await toolCall(sub, "bash", { command: "cargo build" });
					expect(r?.block).toBe(true);
					expect(String(r.reason)).toContain("second opinion allows");
					expect(sub.calls.length).toBe(2);
				},
				{ rootHasUI: gate === "auto" },
			);
		}
	});

	test("shadow mode keeps the second model advisory for subagents: it is consulted and recorded, never decisive", async () => {
		clearAudit();
		try {
			await withBridge(
				{ audit: true, subagentGate: "auto", classifierFallbackMode: "shadow", classifierFallbackModel: "mock/fb" },
				async (root, sub) => {
					sub.responses = [ASK, ALLOW];
					const r = await toolCall(sub, "bash", { command: "cargo build" });
					expect(r?.block).toBe(true);
					expect(String(r.reason)).toContain("shadow");
					expect(sub.calls.length).toBe(2); // the second model still ran
					expect(root.confirms).toBe(0);
					const rec = readAudit().at(-1);
					expect(rec.fallback).toMatchObject({ mode: "shadow", triggeredBy: "subagent-ask", verdict: "allow", effective: "deny" });
				},
			);
			// the same setup under enforce is unchanged: an explicit second-model allow permits
			await withBridge(
				{ subagentGate: "auto", classifierFallbackMode: "enforce", classifierFallbackModel: "mock/fb" },
				async (_root, sub) => {
					sub.responses = [ASK, ALLOW];
					expect(await toolCall(sub, "bash", { command: "cargo build" })).toBeUndefined();
				},
			);
		} finally {
			clearAudit();
		}
	});

	test("auto: a call naming a protected path through a braced home variable is held without any model call", async () => {
		await withBridge({ subagentGate: "auto", classifierFallbackModel: "mock/fb", denyPaths: ["~/.ssh/"] }, async (_root, sub) => {
			sub.responses = [ASK, ALLOW];
			// A braced ${HOME} spelling reaches the denyPaths ask like $HOME; the gate holds the call
			// itself and no model, classifier or second, receives the action.
			const r = await toolCall(sub, "bash", { command: `ls \${HOME}/.ssh/id_rsa` });
			expect(r?.block).toBe(true);
			expect(sub.calls.length).toBe(0);
			expect(r?.reason).toContain("user-declared protected path");
			expect(r?.reason).not.toContain("/.ssh/");
		});
	});

	test("auto: the second model sees the whole action, not the 1000-character notification form", async () => {
		await withBridge({ subagentGate: "auto", classifierFallbackModel: "mock/fb" }, async (_root, sub) => {
			sub.responses = [ASK, ALLOW];
			const command = `cargo build -- ${"a".repeat(1200)} MIDDLE-PAYLOAD ${"b".repeat(1200)}`;
			expect(await toolCall(sub, "bash", { command })).toBeUndefined();
			expect(sub.calls.length).toBe(2);
			const prompt = String(sub.calls[1]?.messages?.[0]?.content ?? "");
			expect(prompt).toContain("MIDDLE-PAYLOAD");
			expect(prompt).not.toContain("[truncated]");
		});
	});

	test("off: the gate is inert in subagents (the root stays gated)", async () => {
		await withBridge({ subagentGate: "off" }, async (root, sub) => {
			expect(await toolCall(sub, "bash", { command: "rm " + "-rf /opt/x" })).toBeUndefined();
			expect(sub.calls.length).toBe(0);
			const r = await toolCall(root, "bash", { command: "rm " + "-rf /opt/x" });
			expect(r?.block).toBe(true);
		});
	});

	test("default is normal: a fresh config adjudicates subagent calls", async () => {
		await withBridge({ subagentGate: undefined }, async (root, sub) => {
			const r = await toolCall(sub, "bash", { command: "rm " + "-rf /opt/x" });
			expect(r?.block).toBe(true);
			expect(String(r?.reason)).toContain("recursive delete");
			expect(sub.calls.length).toBe(0); // the rule layer, not the classifier
			expect(root.confirms).toBe(0);
		});
	});

	test("no root UI: normal degrades to the second-model path with no prompt", async () => {
		await withBridge(
			{ classifierFallbackModel: "mock/fb" },
			async (root, sub) => {
				sub.responses = [ASK, ALLOW];
				expect(await toolCall(sub, "bash", { command: "cargo build" })).toBeUndefined();
				expect(sub.calls.length).toBe(2);
				expect(root.confirms).toBe(0);
			},
			{ rootHasUI: false },
		);
	});

	test("root dialogs are serialized: concurrent subagent asks never overlap", async () => {
		await withBridge({}, async (root, sub) => {
			let inFlight = 0;
			let maxInFlight = 0;
			const gates: Array<() => void> = [];
			root.ctx.ui.confirm = async () => {
				inFlight++;
				maxInFlight = Math.max(maxInFlight, inFlight);
				const { promise, resolve } = Promise.withResolvers<void>();
				gates.push(resolve);
				await promise;
				inFlight--;
				return true;
			};
			sub.responses = [ASK];
			const both = Promise.all([toolCall(sub, "bash", { command: "cargo build" }), toolCall(sub, "bash", { command: "cargo test" })]);
			await flush(() => gates.length >= 1);
			await flush(() => gates.length >= 2); // gives the second ask every chance to (wrongly) start
			expect(gates.length).toBe(1);
			gates[0]();
			await flush(() => gates.length >= 2);
			gates[1]();
			expect(await both).toEqual([undefined, undefined]);
			expect(maxInFlight).toBe(1);
		});
	});

	test("audit records who resolved the ask: timeout (second model) vs human", async () => {
		clearAudit();
		try {
			await withBridge({ audit: true, subagentAskTimeoutMs: 30, classifierFallbackModel: "mock/fb" }, async (root, sub, clock) => {
				hangUntilAbort(root);
				sub.responses = [ASK, ALLOW];
				await runPastWindow(root, clock, 30, () => toolCall(sub, "bash", { command: "cargo build" }));
				const rec = readAudit().at(-1);
				expect(rec.subagent).toEqual({ id: "Scout1", name: "scout", resolution: "timeout" });
				expect(rec.fallback).toMatchObject({ triggeredBy: "subagent-ask", verdict: "allow", effective: "allow" });
				expect(rec.userAnswer).toBeUndefined();
			});
			clearAudit();
			await withBridge({ audit: true }, async (_root, sub) => {
				sub.responses = [ASK];
				await toolCall(sub, "bash", { command: "cargo build" });
				const rec = readAudit().at(-1);
				expect(rec.subagent).toEqual({ id: "Scout1", name: "scout", resolution: "human" });
				expect(rec.userAnswer).toBe("allowed");
			});
		} finally {
			clearAudit();
		}
	});

	describe("omp's per-handler budget (extensionHandlers.toolCallTimeoutMs)", () => {
		// The budget is injected; the dialog's deadline is the budget less HOST_BUDGET_MARGIN_MS, so DIALOG_BUDGET
		// gives a 2.5 s window, which the injected clock runs out by hand, and SHORT_BUDGET leaves a window too
		// short for a dialog.
		const DIALOG_BUDGET = { ms: HOST_BUDGET_MARGIN_MS + MIN_SUBAGENT_DIALOG_MS + 500, configured: false };
		const SHORT_BUDGET = { ms: HOST_BUDGET_MARGIN_MS + 500, configured: false };
		const DIALOG_WINDOW_MS = DIALOG_BUDGET.ms - HOST_BUDGET_MARGIN_MS;
		const EXPIRED = "subagent ask expired before omp's handler timeout";

		/** Root confirm that never settles on its own: it closes only through the dialog's abort. */
		const neverAnswered = (root: Harness, titles: string[]): void => {
			root.ctx.ui.confirm = (title: string, _m: string, o?: { signal?: AbortSignal }) => {
				root.confirms++;
				titles.push(title);
				const { promise, resolve } = Promise.withResolvers<boolean>();
				o?.signal?.addEventListener("abort", () => resolve(false), { once: true });
				return promise;
			};
		};

		test("a subagent ask on the root UI closes before the host budget ends and pi-verdict blocks the call", async () => {
			clearAudit();
			try {
				await withBridge(
					{ audit: true, subagentAskTimeoutMs: 60_000, denyPaths: [SENS] },
					async (root, sub, clock) => {
						const titles: string[] = [];
						neverAnswered(root, titles);
						const r = await runPastWindow(root, clock, DIALOG_WINDOW_MS, () => toolCall(sub, "read", { path: path.join(SENS, "x.md") }));
						expect(titles).toHaveLength(1);
						expect(titles[0]).toContain("(answer within 3 s)");
						expect(r?.block).toBe(true);
						expect(String(r.reason)).toContain("subagent-expired");
						expect(String(r.reason)).toContain("extensionHandlers.toolCallTimeoutMs");
						expect(String(r.reason)).not.toContain(path.basename(SENS));
						expect(readAudit().at(-1).subagent).toEqual({ id: "Scout1", name: "scout", resolution: "timeout" });
						const notices = root.notifies.map(([m]) => m);
						const expiry = notices.find((m) => m.includes(EXPIRED));
						expect(expiry).toContain(LABEL);
						expect(expiry).toContain("at least 120000");
						expect(notices.join("\n")).not.toContain(path.basename(SENS));
					},
					{ hostBudget: DIALOG_BUDGET },
				);
			} finally {
				clearAudit();
			}
		});

		test("a host-limited expiry of a classifier ask denies without consulting the second model", async () => {
			await withBridge(
				{ subagentAskTimeoutMs: 60_000, classifierFallbackModel: "mock/fb" },
				async (root, sub, clock) => {
					hangUntilAbort(root);
					sub.responses = [ASK, ALLOW];
					const r = await runPastWindow(root, clock, DIALOG_WINDOW_MS, () => toolCall(sub, "bash", { command: "cargo build" }));
					expect(root.confirms).toBe(1);
					expect(r?.block).toBe(true);
					expect(String(r.reason)).toContain("subagent-expired");
					expect(String(r.reason)).toContain("extensionHandlers.toolCallTimeoutMs (" + DIALOG_BUDGET.ms + " ms, default)");
					expect(sub.calls.length).toBe(1); // the first-layer classifier only
				},
				{ hostBudget: DIALOG_BUDGET },
			);
		});

		test("a window too short for a dialog skips it and denies at once, without the second model", async () => {
			clearAudit();
			try {
				await withBridge(
					{ audit: true, subagentAskTimeoutMs: 60_000, classifierFallbackModel: "mock/fb" },
					async (root, sub) => {
						const titles: string[] = [];
						neverAnswered(root, titles);
						sub.responses = [ASK, ALLOW];
						const r = await toolCall(sub, "bash", { command: "cargo build" });
						expect(titles).toHaveLength(0);
						expect(root.confirms).toBe(0);
						expect(r?.block).toBe(true);
						expect(String(r.reason)).toContain("subagent-expired");
						expect(sub.calls.length).toBe(1);
						expect(readAudit().at(-1).subagent).toEqual({ id: "Scout1", name: "scout", resolution: "timeout" });
						expect(root.notifies.some(([m]) => m.includes(EXPIRED))).toBe(true);
					},
					{ hostBudget: SHORT_BUDGET },
				);
			} finally {
				clearAudit();
			}
		});

		test("a subagent ask queued behind an open root dialog expires on time and never opens a dialog afterwards", async () => {
			clearAudit();
			try {
				await withBridge(
					{ audit: true, subagentAskTimeoutMs: 60_000, denyPaths: [SENS] },
					async (root, sub, clock) => {
						let releaseRoot: (() => void) | undefined;
						root.ctx.ui.confirm = (_t: string, _m: string, o?: { signal?: AbortSignal }) => {
							root.confirms++;
							const { promise, resolve } = Promise.withResolvers<boolean>();
							if (root.confirms === 1) releaseRoot = () => resolve(true);
							o?.signal?.addEventListener("abort", () => resolve(false), { once: true });
							return promise;
						};
						const rootCall = toolCall(root, "read", { path: path.join(SENS, "root.md") });
						await flush(() => releaseRoot !== undefined);
						const subCall = toolCall(sub, "read", { path: path.join(SENS, "x.md") });
						await until(() => clock.pending() === 1); // the ask is queued behind the root dialog with its window armed
						clock.advance(DIALOG_WINDOW_MS);
						const r = await subCall;
						expect(r?.block).toBe(true); // returned while the root dialog is still open
						expect(String(r.reason)).toContain("subagent-expired");
						expect(readAudit().at(-1).subagent).toEqual({ id: "Scout1", name: "scout", resolution: "timeout" });
						releaseRoot?.();
						expect(await rootCall).toBeUndefined();
						await flush(() => false); // give the queued subagent function its turn
						expect(root.confirms).toBe(1);
					},
					{ hostBudget: DIALOG_BUDGET },
				);
			} finally {
				clearAudit();
			}
		});

		test("a queued subagent dialog shows the time left when it opens, not when it was queued", async () => {
			await withBridge(
				{ subagentAskTimeoutMs: 60_000, denyPaths: [SENS] },
				async (root, sub, clock) => {
					const titles: string[] = [];
					let releaseRoot: (() => void) | undefined;
					root.ctx.ui.confirm = (title: string, _m: string, o?: { signal?: AbortSignal }) => {
						titles.push(title);
						const { promise, resolve } = Promise.withResolvers<boolean>();
						if (titles.length === 1) releaseRoot = () => resolve(true);
						o?.signal?.addEventListener("abort", () => resolve(false), { once: true });
						return promise;
					};
					root.responses = [ASK];
					const rootCall = toolCall(root, "bash", { command: "cargo build" });
					await flush(() => releaseRoot !== undefined);
					const subCall = toolCall(sub, "read", { path: path.join(SENS, "x.md") });
					await until(() => clock.pending() === 1);
					clock.advance(1_500); // the subagent ask waits in the queue behind the root dialog
					releaseRoot?.();
					expect(await rootCall).toBeUndefined();
					await until(() => titles.length === 2);
					expect(titles[1]).toContain("(answer within 3 s)"); // 4 s window less the 1.5 s queued, not the 4 s it was queued with
					clock.advance(4_000);
					await subCall;
				},
				{ hostBudget: { ms: HOST_BUDGET_MARGIN_MS + 4_000, configured: true } },
			);
		});

		test("a budget that outlasts subagentAskTimeoutMs leaves the ask deadline in charge, with no expiry notice", async () => {
			await withBridge(
				{ subagentAskTimeoutMs: 30, classifierFallbackModel: "mock/fb" },
				async (root, sub, clock) => {
					hangUntilAbort(root);
					sub.responses = [ASK, ALLOW];
					expect(await runPastWindow(root, clock, 30, () => toolCall(sub, "bash", { command: "cargo build" }))).toBeUndefined();
					expect(root.notifies.some(([m]) => m.includes(EXPIRED))).toBe(false);
				},
				{ hostBudget: { ms: 200_000, configured: true } },
			);
		});

		test("a budget below subagentAskTimeoutMs + 60000 warns once at root session start", async () => {
			const warnings = (h: Harness): string[] => h.notifies.filter(([m]) => m.includes("subagent asks will expire early")).map(([m]) => m);
			await withBridge(
				{ subagentAskTimeoutMs: 60_000 },
				async (root, sub) => {
					expect(warnings(root)).toHaveLength(1);
					expect(warnings(root)[0]).toMatch(/^🛡️ /u);
					expect(warnings(root)[0]).toContain("30000 ms, default");
					expect(warnings(root)[0]).toContain("at least 120000");
					sub.responses = [ASK];
					await toolCall(sub, "bash", { command: "cargo build" });
					expect(warnings(root)).toHaveLength(1);
					expect(warnings(sub)).toHaveLength(0);
				},
				{ hostBudget: { ms: 30_000, configured: false } },
			);
			for (const hostBudget of [{ ms: 120_000, configured: true }, null]) {
				await withBridge({ subagentAskTimeoutMs: 60_000 }, async (root) => expect(warnings(root)).toHaveLength(0), { hostBudget });
			}
			await withBridge({ subagentGate: "auto" }, async (root) => expect(warnings(root)).toHaveLength(0), {
				hostBudget: { ms: 30_000, configured: false },
			});
		});

		test("a root-session ask is not bounded by the host budget (omp pauses it for the handler's own dialog)", async () => {
			const h = session({}, { hostBudget: SHORT_BUDGET });
			const signals: Array<AbortSignal | undefined> = [];
			h.ctx.ui.confirm = async (_t: string, _m: string, o?: { signal?: AbortSignal }) => {
				signals.push(o?.signal);
				return true;
			};
			h.responses = [ASK];
			expect(await toolCall(h, "bash", { command: "cargo build" })).toBeUndefined();
			expect(signals).toEqual([undefined]);
			expect(h.notifies.some(([m]) => m.includes(EXPIRED))).toBe(false);
		});
	});

	test("invalid subagentGate / subagentAskTimeoutMs warn and fall back to the defaults", async () => {
		const h = session({ subagentGate: "x", subagentAskTimeoutMs: 0 });
		await h.handlers["session_start"]({}, h.ctx);
		const warning = h.notifies
			.filter(([m, l]) => l === "warning" && m.includes("skipped"))
			.map(([m]) => m)
			.join(" ");
		expect(warning).toContain("subagentGate");
		expect(warning).toContain("subagentAskTimeoutMs");
		await h.handlers["session_shutdown"]({}, h.ctx);
		// an invalid mode falls back to the default (normal): the subagent is gated
		await withBridge({ subagentGate: "x", subagentAskTimeoutMs: 0 }, async (root, sub) => {
			const r = await toolCall(sub, "bash", { command: "rm " + "-rf /opt/x" });
			expect(r?.block).toBe(true);
			expect(root.confirms).toBe(0);
		});
	});
});
