/** The subagent ask window and the reading of omp's handler budget. */
import { describe, expect, test } from "bun:test";
import { HOST_BUDGET_MARGIN_MS, readHostHandlerBudget, subagentAskWindow } from "../extensions/pi-verdict/subagent.ts";

describe("subagent ask window (subagentAskWindow)", () => {
	const M = HOST_BUDGET_MARGIN_MS;
	const budget = (ms: number) => ({ ms, configured: true });

	test("with no host budget (pi) the ask timeout alone applies", () => {
		expect(subagentAskWindow(60_000, null, 0)).toEqual({ ms: 60_000, hostLimited: false });
		expect(subagentAskWindow(60_000, null, 10_000_000)).toEqual({ ms: 60_000, hostLimited: false });
	});

	test("a budget below the margin, or elapsed time past the budget, leaves a zero host-limited window", () => {
		expect(subagentAskWindow(60_000, budget(M - 1), 0)).toEqual({ ms: 0, hostLimited: true });
		expect(subagentAskWindow(60_000, budget(30_000), 31_000)).toEqual({ ms: 0, hostLimited: true });
		expect(subagentAskWindow(60_000, budget(30_000), 30_000 - M)).toEqual({ ms: 0, hostLimited: true });
	});

	test("host time below the ask timeout is the window, measured from the handler's start, and marks it host-limited", () => {
		expect(subagentAskWindow(60_000, budget(30_000), 0)).toEqual({ ms: 30_000 - M, hostLimited: true });
		expect(subagentAskWindow(60_000, budget(30_000), 5_000)).toEqual({ ms: 25_000 - M, hostLimited: true });
	});

	test("host time at or above the ask timeout leaves the ask timeout in charge", () => {
		expect(subagentAskWindow(60_000, budget(60_000 + M), 0)).toEqual({ ms: 60_000, hostLimited: false });
		expect(subagentAskWindow(60_000, budget(200_000), 0)).toEqual({ ms: 60_000, hostLimited: false });
		expect(subagentAskWindow(60_000, budget(60_000 + M), 1)).toEqual({ ms: 60_000 - 1, hostLimited: true });
	});
});

describe("reading omp's handler budget (readHostHandlerBudget)", () => {
	const OMP = { logger: {}, typebox: {} };
	const DEFAULT = { ms: 30_000, configured: false };
	const KEY = ["extensionHandlers", "toolCallTimeoutMs"];
	const layerWith = (v: unknown) => ({ extensionHandlers: { toolCallTimeoutMs: v } });
	const loaderOf = (manager: unknown) => async () => ({ create: () => manager });

	test("a host without logger and typebox (pi) has no budget, and the loader is never called", async () => {
		let loads = 0;
		const loader = async () => {
			loads++;
			return { create: () => ({}) };
		};
		expect(await readHostHandlerBudget({}, "/proj", loader)).toBeNull();
		expect(loads).toBe(0);
	});

	test("anything unreadable, unset or invalid gives omp's default", async () => {
		const failing = [
			async () => {
				throw new Error("no module");
			},
			async () => ({
				create: () => {
					throw new Error("no settings");
				},
			}),
			async () => ({}),
			async () => undefined,
			loaderOf(null),
			loaderOf({}),
			// rawValue reporting null or nothing is unset: omp's default, not a layer value
			...[null, undefined].map((value) => loaderOf({ rawValue: () => value, getGlobalSettings: () => layerWith(200_000) })),
		];
		for (const loader of failing) expect(await readHostHandlerBudget(OMP, "/proj", loader)).toEqual(DEFAULT);
		for (const value of [0, -5, Number.NaN, Number.POSITIVE_INFINITY, "120000", {}]) {
			expect(await readHostHandlerBudget(OMP, "/proj", loaderOf({ rawValue: () => value })), String(value)).toEqual(DEFAULT);
			expect(await readHostHandlerBudget(OMP, "/proj", loaderOf({ getGlobalSettings: () => layerWith(value) })), String(value)).toEqual(
				DEFAULT,
			);
		}
	});

	test("rawValue, the merged value omp enforces, wins; without it the project layer wins over the global one", async () => {
		const args: unknown[] = [];
		const manager = {
			rawValue: (setting: unknown) => {
				args.push(setting);
				return 45_000;
			},
			getProjectSettings: () => layerWith(200_000),
			getGlobalSettings: () => layerWith(200_000),
		};
		expect(await readHostHandlerBudget(OMP, "/proj", loaderOf(manager))).toEqual({ ms: 45_000, configured: true });
		expect(args).toEqual([{ segments: KEY, definition: {} }]);
		const both = { getProjectSettings: () => layerWith(50_000), getGlobalSettings: () => layerWith(90_000) };
		expect(await readHostHandlerBudget(OMP, "/proj", loaderOf(both))).toEqual({ ms: 50_000, configured: true });
		const globalOnly = { getProjectSettings: () => ({}), getGlobalSettings: () => layerWith(90_000) };
		expect(await readHostHandlerBudget(OMP, "/proj", loaderOf(globalOnly))).toEqual({ ms: 90_000, configured: true });
	});
});
