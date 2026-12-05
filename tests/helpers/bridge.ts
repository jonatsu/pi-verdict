import { type FakeClock, fakeClock } from "./fake-clock.ts";
import { type ConfigFixture, type Harness, type HostBudgetFixture, makeHarness, session } from "./harness.ts";

/** A root harness (interactive, published as the root UI) + a subagent harness with no UI of its own.
 *  Always shuts the root down so the module-level registry never leaks between tests. */
export async function withBridge(
	cfg: ConfigFixture,
	fn: (root: Harness, sub: Harness, clock: FakeClock) => Promise<void>,
	opts: { rootHasUI?: boolean; hostBudget?: HostBudgetFixture; realClock?: boolean } = {},
): Promise<void> {
	// the production default is "normal" (ADR-0006); bridge tests name it
	// explicitly and individual tests override (an explicit `subagentGate: undefined` key
	// exercises the true default)
	const root = session({ subagentGate: "normal", ...cfg }, { hostBudget: opts.hostBudget });
	root.ctx.hasUI = opts.rootHasUI ?? true;
	await root.handlers["session_start"]({}, root.ctx);
	const sub = makeHarness();
	const clock = fakeClock();
	sub.install({ hostBudget: opts.hostBudget, clock: opts.realClock ? undefined : clock });
	sub.ctx.agent = { kind: "sub", id: "Scout1", name: "scout" };
	sub.ctx.hasUI = false;
	sub.findMap = { "mock/fb": { id: "fb-model" } };
	try {
		await fn(root, sub, clock);
	} finally {
		await root.handlers["session_shutdown"]({}, root.ctx);
	}
}
