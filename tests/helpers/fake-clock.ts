import type { GateClock } from "../../extensions/pi-verdict/index.ts";

/** A clock a test advances by hand: `now` starts at the real time, so it shares an epoch with the model deadlines
 *  that still read the wall clock, and a `timeout` signal aborts when `advance` passes its deadline. */
export interface FakeClock extends GateClock {
	advance(ms: number): void;
	/** How many `timeout` signals are armed and not yet fired. */
	pending(): number;
}

export function fakeClock(): FakeClock {
	let offset = 0;
	const base = Date.now();
	const now = (): number => base + offset;
	let armed: Array<{ at: number; abort: () => void }> = [];
	return {
		now,
		timeout(ms) {
			const ctrl = new AbortController();
			armed.push({ at: now() + ms, abort: () => ctrl.abort(new DOMException("The operation timed out.", "TimeoutError")) });
			return ctrl.signal;
		},
		advance(ms) {
			offset += ms;
			const due = armed.filter((t) => t.at <= now());
			armed = armed.filter((t) => t.at > now());
			for (const t of due) t.abort();
		},
		pending: () => armed.length,
	};
}
