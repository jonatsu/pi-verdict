// ============================================================================
// Clock: the time source of a subagent ask's window
// ============================================================================

/** The time a subagent ask's window is measured by: the wall clock in production. A test injects its own, so a
 *  window of seconds closes without waiting. A fired timeout ends the wait as aborted; the ask then closes without a
 *  human (a deny, or the second model's explicit allow). `now` also dates the host budget's deadline for the second
 *  model, which the classifier compares with the real `Date.now()`, so an injected `now` must share its epoch. */
export interface GateClock {
	/** Epoch milliseconds. */
	now(): number;
	/** A signal that aborts after `ms`. */
	timeout(ms: number): AbortSignal;
}

export const SYSTEM_CLOCK: GateClock = {
	now: () => Date.now(),
	timeout: (ms) => AbortSignal.timeout(ms),
};
