// ============================================================================
// Untyped values: narrowing helpers for data the gate reads but does not control (parsed JSON, caught errors)
// ============================================================================

/** Returns the message of an `Error`, else the thrown value as text. */
export function errorMessage(err: unknown): string {
	return err instanceof Error ? err.message : String(err);
}

/** Whether a value is a plain object: not null and not an array. */
export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}
