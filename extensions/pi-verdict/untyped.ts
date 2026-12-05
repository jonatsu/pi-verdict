import * as fs from "node:fs";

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

/** The outcome of reading JSON that must be an object. Each caller words its own message and decides whether a
 *  failure degrades the policy; `detail` is the parse or read error's text. */
export type JsonObjectRead =
	| { readonly kind: "object"; readonly value: Record<string, unknown> }
	| { readonly kind: "unreadable"; readonly detail: string }
	| { readonly kind: "not-object" };

/** Parses `text` as a JSON object. Fails as `unreadable` on a syntax error and as `not-object` on any other top level. */
export function parseJsonObject(text: string): JsonObjectRead {
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch (err) {
		return { kind: "unreadable", detail: errorMessage(err) };
	}
	return isRecord(parsed) ? { kind: "object", value: parsed } : { kind: "not-object" };
}

/** Reads `file` and parses it as a JSON object; a file that cannot be read is `unreadable`. */
export function readJsonObject(file: string): JsonObjectRead {
	try {
		return parseJsonObject(fs.readFileSync(file, "utf8"));
	} catch (err) {
		return { kind: "unreadable", detail: errorMessage(err) };
	}
}
