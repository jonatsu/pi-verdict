import * as path from "node:path";
import { expandHostPath, isHostInternalUrl, wslDriveAlias } from "./host-paths.ts";
import type { HostKind } from "./target-grade.ts";

// ============================================================================
// Command tools: which tools run a command line, its text, and the directory it runs in
// ============================================================================

export function isCommandTool(toolName: string): boolean {
	return toolName === "bash" || toolName === "powershell";
}

/** The command cwd of a call: the directory it runs in, which its relative paths resolve from. */
export interface CommandCwd {
	readonly commandCwd: string;
	/** False when the call names a directory the gate cannot resolve, so `commandCwd` is only the session cwd. */
	readonly exact: boolean;
	/** The command cwd as shown beside the command, or null when it is the session cwd. */
	readonly displayedCwd: string | null;
}

/** The session a past or present call belongs to: what `resolveCommandCwd` needs besides the call. */
export interface SessionDir {
	readonly sessionCwd: string;
	readonly host: HostKind;
}

/**
 * Returns the directory a command call runs in, given the session cwd. omp's `bash` takes a `cwd` argument
 * and runs there; an empty one, or one of only slashes, runs in the session cwd. Mirrors omp's
 * `resolveToCwd` (18.12.6). Fails closed: a `cwd` that is not a string, an internal URL (omp runs the
 * command in a virtual filesystem), or any `cwd` on pi or for another command tool, whose schemas take
 * none, leaves the session cwd with `exact: false`, so no allow rule may vouch for the call.
 */
export function resolveCommandCwd(
	toolName: string,
	input: Readonly<Record<string, unknown>>,
	sessionCwd: string,
	host: HostKind,
): CommandCwd {
	const raw = input.cwd;
	if (!isCommandTool(toolName) || raw === undefined || raw === "") return { commandCwd: sessionCwd, exact: true, displayedCwd: null };
	if (typeof raw !== "string") return { commandCwd: sessionCwd, exact: false, displayedCwd: JSON.stringify(raw) };
	const expanded = expandHostPath(raw);
	if (host !== "omp" || toolName !== "bash" || isHostInternalUrl(raw) || isHostInternalUrl(expanded)) {
		return { commandCwd: sessionCwd, exact: false, displayedCwd: raw };
	}
	const aliased = wslDriveAlias(expanded) ?? expanded;
	if (/^\/+$/.test(aliased)) return { commandCwd: sessionCwd, exact: true, displayedCwd: null };
	const commandCwd = path.resolve(sessionCwd, aliased);
	return { commandCwd, exact: true, displayedCwd: commandCwd === sessionCwd ? null : commandCwd };
}

/** Returns a command tool's command line as text; a missing command is the empty string. A non-string
 *  command is coerced to text so the floor and the deny rules still grade it, which fails toward over-grading. */
export function commandText(input: Readonly<Record<string, unknown>>): string {
	return String(input.command ?? "");
}

/** False for a command tool whose `command` is present but not a string. The host will not run the coerced text
 *  that `commandText` shows, so no user allow may vouch for the call: it reaches the classifier (fails closed). */
export function commandIsText(toolName: string, input: Readonly<Record<string, unknown>>): boolean {
	return !isCommandTool(toolName) || input.command === undefined || typeof input.command === "string";
}
