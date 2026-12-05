import { accessTargets, codeText, multiTargetLabel, type ToolAccess, toolAccess } from "./access.ts";
import { cleanText, escapeLineBreaks, stripZeroWidth, transcriptSafe } from "./clean-text.ts";
import { BASH_MAX_MATCH_LEN } from "./shell.ts";

// ============================================================================
// Action line: one tool call rendered as a transcript line
// ============================================================================

/** The targets of a known file tool. An unknown tool's payload shape yields none, so the action line reads its
 *  `path` argument or its JSON instead. */
function fileTargets(access: ToolAccess): readonly string[] {
	return access.direction === "unknown" ? [] : accessTargets(access);
}

/** Returns a tool call as one capped line for a dialog, a notification or the transcript: its command, its
 *  targets, its path, or its JSON. `displayedCwd` is the call's `CommandCwd.displayedCwd`: a command that
 *  runs outside the session cwd ends with `| cwd: <dir>`, as on the action line, so neither a human nor a
 *  model judges it without the directory. */
export function toolCallLine(name: string, args: Readonly<Record<string, unknown>>, displayedCwd: string | null): string {
	if (typeof args.command === "string") {
		return `${name}: ${transcriptSafe(withDisplayedCwd(args.command, displayedCwd))}`;
	}
	// A multi-target edit names its full target set, not only `args.path` or the raw patch (ADR-0009).
	const targets = fileTargets(toolAccess(name, args));
	if (targets.length > 1) return `${name}: ${transcriptSafe(multiTargetLabel(targets))}`;
	if (typeof args.path === "string") return `${name}: ${transcriptSafe(args.path)}`;
	return `${name}: ${transcriptSafe(JSON.stringify(args))}`;
}

/** Cap on the counted part of the action under review (tool name, targets, full command or code). It equals
 *  the floor's reading horizon, so the model never judges text the floor did not read (ADR-0009). */
export const ACTION_LINE_MAX_CHARS = BASH_MAX_MATCH_LEN;
/** Cap on an evidence excerpt appended to the action line: a write's content, an edit's patch text or an
 *  unrecognised tool's raw JSON arguments. Neither rules nor floor read an excerpt, so it never counts toward
 *  the action cap. */
const EXCERPT_MAX_CHARS = 2000;
/** Separates a write's target from its content excerpt on the one action line. */
const CONTENT_SEPARATOR = "| content:";
/** Separates a command from the directory it runs in on the one action line. */
const CWD_SEPARATOR = "| cwd:";

/** Returns an excerpt cleaned by `cleanText` behind a visible `[excerpt: N of M chars]` marker, so a cut is
 *  never silent. */
function boundedExcerpt(text: string): string {
	const safe = escapeLineBreaks(cleanText(text));
	const shown = safe.length > EXCERPT_MAX_CHARS ? safe.slice(0, EXCERPT_MAX_CHARS) : safe;
	return `[excerpt: ${shown.length} of ${safe.length} chars] ${shown}`;
}

/** Returns a command followed by the directory it runs in, when that is not the session cwd. */
function withDisplayedCwd(command: string, displayedCwd: string | null): string {
	return displayedCwd === null ? command : `${command} ${CWD_SEPARATOR} ${displayedCwd}`;
}

/** The text a write or an edit carries, which the classifier reads as evidence beside the targets. */
function writtenContent(args: Readonly<Record<string, unknown>>): string | null {
	for (const key of ["content", "input", "_input"]) {
		const value = args[key];
		if (typeof value === "string") return value;
	}
	return null;
}

/** The counted text of a file call: its tool name and targets. A single target extracted from `paths` or
 *  patch text counts too, so it cannot dodge the cap as JSON. Null when the payload names no target. */
function targetsText(name: string, args: Readonly<Record<string, unknown>>, targets: readonly string[]): string | null {
	if (targets.length > 1) return `${name}: ${multiTargetLabel(targets)}`;
	if (targets.length === 1) return `${name}: ${targets[0]}`;
	return typeof args.path === "string" ? `${name}: ${args.path}` : null;
}

/** Returns the action under review as its transcript line, uncapped by `MAX_ENTRY_CHARS`. `overCap` is true
 *  when the counted part exceeds `ACTION_LINE_MAX_CHARS`; the rule layer then asks before any model runs.
 *  A content excerpt or an unrecognised tool's JSON is appended bounded and never sets `overCap`.
 *  `displayedCwd` is the call's `CommandCwd.displayedCwd`; it is part of the counted action. */
export function actionCallLine(
	name: string,
	args: Readonly<Record<string, unknown>>,
	displayedCwd: string | null,
): { line: string; overCap: boolean } {
	// The cap counts raw lengths, as the floor reads the raw text: zero-width padding cannot shrink an
	// action below the cap. Only the displayed line is sanitized, a private-key block included.
	if (typeof args.command === "string") {
		const raw = `${name}: ${withDisplayedCwd(args.command, displayedCwd)}`;
		return { line: escapeLineBreaks(cleanText(raw)), overCap: raw.length > ACTION_LINE_MAX_CHARS };
	}
	const access = toolAccess(name, args);
	const code = codeText(access);
	if (code !== null) {
		return { line: `${name}: ${escapeLineBreaks(cleanText(code))}`, overCap: `${name}: ${code}`.length > ACTION_LINE_MAX_CHARS };
	}
	const raw = targetsText(name, args, fileTargets(access));
	// An unrecognised tool shape: its raw JSON, bounded and uncounted.
	if (raw === null) return { line: `${name}: ${boundedExcerpt(JSON.stringify(args))}`, overCap: false };
	const counted = escapeLineBreaks(stripZeroWidth(raw));
	if (raw.length > ACTION_LINE_MAX_CHARS) return { line: counted, overCap: true };
	// The excerpt stays on the action line: the prompts read the transcript's last line as the action,
	// and the content is model-written text.
	const content = access.direction === "mutating" ? writtenContent(args) : null;
	return { line: content === null ? counted : `${counted} ${CONTENT_SEPARATOR} ${boundedExcerpt(content)}`, overCap: false };
}
