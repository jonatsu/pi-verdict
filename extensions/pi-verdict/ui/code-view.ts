import { displaySafe } from "./display-safe.ts";

// ============================================================================
// The code view of a tool call: what the approver reads before answering
// ============================================================================

/** Longest code body shown, in characters; a longer body keeps its head and its tail and drops the middle. */
const MAX_CODE_CHARS = 4000;
/** Characters kept from the start of a body over `MAX_CODE_CHARS`. */
const HEAD_CODE_CHARS = 2400;
/** Characters kept from the end; head plus tail equals the cap, so the omitted count is exact. */
const TAIL_CODE_CHARS = MAX_CODE_CHARS - HEAD_CODE_CHARS;

/** Longest code body shown, in lines. */
const MAX_CODE_LINES = 40;
/** Lines kept from the start of a body over `MAX_CODE_LINES`. */
const HEAD_CODE_LINES = 30;
/** Lines kept from the end; head plus tail equals the cap, so the omitted count is exact. */
const TAIL_CODE_LINES = MAX_CODE_LINES - HEAD_CODE_LINES;

/** Most edit blocks of one `edit` call shown. */
const MAX_EDIT_BLOCKS = 3;

/** Caps a body by characters first, then by lines, marking each cut where it happened. */
function capBody(text: string): string {
	let capped = text;
	if (capped.length > MAX_CODE_CHARS) {
		const omitted = capped.length - MAX_CODE_CHARS;
		capped = `${capped.slice(0, HEAD_CODE_CHARS)}\n… [${omitted} chars truncated] …\n${capped.slice(-TAIL_CODE_CHARS)}`;
	}
	const lines = capped.split("\n");
	if (lines.length <= MAX_CODE_LINES) return capped;
	const omitted = lines.length - MAX_CODE_LINES;
	return [...lines.slice(0, HEAD_CODE_LINES), `… [${omitted} lines omitted] …`, ...lines.slice(-TAIL_CODE_LINES)].join("\n");
}

/** One fenced code block, shown plain. The fence outgrows any backtick run in the body, so the body cannot close it. */
function fencedBlock(body: string, lang: string): string {
	const text = capBody(displaySafe(body));
	const longestRun = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
	const fence = "`".repeat(Math.max(3, longestRun + 1));
	return `${fence}${lang}\n${text}\n${fence}`;
}

/** The `newText` of one entry of an `edit` call's `edits`, or undefined when the entry has none. */
function newTextOf(edit: unknown): string | undefined {
	if (typeof edit !== "object" || edit === null || !("newText" in edit)) return undefined;
	return typeof edit.newText === "string" ? edit.newText : undefined;
}

function editsView(toolName: string, path: string, edits: readonly unknown[]): { header: string; markdown: string } | null {
	const texts = edits.map(newTextOf).filter((t): t is string => t !== undefined);
	if (texts.length === 0) return null;
	const parts: string[] = [];
	texts.slice(0, MAX_EDIT_BLOCKS).forEach((text, i) => {
		parts.push(`edit ${i + 1} of ${texts.length}`, fencedBlock(text, ""));
	});
	if (texts.length > MAX_EDIT_BLOCKS) parts.push(`… ${texts.length - MAX_EDIT_BLOCKS} more edits not shown`);
	const count = `${texts.length} edit${texts.length === 1 ? "" : "s"}`;
	return { header: displaySafe(`${toolName}: ${path} (${count})`), markdown: parts.join("\n\n") };
}

/** Code view of a tool call for the ask dialog and the EXPLAIN-GATE prompt: a bash `command`, a write `content`, or
 *  the `newText` of each edit, as Markdown with plain fenced blocks and no highlighting. Returns null when the call
 *  has no code to show, and the caller falls back to the one-line action. Every shown string went through `displaySafe`. */
export function approveCodeMarkdown(toolName: string, input: Record<string, unknown>): { header: string; markdown: string } | null {
	if (typeof input.command === "string") return { header: displaySafe(toolName), markdown: fencedBlock(input.command, "bash") };
	if (typeof input.path !== "string") return null;
	if (typeof input.content === "string") {
		return { header: displaySafe(`${toolName}: ${input.path}`), markdown: fencedBlock(input.content, "") };
	}
	return Array.isArray(input.edits) ? editsView(toolName, input.path, input.edits) : null;
}
