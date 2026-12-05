// ============================================================================
// Plain-text wrapping: wrap first, style after, so a line never carries a split escape sequence
// ============================================================================

/** Columns a tab expands to. */
const TAB_COLUMNS = 4;

/** Code-point ranges a terminal draws two columns wide: Hangul Jamo, CJK and Kana, Hangul syllables, compatibility
 *  and fullwidth forms, the emoji planes and the BMP symbols with emoji presentation. pi's renderer throws on a row
 *  wider than the terminal, so the list errs toward wide: a character it misses is the one case that can overflow a row. */
const WIDE_RANGES: ReadonlyArray<readonly [number, number]> = [
	[0x1100, 0x115f],
	[0x231a, 0x231b],
	[0x2329, 0x232a],
	[0x23e9, 0x23ec],
	[0x23f0, 0x23f0],
	[0x23f3, 0x23f3],
	[0x25fd, 0x25fe],
	[0x2614, 0x2615],
	[0x2630, 0x2637],
	[0x2648, 0x2653],
	[0x267f, 0x267f],
	[0x268a, 0x268f],
	[0x2693, 0x2693],
	[0x26a1, 0x26a1],
	[0x26aa, 0x26ab],
	[0x26bd, 0x26be],
	[0x26c4, 0x26c5],
	[0x26ce, 0x26ce],
	[0x26d4, 0x26d4],
	[0x26ea, 0x26ea],
	[0x26f2, 0x26f3],
	[0x26f5, 0x26f5],
	[0x26fa, 0x26fa],
	[0x26fd, 0x26fd],
	[0x2705, 0x2705],
	[0x270a, 0x270b],
	[0x2728, 0x2728],
	[0x274c, 0x274c],
	[0x274e, 0x274e],
	[0x2753, 0x2755],
	[0x2757, 0x2757],
	[0x2795, 0x2797],
	[0x27b0, 0x27b0],
	[0x27bf, 0x27bf],
	[0x2b1b, 0x2b1c],
	[0x2b50, 0x2b50],
	[0x2b55, 0x2b55],
	[0x2e80, 0x9fff],
	[0xa000, 0xa4c6],
	[0xa960, 0xa97c],
	[0xac00, 0xd7a3],
	[0xf900, 0xfaff],
	[0xfe10, 0xfe19],
	[0xfe30, 0xfe6f],
	[0xff00, 0xff60],
	[0xffe0, 0xffe6],
	[0x16fe0, 0x1b2ff],
	[0x1d300, 0x1d376],
	[0x1f000, 0x1faff],
	[0x20000, 0x3fffd],
];

/** Columns one code point takes: 2 inside a wide range, else 1. Combining marks count 1, which over-counts and so
 *  wraps early rather than overflowing. */
export function cellWidth(codePoint: number): number {
	return WIDE_RANGES.some(([lo, hi]) => codePoint >= lo && codePoint <= hi) ? 2 : 1;
}

/** Columns a plain string takes, with no tabs or newlines in it. */
export function textWidth(text: string): number {
	let width = 0;
	for (const ch of text) width += cellWidth(ch.codePointAt(0) ?? 0);
	return width;
}

/** The next chunk of `chars` that fits `width` columns, always at least one character so wrapping makes progress. */
function takeFitting(chars: readonly string[], start: number, width: number): number {
	let end = start;
	let used = 0;
	while (end < chars.length) {
		const next = cellWidth(chars[end]?.codePointAt(0) ?? 0);
		if (used + next > width && end > start) break;
		used += next;
		end++;
	}
	return end;
}

/** Where to break the chunk `chars[start, end)` so the next word starts the next row: just after its last space.
 *  The scan stops at `start`, so a line without spaces costs one pass per chunk. A space inside the indentation is
 *  no word break, because it would leave a row of blanks. Undefined when the chunk has no such space. */
function wordBreak(chars: readonly string[], start: number, end: number): number | undefined {
	for (let i = end - 1; i > start; i--) {
		if (chars[i] === " " && chars.slice(start, i).some((c) => c !== " ")) return i + 1;
	}
	return undefined;
}

/** Splits one line (no newline) into chunks of at most `width` columns, breaking after the last space of a full chunk
 *  when the next word does not fit. No character is dropped, so the chunks join back to the line. */
function wrapLine(line: string, width: number): string[] {
	const chars = Array.from(line);
	const chunks: string[] = [];
	let start = 0;
	while (start < chars.length) {
		let end = takeFitting(chars, start, width);
		if (end < chars.length && chars[end] !== " ") end = wordBreak(chars, start, end) ?? end;
		chunks.push(chars.slice(start, end).join(""));
		start = end;
	}
	return chunks.length > 0 ? chunks : [""];
}

/** Wraps plain text to `width` columns. Tabs become spaces and each newline starts a new line; an empty line stays
 *  one. Any other character is kept, so the caller runs `displaySafe` first. */
export function wrapPlain(text: string, width: number): string[] {
	const columns = Math.max(1, Math.floor(width));
	return text.split("\n").flatMap((line) => wrapLine(line.replaceAll("\t", " ".repeat(TAB_COLUMNS)), columns));
}
