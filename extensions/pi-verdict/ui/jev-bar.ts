import type { JevReason } from "../../jev-adapter.ts";
import type { DialogTheme } from "./dialog-types.ts";
import { textWidth, wrapPlain } from "./text-wrap.ts";

// ============================================================================
// The jev bars: the classifier's probabilities and its confidence, drawn in cells
// ============================================================================

const NAMES = ["allow", "ask", "deny"] as const;
type Name = (typeof NAMES)[number];
const COLORS: Readonly<Record<Name, string>> = { allow: "success", ask: "warning", deny: "error" };

/** Most cells a bar takes; a narrower terminal gets a shorter bar. */
const MAX_BAR_CELLS = 48;

/** Splits `cells` among the three probabilities by largest remainder, so the counts always add up to `cells`.
 *  An all-zero input has no split. */
function allocateCells(probabilities: JevReason["probabilities"], cells: number): number[] | null {
	const sum = probabilities.allow + probabilities.ask + probabilities.deny;
	if (sum === 0) return null;
	const exact = NAMES.map((name) => (probabilities[name] / sum) * cells);
	const counts = exact.map(Math.floor);
	let left = cells - counts.reduce((a, b) => a + b, 0);
	const byRemainder = exact.map((e, i) => ({ i, frac: e - Math.floor(e) })).sort((a, b) => b.frac - a.frac || a.i - b.i);
	for (const { i } of byRemainder) {
		if (left <= 0) break;
		counts[i] = (counts[i] ?? 0) + 1;
		left--;
	}
	return counts;
}

/** The allow/ask/deny bar, one color per share. */
function probabilityBar(j: JevReason, cells: number, theme: DialogTheme): string {
	const counts = allocateCells(j.probabilities, cells);
	if (counts === null) return theme.fg("muted", "░".repeat(cells));
	return NAMES.map((name, i) => ((counts[i] ?? 0) > 0 ? theme.fg(COLORS[name], "█".repeat(counts[i] ?? 0)) : "")).join("");
}

type CellKind = "fill" | "track" | "tick";

/** The kind of each cell of the confidence bar: filled up to the confidence, one tick at the floor, track elsewhere. */
function confidenceCells(confidence: number, minConfidence: number | null, cells: number): CellKind[] {
	const filled = Math.round((Math.max(0, Math.min(100, confidence)) / 100) * cells);
	const tick = minConfidence === null ? -1 : Math.min(cells - 1, Math.round((minConfidence / 100) * cells));
	return Array.from({ length: cells }, (_, i): CellKind => (i === tick ? "tick" : i < filled ? "fill" : "track"));
}

const CELL_GLYPHS: Readonly<Record<CellKind, { glyph: string; color: string }>> = {
	fill: { glyph: "━", color: "border" },
	track: { glyph: "─", color: "dim" },
	tick: { glyph: "┃", color: "text" },
};

/** The confidence bar: runs of equal cells are styled once. */
function confidenceBar(j: JevReason, minConfidence: number | null, cells: number, theme: DialogTheme): string {
	const kinds = confidenceCells(j.confidence, minConfidence, cells);
	const runs: { kind: CellKind; n: number }[] = [];
	for (const kind of kinds) {
		const last = runs[runs.length - 1];
		if (last?.kind === kind) last.n++;
		else runs.push({ kind, n: 1 });
	}
	return runs.map(({ kind, n }) => theme.fg(CELL_GLYPHS[kind].color, CELL_GLYPHS[kind].glyph.repeat(n))).join("");
}

/** One legend entry: its plain text sets the width, its style is applied to each row the text wraps to. */
interface LegendEntry {
	readonly plain: string;
	readonly style: (row: string) => string;
}

function legendEntries(j: JevReason, minConfidence: number | null, theme: DialogTheme): LegendEntry[] {
	const shares = NAMES.map((name): LegendEntry => {
		const color = (row: string): string => theme.fg(COLORS[name], row);
		return { plain: `${name} ${j.probabilities[name]}%`, style: name === j.choice ? (row) => theme.bold(color(row)) : color };
	});
	const confidence = minConfidence === null ? `confidence ${j.confidence}%` : `confidence ${j.confidence}% · min ${minConfidence}%`;
	return [...shares, { plain: confidence, style: (row) => theme.fg("muted", row) }];
}

/** The legend: each share in its color with the jev choice in bold, then the confidence text. One row when it fits
 *  `width`, else the entries flow onto more rows, and an entry wider than a row wraps, so a narrow terminal never
 *  gets an overlong row. */
function legend(j: JevReason, minConfidence: number | null, width: number, theme: DialogTheme): string[] {
	const rows: { plain: string; styled: string[] }[] = [];
	for (const entry of legendEntries(j, minConfidence, theme)) {
		const last = rows[rows.length - 1];
		if (last !== undefined && textWidth(`${last.plain}  ${entry.plain}`) <= width) {
			last.plain = `${last.plain}  ${entry.plain}`;
			last.styled.push(entry.style(entry.plain));
			continue;
		}
		for (const piece of wrapPlain(entry.plain, width)) rows.push({ plain: piece, styled: [entry.style(piece)] });
	}
	return rows.map((row) => row.styled.join("  "));
}

/** A probability bar (allow/ask/deny cells, largest-remainder rounding), a confidence bar (fill to jev confidence,
 *  tick at the confidence floor), and the legend: three lines when the legend fits `width`. */
export function renderJevBar(j: JevReason, minConfidence: number | null, width: number, theme: DialogTheme): string[] {
	const cells = Math.max(1, Math.min(MAX_BAR_CELLS, width));
	return [probabilityBar(j, cells, theme), confidenceBar(j, minConfidence, cells, theme), ...legend(j, minConfidence, width, theme)];
}
