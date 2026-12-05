// ============================================================================
// Mouse clicks on the ask dialog (pi only: omp's UI host exposes no layout)
// ============================================================================

/** A host component as far as the layout walk reads it: it renders rows and may hold children. */
interface LayoutNode {
	render(width: number): readonly string[];
	readonly children?: unknown;
}

/** One SGR mouse report: the button code, the 1-based column and row, and whether it is a press. */
export interface MouseReport {
	readonly button: number;
	readonly row: number;
	readonly press: boolean;
}

const SGR_MOUSE = /^\x1b\[<(\d+);(\d+);(\d+)([Mm])$/;

/** Reads an SGR mouse report from raw input; undefined for anything else. */
export function parseMouse(data: string): MouseReport | undefined {
	const m = SGR_MOUSE.exec(data);
	return m ? { button: Number(m[1]), row: Number(m[3]), press: m[4] === "M" } : undefined;
}

/** Whether raw input is a legacy X10 mouse report, which the dialog ignores and never reads as keys. */
export function isLegacyMouse(data: string): boolean {
	return data.startsWith("\x1b[M");
}

/** Button bits that do not change which button it is: shift (4), alt (8) and ctrl (16). */
const MODIFIER_BITS = 4 | 8 | 16;

/** Whether a report is a left-button press, with or without modifiers; releases, motion and the wheel are not. */
export function isLeftPress(report: MouseReport): boolean {
	return report.press && (report.button & ~MODIFIER_BITS) === 0;
}

function isLayoutNode(value: unknown): value is LayoutNode {
	return typeof value === "object" && value !== null && "render" in value && typeof value.render === "function";
}

/** Rows above `target` inside `nodes`, searching nested children; null when `target` is not among them. */
function rowsAbove(nodes: readonly unknown[], target: unknown, width: number): number | null {
	let above = 0;
	for (const node of nodes) {
		if (node === target) return above;
		if (!isLayoutNode(node)) continue;
		if (Array.isArray(node.children)) {
			const inner = rowsAbove(node.children, target, width);
			if (inner !== null) return above + inner;
		}
		above += node.render(width).length;
	}
	return null;
}

/** Rows the host's whole content takes at `width`. */
function totalRows(nodes: readonly unknown[], width: number): number {
	return nodes.reduce<number>((sum, node) => sum + (isLayoutNode(node) ? node.render(width).length : 0), 0);
}

/** The pi host's layout: its top-level components, its terminal height and, on the alternate screen, its scroll offset. */
function hostLayout(tui: unknown): { children: readonly unknown[]; rows: number; viewportTop: number | undefined } | null {
	if (typeof tui !== "object" || tui === null || !("children" in tui) || !Array.isArray(tui.children)) return null;
	const terminal = "terminal" in tui ? tui.terminal : undefined;
	const rows = typeof terminal === "object" && terminal !== null && "rows" in terminal ? terminal.rows : undefined;
	if (typeof rows !== "number") return null;
	const viewportTop = "viewportTop" in tui && typeof tui.viewportTop === "number" ? tui.viewportTop : undefined;
	return { children: tui.children, rows, viewportTop };
}

/** The 0-based dialog row under the 0-based terminal row `screenRow`, or null when the host exposes no layout
 *  (`children` and `terminal.rows`, which omp's host lacks, so clicks do nothing there) or the row is outside the
 *  dialog. A throw while rendering the host's components counts as no layout. */
export function dialogLineAtRow(tui: unknown, root: LayoutNode, width: number, screenRow: number): number | null {
	try {
		const layout = hostLayout(tui);
		if (layout === null) return null;
		const offset = rowsAbove(layout.children, root, width);
		if (offset === null) return null;
		// On the main screen the host shows the bottom `rows` lines; short content starts at row 0.
		const top = layout.viewportTop ?? Math.max(0, totalRows(layout.children, width) - layout.rows);
		const line = screenRow - (offset - top);
		return line >= 0 && line < root.render(width).length ? line : null;
	} catch {
		return null;
	}
}
