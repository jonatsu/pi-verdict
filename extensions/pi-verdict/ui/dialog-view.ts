import { EXPLAIN_GATE_ROLE } from "../explain.ts";
import { approveCodeMarkdown } from "./code-view.ts";
import { type ApproveDialogSpec, ASK_LABELS, type AskChoice, type DialogTheme } from "./dialog-types.ts";
import { displaySafe } from "./display-safe.ts";
import { renderJevBar } from "./jev-bar.ts";
import { wrapPlain } from "./text-wrap.ts";

// ============================================================================
// The ask dialog's rows: pure functions from a spec and a selection to lines
// ============================================================================

/** What the rows depend on besides the width: the spec, the offered choices, the highlighted one and the key hints. */
export interface DialogView {
	readonly spec: ApproveDialogSpec;
	readonly choices: readonly AskChoice[];
	readonly index: number;
	readonly hint: string;
}

/** The rendered rows, and which choice each row belongs to (a row that is no option has no entry). */
export interface RenderedDialog {
	readonly lines: string[];
	readonly optionAtLine: ReadonlyMap<number, number>;
}

const PAD = " ";
const BLANK = "";

/** Wraps plain text to the inner width, styles each row and pads it. Wrapping comes first: a style code is never
 *  split across rows, and every row fits the width. */
function rows(text: string, inner: number, style: (row: string) => string = (row) => row): string[] {
	return wrapPlain(text, inner).map((row) => PAD + style(row));
}

function titleRows(view: DialogView, inner: number, theme: DialogTheme): string[] {
	return rows(displaySafe(view.spec.title), inner, (row) => theme.fg("accent", theme.bold(row)));
}

/** The call itself: the code view when the call has code to show, else its one-line action. */
function callRows(spec: ApproveDialogSpec, inner: number, theme: DialogTheme): string[] {
	const code = approveCodeMarkdown(spec.toolName, spec.input);
	if (code === null) return rows(displaySafe(spec.action), inner);
	return [...rows(code.header, inner, (row) => theme.fg("toolTitle", theme.bold(row))), ...rows(code.markdown, inner)];
}

/** The jev bars, then the concern and the rest of the reason. Both are model text, so both go through `displaySafe`,
 *  although the parser only lets letters into the concern. */
function jevRows(spec: ApproveDialogSpec, inner: number, theme: DialogTheme): string[] {
	const jev = spec.jev;
	if (jev === null) return [];
	const out = renderJevBar(jev, spec.minConfidence, inner, theme).map((row) => PAD + row);
	if (jev.concern !== null) out.push(...rows(`concern: ${displaySafe(jev.concern)}`, inner, (row) => theme.fg("muted", row)));
	if (jev.rest !== "") out.push(...rows(displaySafe(jev.rest), inner, (row) => theme.fg("muted", row)));
	return out;
}

function reasonRows(spec: ApproveDialogSpec, inner: number, theme: DialogTheme): string[] {
	const reason = spec.jev === null ? rows(displaySafe(spec.reasonLine), inner) : jevRows(spec, inner, theme);
	if (spec.detail === undefined) return reason;
	return [...reason, ...rows(displaySafe(`Protected path: ${spec.detail}`), inner)];
}

/** The latest EXPLAIN-GATE answer, shown as plain wrapped text under a heading that says it is model output. */
function explanationRows(spec: ApproveDialogSpec, inner: number, theme: DialogTheme): string[] {
	if (!spec.explanation) return [];
	const heading = rows(`${EXPLAIN_GATE_ROLE} (model-generated, advisory)`, inner, (row) => theme.fg("accent", theme.bold(row)));
	return [BLANK, ...heading, ...rows(displaySafe(spec.explanation), inner)];
}

/** The options, with the highlighted one marked. Each row maps to its option so a click can find it. */
function optionRows(view: DialogView, inner: number, theme: DialogTheme): { rows: string[]; owner: number[] } {
	const out: string[] = [];
	const owner: number[] = [];
	view.choices.forEach((choice, i) => {
		const selected = i === view.index;
		const text = `${selected ? "→ " : "  "}${ASK_LABELS[choice]}`;
		for (const row of rows(text, inner, (r) => theme.fg(selected ? "accent" : "text", r))) {
			out.push(row);
			owner.push(i);
		}
	});
	return { rows: out, owner };
}

/** Renders the whole dialog at `width`. Every row is at most `width` columns, so the host never has to cut one. */
export function renderDialog(view: DialogView, width: number, theme: DialogTheme): RenderedDialog {
	const inner = Math.max(1, width - PAD.length * 2);
	const border = theme.fg("border", "─".repeat(Math.max(1, width)));
	const options = optionRows(view, inner, theme);
	const head = [
		border,
		BLANK,
		...titleRows(view, inner, theme),
		BLANK,
		...callRows(view.spec, inner, theme),
		BLANK,
		...reasonRows(view.spec, inner, theme),
		...explanationRows(view.spec, inner, theme),
		BLANK,
		...rows(view.spec.question, inner, (row) => theme.fg("text", row)),
	];
	const tail = [BLANK, ...rows(view.hint, inner, (row) => theme.fg("dim", row)), BLANK, border];
	const optionAtLine = new Map(options.owner.map((choice, i) => [head.length + i, choice]));
	return { lines: [...head, ...options.rows, ...tail], optionAtLine };
}
