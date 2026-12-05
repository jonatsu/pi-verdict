import { actionOf, type DialogAction, type DialogKeybindings, keybindingsOf, keyHintText } from "./dialog-keys.ts";
import { dialogLineAtRow, isLeftPress, isLegacyMouse, type MouseReport, parseMouse } from "./dialog-mouse.ts";
import { type ApproveDialogSpec, type AskChoice, choicesFor, type DialogTheme } from "./dialog-types.ts";
import { renderDialog } from "./dialog-view.ts";
import { wrapPlain } from "./text-wrap.ts";

// ============================================================================
// The ask dialog as a host component: a plain object with render, handleInput and invalidate
// ============================================================================

/** The shape both hosts mount: pi's `Component` and omp 19's `ExtensionRows`, with no host import. */
export interface DialogComponent {
	render(width: number): string[];
	handleInput(data: string): void;
	invalidate(): void;
}

export interface DialogArgs {
	/** The host's UI handle. Only `requestRender` is called, and the pi layout fields are read for clicks. */
	readonly tui: unknown;
	readonly theme: DialogTheme;
	/** The host's keybindings manager, as the `ui.custom` factory received it. */
	readonly keybindings: unknown;
	readonly spec: ApproveDialogSpec;
	/** Closes the dialog. Called at most once; `undefined` sends the ask to the plain confirm. */
	readonly done: (result: AskChoice | undefined) => void;
	/** Called with the error when drawing or input handling threw, just before `done(undefined)`. */
	readonly onError: (err: unknown) => void;
}

/** Shown in place of the dialog on the one frame between a failure and the host closing it. */
const FAILED_TEXT = "ask dialog failed; using a plain prompt";

/** The failure text wrapped to the width like any other row. */
function failedRows(width: number): string[] {
	const pad = width > 1 ? " " : "";
	return wrapPlain(FAILED_TEXT, Math.max(1, width - pad.length)).map((row) => `${pad}${row}`);
}

/** Asks the host to draw again. A host without `requestRender` throws here, which counts as a failure. */
function requestRender(tui: unknown): void {
	if (typeof tui !== "object" || tui === null || !("requestRender" in tui) || typeof tui.requestRender !== "function") {
		throw new TypeError("the host UI has no requestRender");
	}
	tui.requestRender();
}

/** The dialog as a component. It resolves `done` with a choice when the user answers, and with `undefined` after any
 *  error, so the caller asks through the plain confirm instead; an error is never an answer. A click selects an
 *  option, and a second click on the same option, with no key between, confirms it; a single click never allows. The
 *  dialog never enables mouse tracking itself. The component the host holds is this object, which the click mapping
 *  finds again in the host's layout. */
class ApproveDialog implements DialogComponent {
	private readonly keybindings: DialogKeybindings;
	private readonly choices: readonly AskChoice[];
	private index = 0;
	/** The option the immediately preceding click highlighted; any key clears it. */
	private armed: number | undefined;
	private settled = false;
	private lastWidth: number | undefined;
	private optionAtLine: ReadonlyMap<number, number> = new Map();

	constructor(private readonly args: DialogArgs) {
		this.keybindings = keybindingsOf(args.keybindings);
		this.choices = choicesFor(args.spec);
	}

	render(width: number): string[] {
		return this.guarded(
			() => this.draw(width),
			() => failedRows(width),
		);
	}

	handleInput(data: string): void {
		this.guarded(
			() => this.route(data),
			() => undefined,
		);
	}

	// Rows are computed on every render, so there is no cache to drop.
	invalidate(): void {}

	private draw(width: number): string[] {
		const view = { spec: this.args.spec, choices: this.choices, index: this.index, hint: keyHintText(this.keybindings) };
		const out = renderDialog(view, width, this.args.theme);
		this.lastWidth = width;
		this.optionAtLine = out.optionAtLine;
		return out.lines;
	}

	/** Runs `work`; a throw reports the error, closes the dialog with `undefined` and returns what `onFailure` makes. */
	private guarded<T>(work: () => T, onFailure: () => T): T {
		try {
			return work();
		} catch (err) {
			if (!this.settled) this.args.onError(err);
			this.finish(undefined);
			return onFailure();
		}
	}

	private finish(choice: AskChoice | undefined): void {
		if (this.settled) return;
		this.settled = true;
		this.args.done(choice);
	}

	private select(next: number): void {
		this.index = Math.max(0, Math.min(this.choices.length - 1, next));
		requestRender(this.args.tui);
	}

	private route(data: string): void {
		if (this.settled) return;
		const report = parseMouse(data);
		if (report) {
			this.click(report);
			return;
		}
		if (isLegacyMouse(data)) return;
		this.armed = undefined;
		this.act(actionOf(data, this.keybindings));
	}

	private click(report: MouseReport): void {
		if (!isLeftPress(report) || this.lastWidth === undefined) return;
		const line = dialogLineAtRow(this.args.tui, this, this.lastWidth, report.row - 1);
		const option = line === null ? undefined : this.optionAtLine.get(line);
		if (option === undefined) return;
		if (this.armed === option && this.index === option) {
			this.finish(this.choices[option]);
			return;
		}
		this.armed = option;
		this.select(option);
	}

	private act(action: DialogAction | undefined): void {
		switch (action) {
			case "up":
				this.select(this.index - 1);
				return;
			case "down":
				this.select(this.index + 1);
				return;
			case "confirm":
				this.finish(this.choices[this.index]);
				return;
			case "cancel":
				this.finish("no");
				return;
			case undefined:
				return;
			default: {
				const unhandled: never = action;
				throw new Error(`unhandled dialog action: ${unhandled}`);
			}
		}
	}
}

/** Builds the ask dialog: a plain object the host mounts, with no host import. */
export function buildApproveDialog(args: DialogArgs): DialogComponent {
	return new ApproveDialog(args);
}
