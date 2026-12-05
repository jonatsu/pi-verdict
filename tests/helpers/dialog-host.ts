/**
 * Drives the real ask dialog through a fake `ui.custom`, the way a TUI host does: the factory gets a `tui`, a theme, a
 * keybindings manager and `done`; the test then replays keys against the component it returns.
 */
import type { Harness } from "./harness.ts";

const ANSI = /\x1b\[[0-9;]*m/g;

export const DOWN = "\x1b[B";
export const UP = "\x1b[A";
export const ESCAPE = "\x1b";
export const ENTER = "\r";

/** A key to send, or a function that reads the current render and returns the input (to click a labelled row). */
export type Key = string | ((lines: string[]) => string);

/** The keybindings manager the host hands the factory: pi's shape, omp 19's shape, or none. */
export type FakeKeybindings = "pi" | "omp" | "none";

export interface DriveOptions {
	/** Host the dialog under a 3-line filler with terminal metrics, as a mouse-forwarding pi host does. */
	layout?: boolean;
	/** Which keybindings manager the factory receives; default "none". */
	keybindings?: FakeKeybindings;
	/** Replaces the plain theme, for a host whose theme throws. */
	theme?: { fg(color: string, text: string): string; bold(text: string): string };
	/** Makes `tui.requestRender` throw, as a host that is tearing down might. */
	requestRenderThrows?: boolean;
}

/** Rebinds the dialog's four actions to other keys: confirm is `y`, cancel is `q`, up is `w`, down is `s`. */
const REBOUND: Record<string, string> = {
	"tui.select.confirm": "y",
	"tui.select.cancel": "q",
	"tui.select.up": "w",
	"tui.select.down": "s",
};

/** pi's `KeybindingsManager`: `matches(rawInput, id)` and `getKeys(id)`. */
function piKeybindings() {
	return {
		matches: (data: string, id: string) => data === REBOUND[id],
		getKeys: (id: string) => [REBOUND[id] ?? ""],
	};
}

/** omp 19's `KeybindingsManager`: `matches(keyEvent, id)` takes an event object, `matchesId(keyId, id)` a key id,
 *  and `keysFor(id)` lists the chords. */
function ompKeybindings() {
	return {
		matches: (event: { kind?: string; id?: string }, id: string) => event.kind !== "release" && event.id === REBOUND[id],
		matchesId: (keyId: string, id: string) => keyId === REBOUND[id],
		keysFor: (id: string) => [REBOUND[id] ?? ""],
	};
}

function keybindingsFor(kind: FakeKeybindings): unknown {
	if (kind === "pi") return piKeybindings();
	if (kind === "omp") return ompKeybindings();
	return undefined;
}

export interface DialogComponent {
	render(width: number): string[];
	handleInput?(data: string): void;
	invalidate(): void;
}

export type DialogFactory = (tui: unknown, theme: unknown, keybindings: unknown, done: (result: unknown) => void) => DialogComponent;

const PLAIN_THEME = { fg: (_c: string, t: string) => t, bold: (t: string) => t };

/**
 * Installs a `ui.custom` that opens each dialog with the next key script, records the first render of every dialog in
 * `rendered` (ANSI stripped), and resolves with whatever the dialog passes to `done`. Past the last script the
 * dialog gets Escape. Returns how many times `custom` ran.
 */
export function driveDialogs(h: Harness, scripts: Key[][], rendered: string[], opts: DriveOptions = {}): { opened: () => number } {
	let opened = 0;
	h.ctx.ui.custom = async (factory: unknown) => {
		opened++;
		const keys = scripts.shift() ?? [ESCAPE];
		const filler = { render: () => ["x", "x", "x"], invalidate() {} };
		const tui: { requestRender(): void; terminal?: { rows: number; columns: number }; children?: unknown[] } = opts.layout
			? { requestRender() {}, terminal: { rows: 200, columns: 80 }, children: [filler] }
			: {
					requestRender() {
						if (opts.requestRenderThrows) throw new Error("render loop gone");
					},
				};
		return new Promise((resolve) => {
			const component = (factory as DialogFactory)(tui, opts.theme ?? PLAIN_THEME, keybindingsFor(opts.keybindings ?? "none"), resolve);
			tui.children?.push(component);
			// A host does not reject its custom() promise when a component throws: it logs or draws an error row and goes
			// on. These calls swallow a throw the same way, so a dialog that does not guard itself hangs the ask.
			const draw = (): string[] => {
				try {
					return component.render(80).map((l) => l.replace(ANSI, ""));
				} catch {
					return [];
				}
			};
			rendered.push(draw().join("\n"));
			for (const k of keys) {
				const data = typeof k === "function" ? k(draw()) : k;
				try {
					component.handleInput?.(data);
				} catch {
					// swallowed, as a host does
				}
			}
		});
	};
	return { opened: () => opened };
}

/** SGR click (button `b`, press `M` or release `m`) on the option labelled `label`, below the 3-line filler of `layout`. */
export const click =
	(label: string, b = 0, kind: "M" | "m" = "M") =>
	(lines: string[]): string => {
		const i = lines.findIndex((l) => l.trim() === `→ ${label}` || l.trim() === label);
		if (i < 0) throw new Error(`option ${label} not rendered`);
		return `\x1b[<${b};5;${3 + i + 1}${kind}`;
	};
