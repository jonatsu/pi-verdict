// ============================================================================
// Keys of the ask dialog: host keybindings first, fixed keys always
// ============================================================================

/** What a key press asks the dialog to do. */
export type DialogAction = "up" | "down" | "confirm" | "cancel";

const CONFIRM_BINDING = "tui.select.confirm";
const CANCEL_BINDING = "tui.select.cancel";

/** The host keybinding that drives each action, by the id both hosts use, in the order they are tried. */
const ACTION_BINDINGS: ReadonlyArray<readonly [DialogAction, string]> = [
	["up", "tui.select.up"],
	["down", "tui.select.down"],
	["confirm", CONFIRM_BINDING],
	["cancel", CANCEL_BINDING],
];

/** Keys that work whatever the host binds: Enter, Escape and the arrows in the forms both hosts send, and `k` and `j`. They only
 *  move the selection, confirm the highlighted choice, or cancel, so no rebinding can lock the user out. */
const FIXED_KEYS: ReadonlyMap<string, DialogAction> = new Map<string, DialogAction>([
	["\r", "confirm"],
	["\n", "confirm"],
	["\x1b[13u", "confirm"],
	["\x1b", "cancel"],
	["\x1b[27u", "cancel"],
	["\x03", "cancel"],
	["\x1b[A", "up"],
	["\x1bOA", "up"],
	["\x1b[B", "down"],
	["\x1bOB", "down"],
	["k", "up"],
	["j", "down"],
]);

/** Raw terminal input of the keys the default and common bindings use, as the key ids omp matches on. */
const RAW_TO_KEY_ID: ReadonlyMap<string, string> = new Map([
	["\r", "enter"],
	["\n", "enter"],
	["\x1b", "escape"],
	["\t", "tab"],
	[" ", "space"],
	["\x1b[A", "up"],
	["\x1bOA", "up"],
	["\x1b[B", "down"],
	["\x1bOB", "down"],
	["\x1b[C", "right"],
	["\x1bOC", "right"],
	["\x1b[D", "left"],
	["\x1bOD", "left"],
	["\x1b[13u", "enter"],
	["\x1b[27u", "escape"],
]);

/** The host keybindings manager, as far as the dialog reads it. pi's `KeybindingsManager` has `matches(rawInput, id)`
 *  and `getKeys(id)`. omp 19's has `matchesId(keyId, id)` and `keysFor(id)`; its `matches` takes a decoded key event,
 *  so it never matches raw input and is left alone. */
export interface DialogKeybindings {
	readonly matches?: unknown;
	readonly getKeys?: unknown;
	readonly matchesId?: unknown;
	readonly keysFor?: unknown;
}

/** Narrows the value a `ui.custom` factory receives as `keybindings`; anything else means no host bindings. */
export function keybindingsOf(value: unknown): DialogKeybindings {
	return typeof value === "object" && value !== null ? value : {};
}

/** The key id omp would decode `data` to, for the keys a binding commonly uses; undefined for anything else. */
function keyIdOf(data: string): string | undefined {
	const known = RAW_TO_KEY_ID.get(data);
	if (known !== undefined) return known;
	if (/^[\x20-\x7e]$/.test(data)) return data.toLowerCase();
	const ctrl = data.length === 1 ? data.charCodeAt(0) : 0;
	return ctrl >= 1 && ctrl <= 26 ? `ctrl+${String.fromCharCode(96 + ctrl)}` : undefined;
}

/** Whether the host binds `data` to the keybinding `id`. A host throw counts as no match: the fixed keys remain. */
function hostMatches(kb: DialogKeybindings, data: string, id: string): boolean {
	try {
		if (typeof kb.matches === "function" && kb.matches(data, id) === true) return true;
		const keyId = keyIdOf(data);
		return keyId !== undefined && typeof kb.matchesId === "function" && kb.matchesId(keyId, id) === true;
	} catch {
		return false;
	}
}

/** The action a key press means, or undefined. The host's bindings are asked first, then the fixed keys. */
export function actionOf(data: string, kb: DialogKeybindings): DialogAction | undefined {
	for (const [action, binding] of ACTION_BINDINGS) {
		if (hostMatches(kb, data, binding)) return action;
	}
	return FIXED_KEYS.get(data);
}

/** Glyphs for the key names the hint line shows. */
const KEY_GLYPHS: ReadonlyMap<string, string> = new Map([
	["up", "↑"],
	["down", "↓"],
	["left", "←"],
	["right", "→"],
	["enter", "⏎"],
	["return", "⏎"],
	["escape", "esc"],
	["tab", "⇥"],
	["space", "␣"],
]);

/** The first key the host binds to `id`, as a hint glyph; the fallback name when the host lists none or throws. */
function firstKey(kb: DialogKeybindings, id: string, fallback: string): string {
	let keys: unknown;
	try {
		if (typeof kb.getKeys === "function") keys = kb.getKeys(id);
		else if (typeof kb.keysFor === "function") keys = kb.keysFor(id);
	} catch {
		keys = undefined;
	}
	const first = Array.isArray(keys) ? keys[0] : undefined;
	const name = typeof first === "string" && first !== "" ? first : fallback;
	return KEY_GLYPHS.get(name) ?? name;
}

/** The plain text of the hint line under the options: what moves, confirms and cancels, in the host's own keys. */
export function keyHintText(kb: DialogKeybindings): string {
	const confirm = firstKey(kb, CONFIRM_BINDING, "enter");
	const cancel = firstKey(kb, CANCEL_BINDING, "escape");
	return `↑↓ navigate  ${confirm} select  ${cancel} cancel`;
}
