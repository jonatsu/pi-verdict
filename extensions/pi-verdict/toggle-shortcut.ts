// ============================================================================
// Master toggle shortcut: the config value's validation (registered by `master-switch.ts`)
//
// Same effect as the /automode command, with no confirmation dialog and no write back to the config (a write
// would blur the "edited by the user only" boundary). The footer is the only feedback; there is no notification.
// Default `ctrl+shift+a`: two modifiers make an accidental press unlikely, and `super` is avoided because it
// needs the Kitty keyboard protocol. null or an empty string disables the shortcut.
// ============================================================================

/** Default toggle shortcut: free in the main editor context, memorable meaning (A for Auto), hard to trigger accidentally. */
export const DEFAULT_TOGGLE_SHORTCUT = "ctrl+shift+a";

/** Key-name list (function and special keys; aligned with pi keybindings docs). */
const KEY_NAME_ALT =
	"f(?:[1-9]|1[0-2])|escape|esc|enter|return|tab|space|backspace|delete|insert|clear|home|end|pageup|pagedown|up|down|left|right";
const KEY_PRINTABLE = "[a-z0-9]|[-=`\\[\\];',./!@#$%^&*()_+|~{}:<>?]";
/**
 * Key-combination format validation: at least one modifier + any key, or a bare function/special key—
 * bare printable characters (e.g. “a”) are rejected because they hijack normal text input. The list is aligned with pi keybindings docs;
 * under the zero-dependency constraint, do not import pi's internal validation API; pi provides a fallback: conflicts with built-in keys are automatically skipped and reported.
 */
const KEY_COMBO_RE = new RegExp(`^(?:(?:ctrl|shift|alt|super)\\+)+(?:${KEY_NAME_ALT}|${KEY_PRINTABLE})$|^(?:${KEY_NAME_ALT})$`, "i");

/**
 * Parse toggleShortcut config: missing → default key; null/blank/wrong type → disabled;
 * invalid format → disabled + warning message (emitted via ctx at session_start, matching the skipped-regex pattern;
 * config errors do not fail silently, but also do not prevent the rest of the extension from working).
 */
export function resolveToggleShortcut(raw: unknown): { key: string | null; warning: string | null } {
	if (raw === undefined) return { key: DEFAULT_TOGGLE_SHORTCUT, warning: null };
	if (raw === null) return { key: null, warning: null };
	if (typeof raw !== "string") {
		return {
			key: null,
			warning: `toggleShortcut must be a pi key combo string (e.g. "${DEFAULT_TOGGLE_SHORTCUT}"), or null/empty to disable — got ${JSON.stringify(raw)}`,
		};
	}
	const s = raw.trim();
	if (!s) return { key: null, warning: null };
	if (!KEY_COMBO_RE.test(s)) {
		return {
			key: null,
			warning: `toggleShortcut "${raw}" is not a valid pi key combo (modifier+key, e.g. "${DEFAULT_TOGGLE_SHORTCUT}") — shortcut not registered; fix config/pi-verdict.json`,
		};
	}
	return { key: s, warning: null };
}
