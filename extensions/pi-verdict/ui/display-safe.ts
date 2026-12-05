// ============================================================================
// Terminal-injection defense for the ask dialog
// ============================================================================

/** Matches control, C1, bidi and zero-width characters, every one a way to hide or fake text on a terminal.
 *  Tab and newline are left out, and the dialog's wrapper handles them. */
const UNSAFE_DISPLAY_CHARS = /[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g;

/** Makes text the dialog prints verbatim safe to print: each control, bidi and zero-width character becomes a visible
 *  `\uXXXX` escape, so neither the agent nor a model can spoof the approval text or move the cursor. `\t` and `\n`
 *  survive, and `\r\n` becomes `\n`. Every string in the dialog that is not a fixed label goes through this. */
export function displaySafe(text: string): string {
	return text.replace(/\r\n/g, "\n").replace(UNSAFE_DISPLAY_CHARS, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}
