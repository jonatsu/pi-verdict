// ============================================================================
// Text cleaning: what a model or a human may be shown of untrusted text
// ============================================================================

const MAX_ENTRY_CHARS = 1000;
/** The share of a capped entry kept from its start; the rest comes from its end. */
const TRUNCATION_HEAD_RATIO = 0.6;

/** Strips zero-width characters, which can hide injected text (#22). Separate from `sanitize` because the
 *  action line is exempt from its length cap. */
export function stripZeroWidth(text: string): string {
	return text.replace(/[\u200B-\u200D\u2060\uFEFF]/g, "");
}

/** Matches a PEM, PGP or OpenVPN static private-key block, through its END line or, when that is missing, the
 *  end of the text, and the private lines of a PuTTY key file. */
const PRIVATE_KEY_BLOCK =
	/-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V1)-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V1)-----|$)|Private-Lines: *\d+(?:\r?\n[A-Za-z0-9+/=]+)*/g;

/** Returns the text without zero-width characters and with every private-key block replaced by a marker,
 *  so key material never reaches a model (ADR-0013). Runs before any cut, which could drop a BEGIN line. */
export function cleanText(text: string): string {
	return stripZeroWidth(text).replace(PRIVATE_KEY_BLOCK, "[private key block redacted]");
}

/** Returns the text cleaned by `cleanText`, capped at `MAX_ENTRY_CHARS` by keeping its head and tail
 *  around a `…[truncated]…` marker. */
export function sanitize(text: string): string {
	const cleaned = cleanText(text);
	if (cleaned.length <= MAX_ENTRY_CHARS) return cleaned;
	const head = Math.floor(MAX_ENTRY_CHARS * TRUNCATION_HEAD_RATIO);
	const tail = MAX_ENTRY_CHARS - head;
	return `${cleaned.slice(0, head)}…[truncated]…${cleaned.slice(-tail)}`;
}

/** Escapes every line break a model may render as one: CR, LF and the Unicode separators U+2028, U+2029
 *  and U+0085 (#22). */
export function escapeLineBreaks(text: string): string {
	return text.replace(/[\r\n\u2028\u2029\u0085]/g, "\\n");
}

/** Returns a transcript line body: sanitized, with line breaks escaped so embedded text cannot forge a
 *  `User:` or tool line in the line-structured transcript (#22). */
export function transcriptSafe(text: string): string {
	return escapeLineBreaks(sanitize(text));
}
