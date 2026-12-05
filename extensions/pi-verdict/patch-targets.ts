// ============================================================================
// Patch targets: the file paths a hashline or apply-patch payload names
// ============================================================================

/** Hashline header tag: `#` + exactly 4 hex digits, anchored at the end of the
 *  trimmed header body. Mirrors omp's `normalizeHashlineHeaderPath` (18.6.1),
 *  reimplemented here so the gate imports nothing from the host. */
const HASHLINE_TAG_RE = /#[0-9a-fA-F]{4}$/;

/** Strip a trailing hashline tag, then one layer of matching quotes, from a
 *  trimmed header body. `null` for an empty body (mirrors omp's
 *  `normalizeHashlineHeaderPath`). */
function stripHashlineTagAndQuotes(trimmedBody: string): string | null {
	if (!trimmedBody) return null;
	const tag = HASHLINE_TAG_RE.exec(trimmedBody);
	return unquoteHashlinePath(tag ? hostTrim(trimmedBody.slice(0, tag.index)) : trimmedBody);
}

/** One layer of matching quotes removed; null for an empty text. */
function unquoteHashlinePath(raw: string): string | null {
	if (raw.length < 2) return raw.length > 0 ? raw : null;
	const first = raw[0];
	const last = raw[raw.length - 1];
	if ((first === '"' || first === "'") && first === last) return raw.slice(1, -1);
	return raw;
}

/** A stand-in where the tag belongs (`#AUTO`, `#????`, `#0`, a bare `#`): one short word of no path
 *  characters at the end of a header body. omp parses such a header as the untagged path. */
const HASHLINE_PLACEHOLDER_TAG_RE = /#[^\s#./\\:[\]]{0,16}\s*$/;

/** The leading apply-patch noise omp drops from a header path (`*** Update File: `, `Add file:`, bare
 *  asterisks), so `[*** Update File: a.ts#1A2B]` edits `a.ts`. Matches the same text as omp's
 *  expression with the optional `file`/`to` word grouped with its trailing run, which keeps matching
 *  linear on a long run of punctuation. */
const HASHLINE_PATH_NOISE_RE = /^\*{0,3}\s*(?:(?:update|add|delete|move)[^A-Za-z0-9]*(?:(?:file|to)[^A-Za-z0-9]*)?:)?\s*\*{0,3}\s*/i;

/** Every path a trimmed header body can name: the body with a 4-hex tag stripped, which is also the
 *  raw spelling when no tag follows, the path in front of a trailing placeholder tag, and each of
 *  these without apply-patch noise. The host peels tag, quotes and noise in an order that depends on
 *  the shape, so the gate grades every order; a form the host would not pick only adds scrutiny.
 *  A well-formed header yields one path. Mirrors omp's `recover_header` (18.12.6). */
function hashlineHeaderPaths(trimmedBody: string): string[] {
	const forms = new Set<string>();
	const addTagForms = (body: string): void => {
		const tagless = stripHashlineTagAndQuotes(body);
		if (tagless) forms.add(tagless);
		const placeholder = HASHLINE_PLACEHOLDER_TAG_RE.exec(body);
		const untagged = placeholder ? unquoteHashlinePath(hostTrim(body.slice(0, placeholder.index))) : null;
		if (untagged) forms.add(untagged);
	};
	addTagForms(trimmedBody);
	addTagForms(trimmedBody.replace(HASHLINE_PATH_NOISE_RE, ""));
	for (const form of [...forms]) {
		const clean = form.replace(HASHLINE_PATH_NOISE_RE, "");
		if (clean) forms.add(clean);
	}
	return [...forms];
}

/** Whitespace as Rust's `trim` counts it, which omp's header parser uses: JavaScript's `\s` plus U+0085
 *  (NEL). Scanned by index, so trimming is linear. */
const isHostSpace = (ch: string | undefined): boolean => ch !== undefined && (ch === "\u0085" || /\s/.test(ch));

function hostTrimEnd(text: string): string {
	let end = text.length;
	while (end > 0 && isHostSpace(text[end - 1])) end--;
	return text.slice(0, end);
}

function hostTrim(text: string): string {
	let start = 0;
	while (start < text.length && isHostSpace(text[start])) start++;
	return hostTrimEnd(text.slice(start));
}

/** The patch envelope markers omp consumes around a hashline header. */
const HASHLINE_ENVELOPE_MARKERS = ["*** Begin Patch", "*** End Patch", "*** Abort"] as const;

/** The row with leading bracketed envelope markers removed, closed (`[*** Begin Patch] [a#1A2B]`) or
 *  unclosed (`[*** Begin Patch [a#1A2B]`), repeatedly; a row that is only markers comes back as the
 *  last bare marker, and a row without one is returned unchanged. Scans by index, so it runs in
 *  linear time. Mirrors omp's `unbracket_envelope_markers` (18.12.6). */
function unbracketEnvelopeMarkers(line: string): string {
	let at = 0;
	for (;;) {
		if (line[at] !== "[") return line.slice(at);
		let inner = at + 1;
		while (inner < line.length && isHostSpace(line[inner])) inner++;
		const marker = HASHLINE_ENVELOPE_MARKERS.find((m) => line.startsWith(m, inner));
		if (marker === undefined) return line.slice(at);
		let tail = inner + marker.length;
		while (tail < line.length && isHostSpace(line[tail])) tail++;
		if (line[tail] === "]") tail++;
		while (tail < line.length && isHostSpace(line[tail])) tail++;
		if (tail >= line.length) return marker;
		at = tail;
	}
}

/** Unwrap a hashline-wrapped `[path#TAG]` value (`write` may carry one) to the
 *  inner path; anything outside the strict bracket shape returns unchanged —
 *  same contract as omp's `unwrapHashlineHeaderPath` (18.12.6), which trims the end first. */
export function unwrapHashlineHeaderPath(value: string): string {
	const trimmed = hostTrimEnd(value);
	if (!trimmed.startsWith("[") || !trimmed.endsWith("]")) return value;
	return stripHashlineTagAndQuotes(hostTrim(trimmed.slice(1, -1))) ?? value;
}

/** Parses hashline file headers (`[PATH]`/`[PATH#TAG]`, legacy `¶PATH`) and `MV
 *  DEST` op lines (hashline mode) plus apply-patch `*** Add/Update/Delete
 *  File:`/`*** Move to:` lines (apply_patch mode) from the SAME patch text — a
 *  payload is never pre-classified by mode name, so this recognizes whichever
 *  grammar the text actually carries. An unrecognized ("sloppy") payload yields
 *  no targets, which is what keeps it opaque. The move destination is a write
 *  and the source stays a target too (the move deletes it there). */
export function parseHashlineTargets(text: string): string[] {
	const targets: string[] = [];
	const stripped = text.startsWith("\uFEFF") ? text.slice(1) : text;
	for (const raw of stripped.split("\n")) {
		// omp trims the line end before it reads a header, so `[path#TAG] ` is still a header.
		const line = hostTrimEnd(raw);
		// A header behind bracketed envelope markers is graded peeled and as written.
		const peeled = unbracketEnvelopeMarkers(line);
		let isHeader = false;
		for (const row of peeled === line ? [line] : [peeled, line]) {
			if (!row.startsWith("[") || !row.endsWith("]")) continue;
			targets.push(...hashlineHeaderPaths(hostTrim(row.slice(1, -1))));
			isHeader = true;
		}
		if (isHeader) continue;
		const legacy = line.trimStart();
		if (legacy.startsWith("¶")) {
			let i = 0;
			while (i < legacy.length && legacy[i] === "¶") i++;
			const body = stripHashlineTagAndQuotes(legacy.slice(i).trim());
			if (body) targets.push(body);
			continue;
		}
		const mv = /^MV\s+(.+)$/.exec(line.trim());
		if (mv?.[1].trim()) {
			targets.push(mv[1].trim());
			continue;
		}
		// omp trims both ends of an apply-patch hunk header, so an indented one is still a header.
		const hunk = hostTrim(raw);
		for (const prefix of ["*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "]) {
			if (hunk.startsWith(prefix) && hunk.slice(prefix.length).trim()) {
				targets.push(hunk.slice(prefix.length).trim());
				break;
			}
		}
	}
	return targets;
}
