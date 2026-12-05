// ============================================================================
// One-segment glob matching: linear in the name's length times the pattern's, never exponential
// ============================================================================

/** One element of a one-segment glob: a run of `*`, or a test for a single character. */
export type GlobToken = { readonly kind: "star" } | { readonly kind: "char"; readonly test: (c: string) => boolean };

/** How a glob is read. `exact` models bash's default: case-sensitive, and a backslash or a `[` inside a bracket
 *  expression is a form the gate does not model. `superset` matches everything `exact` does, ignoring case, and
 *  reads those two forms as plain characters; a caller that grades what a glob may open uses it, because the
 *  agent's shell replays the user's `shopt` settings (`nocaseglob`). */
export type GlobMode = "exact" | "superset";

/** Whether a character counts as `member` once case is ignored. */
const sameIgnoringCase = (ch: string, member: string): boolean => ch === member || ch.toLowerCase() === member.toLowerCase();

/** Parses a one-segment glob: `*`, `?` and a bracket expression (`[abc]`, `[a-z]`, `[!x]`, `[^x]`). Returns
 *  null for a form the mode does not model: an unclosed bracket, a character class (`[[:alpha:]]`) and a reversed
 *  range in both modes, and in `exact` mode also a backslash. A `]` right after `[` or `[!` is a member. */
export function globTokens(pattern: string, mode: GlobMode): GlobToken[] | null {
	const fold = mode === "superset";
	const same = (ch: string, member: string): boolean => (fold ? sameIgnoringCase(ch, member) : ch === member);
	const within = (ch: string, lo: string, hi: string): boolean =>
		fold ? [ch, ch.toLowerCase(), ch.toUpperCase()].some((v) => v >= lo && v <= hi) : ch >= lo && ch <= hi;
	const tokens: GlobToken[] = [];
	for (let k = 0; k < pattern.length; k++) {
		const c = pattern[k];
		if (c === "\\" && !fold) return null;
		if (c === "*") {
			if (tokens.at(-1)?.kind !== "star") tokens.push({ kind: "star" });
		} else if (c === "?") tokens.push({ kind: "char", test: () => true });
		else if (c === "[") {
			let j = k + 1;
			const negate = pattern[j] === "!" || pattern[j] === "^";
			if (negate) j++;
			const members: [string, string][] = [];
			for (let first = true; j < pattern.length && (first || pattern[j] !== "]"); first = false) {
				if (pattern[j] === "[" && (!fold || /[:=.]/.test(pattern[j + 1] ?? ""))) return null;
				if (pattern[j] === "\\" && !fold) return null;
				const ranged = pattern[j + 1] === "-" && pattern[j + 2] !== undefined && pattern[j + 2] !== "]";
				const range: [string, string] = ranged ? [pattern[j], pattern[j + 2]] : [pattern[j], pattern[j]];
				if (range[0] > range[1]) return null;
				members.push(range);
				j += ranged ? 3 : 1;
			}
			if (j >= pattern.length) return null;
			tokens.push({
				kind: "char",
				test: (ch) => negate !== members.some(([lo, hi]) => (lo === hi ? same(ch, lo) : within(ch, lo, hi))),
			});
			k = j;
		} else tokens.push({ kind: "char", test: (ch) => same(ch, c) });
	}
	return tokens;
}

/** Whether a name matches glob tokens. Greedy, backtracking only to the last star, so the cost is bounded by
 *  the name's length times the pattern's, never exponential. */
export function globMatches(tokens: readonly GlobToken[], name: string): boolean {
	let t = 0;
	let s = 0;
	let star = -1;
	let resume = 0;
	while (s < name.length) {
		const token = tokens[t];
		if (token?.kind === "char" && token.test(name[s])) {
			t++;
			s++;
		} else if (token?.kind === "star") {
			star = t++;
			resume = s;
		} else if (star !== -1) {
			t = star + 1;
			s = ++resume;
		} else return false;
	}
	while (tokens[t]?.kind === "star") t++;
	return t === tokens.length;
}
