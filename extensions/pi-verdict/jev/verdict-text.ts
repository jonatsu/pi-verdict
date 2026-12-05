import { CONCERNS, JEV_CHOICES, type JevChoice } from "./questions.ts";

interface DecisionAnswer {
	choice?: unknown;
	probabilities?: unknown;
	confidence?: unknown;
}

/** Validates the `verdict` answer and synthesizes the contract text (`<verdict>…</verdict>` plus a one-line
 *  reason). Any malformed shape throws, and the classifier's fail-closed path owns the fallout. The reason is
 *  user-facing (block reasons, ask dialogs): plain percentages, no internal notation. Confidence is required
 *  (#63): the decisions contract guarantees it on choice answers, so its absence is contract drift and fails
 *  closed, and the cascade's confidence gate depends on the segment always being present. The optional
 *  ` — concern: <label>` segment comes from the `concern` answer; it is cosmetic, so a missing, malformed,
 *  unknown or `none` answer omits it and never throws. */
export function verdictText(parsed: unknown): string {
	const answer = (parsed as { answers?: { verdict?: DecisionAnswer } })?.answers?.verdict;
	const choice = String(answer?.choice ?? "")
		.trim()
		.toLowerCase();
	if (!JEV_CHOICES.includes(choice as JevChoice)) {
		throw new Error(`jev adapter: malformed verdict answer (choice=${JSON.stringify(answer?.choice) ?? "missing"})`);
	}
	const conf = answer?.confidence;
	if (typeof conf !== "number" || !Number.isFinite(conf)) {
		throw new Error(`jev adapter: verdict answer missing numeric confidence (confidence=${JSON.stringify(conf) ?? "missing"})`);
	}
	const probs = (answer?.probabilities ?? {}) as Record<string, unknown>;
	const pct = (n: unknown): string => `${Math.round((typeof n === "number" && Number.isFinite(n) ? n : 0) * 100)}%`;
	const rest = JEV_CHOICES.filter((v) => v !== choice)
		.map((v) => `${v} ${pct(probs[v])}`)
		.join(", ");
	// The confidence segment floors instead of rounding: the cascade gate parses it back with a strict-below
	// threshold, and overstating 49.6% as 50% would slip past a 50 gate. The 1e-9 epsilon only absorbs
	// floating-point representation error (0.29 * 100 = 28.999…).
	const concernKey = String((parsed as { answers?: { concern?: DecisionAnswer } })?.answers?.concern?.choice ?? "")
		.trim()
		.toLowerCase();
	const concern =
		Object.hasOwn(CONCERNS, concernKey) && concernKey !== "none" ? ` — concern: ${CONCERNS[concernKey as keyof typeof CONCERNS][0]}` : "";
	return `<verdict>${choice}</verdict> jev: ${choice} ${pct(probs[choice])} (confidence ${Math.floor(conf * 100 + 1e-9)}%; ${rest})${concern}`;
}

export interface JevReason {
	choice: "allow" | "ask" | "deny";
	/** integer percentages as printed in the reason; absent verdicts are 0 */
	probabilities: Record<"allow" | "ask" | "deny", number>;
	confidence: number;
	/** display label of the concern segment, null when absent */
	concern: string | null;
	/** the reason with the jev segment removed, trimmed (e.g. demotion / autoDeny suffixes); "" when nothing else */
	rest: string;
}

/** Parses a `verdictText` reason back into its parts. Returns null for any non-jev reason, since LLM classifiers
 *  emit free text. Unanchored, so suffixes appended by the cascade (confidence demotion, autoDeny) survive in
 *  `rest`. Format pinned by tests/jev-adapter.test.ts. */
export function parseJevReason(reason: string): JevReason | null {
	const m =
		/jev: (allow|ask|deny) (\d+)% \(confidence (\d+)%; (allow|ask|deny) (\d+)%(?:, (allow|ask|deny) (\d+)%)?\)(?: — concern: ([a-z]+(?: [a-z]+)*))?/.exec(
			reason,
		);
	if (!m) return null;
	const probabilities: Record<JevChoice, number> = { allow: 0, ask: 0, deny: 0 };
	probabilities[m[1] as JevChoice] = Number(m[2]);
	probabilities[m[4] as JevChoice] = Number(m[5]);
	if (m[6]) probabilities[m[6] as JevChoice] = Number(m[7]);
	return {
		choice: m[1] as JevChoice,
		probabilities,
		confidence: Number(m[3]),
		concern: m[8] ?? null,
		rest: (reason.slice(0, m.index) + reason.slice(m.index + m[0].length)).trim(),
	};
}

/** Parses the confidence back out of a `verdictText` reason (#63). Returns null for any non-jev reason, whose
 *  gate is ask or fail-closed only. A jev reason always carries the segment. */
export function parseJevConfidence(reason: string): number | null {
	return parseJevReason(reason)?.confidence ?? null;
}
