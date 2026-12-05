import { isOmpHost } from "../jev-adapter.ts";
import { classifyPath } from "./floor.ts";
import { type FloorOverrides, NO_OVERRIDES } from "./floor-overrides.ts";
import type { RuleResult } from "./shell.ts";

// ============================================================================
// Target grading: omp `xd://` devices by device, every other target by path sensitivity
// ============================================================================

/** The host the gate runs in. Only omp registers internal URL schemes such as `xd://`; pi opens the same
 *  text as a relative path. */
export type HostKind = "omp" | "pi";

/** Returns `omp` for an extension API that `isOmpHost` recognizes, else `pi`. */
export function hostKindOf(pi: object): HostKind {
	return isOmpHost(pi) ? "omp" : "pi";
}

const DEVICE_URL = /^xd:\/\//i;

/** Matches the device URLs omp serves: `xd://`, `xd://<device>` and `xd://<device>/<topic>`, each name
 *  free of `/`, `?` and `#`. */
const DEVICE_TARGET = /^xd:\/\/([^/?#]*)(?:\/([^/?#]+))?$/i;

/** omp devices whose write runs host code (apply or discard a staged preview, submit a plan, file a tool
 *  report) without a nested tool call for the gate to see. */
const UNDISPATCHED_DEVICES: ReadonlySet<string> = new Set(["resolve", "reject", "propose", "report_issue"]);

/** Matches a device name that WHATWG URL parsing leaves as written: no credentials, port, whitespace or
 *  control characters that omp's `new URL(...).href` would drop to reach another device. */
const PLAIN_DEVICE_NAME = /^[A-Za-z0-9_-]+$/;

/** True for an `xd://` URL in any scheme case; on omp it names a tool device. */
export function isDeviceUrl(target: string): boolean {
	return DEVICE_URL.test(target);
}

/** Grades an omp `xd://` device URL, which names no file: a read returns generated documentation, and a
 *  write runs the named tool as its own gated tool call, so both are a rule allow. A write to a device
 *  that runs host code directly, a URL the host rejects, or a name outside `PLAIN_DEVICE_NAME` (which
 *  URL parsing may rewrite into an excluded device) stays gray for the classifier
 *  (research/2026-10-25-xd-device-dispatch.md, ADR-0009). */
function classifyDeviceUrl(rawPath: string, isWrite: boolean): RuleResult {
	const gray: RuleResult = { verdict: "gray", reason: "host tool device URL, not a file path" };
	const target = DEVICE_TARGET.exec(rawPath);
	if (target === null) return gray;
	const [, name, topic] = target;
	if (isWrite && (topic !== undefined || !PLAIN_DEVICE_NAME.test(name) || UNDISPATCHED_DEVICES.has(name.toLowerCase()))) return gray;
	return { verdict: "allow", rule: "device" };
}

/** Grades one target: an `xd://` URL on omp by its device, everything else by its path. Off omp an `xd://`
 *  target is a relative path to pi, so its path grade stands, but its allow turns gray: a missed omp
 *  detection must not turn a device write into a silent in-project allow. */
function gradeTarget(
	rawPath: string,
	cwd: string,
	isWrite: boolean,
	floorOn: boolean,
	host: HostKind,
	overrides: FloorOverrides,
): RuleResult {
	if (!isDeviceUrl(rawPath)) return classifyPath(rawPath, cwd, isWrite, floorOn, overrides);
	if (host === "omp") return classifyDeviceUrl(rawPath, isWrite);
	const grade = classifyPath(rawPath, cwd, isWrite, floorOn, overrides);
	return grade.verdict === "allow" ? { verdict: "gray", reason: "xd:// target outside omp, not graded as a project path" } : grade;
}

/** Grades every mutating target through classifyPath's existing write tiers
 *  (S0/S1/S3/S2, kernelWalk per target, the unresolved-write fail-closed
 *  branch per target): deny on the first tier hit (first target wins); the
 *  in-cwd allowance fires only when at least one target exists and EVERY
 *  target sits in-cwd; any remaining S2/outside-cwd target grades gray.
 *  A single target gets exactly its `classifyPath` verdict; this only combines N results. */
export function classifyWrites(
	targets: string[],
	cwd: string,
	floorOn: boolean,
	host: HostKind,
	overrides: FloorOverrides = NO_OVERRIDES,
): RuleResult {
	const results = targets.map((t) => gradeTarget(t, cwd, true, floorOn, host, overrides));
	const deny = results.find((r) => r.verdict === "deny");
	if (deny) return deny;
	if (results.every((r) => r.verdict === "allow"))
		return withLifted({ verdict: "allow", rule: sharedRule(results, "path-write") }, results);
	const gray = results.find((r) => r.verdict === "gray");
	return withLifted(gray ?? { verdict: "gray", reason: `write outside project directory (CWD): ${targets.join(", ")}` }, results);
}

/** Read-side analog of classifyWrites: the worst outcome wins (deny beats gray
 *  beats allow) so a list-split part cannot silently evade the floor either
 *  (over-extraction is the safe direction on both sides). */
export function classifyReads(
	targets: string[],
	cwd: string,
	floorOn: boolean,
	host: HostKind,
	overrides: FloorOverrides = NO_OVERRIDES,
): RuleResult {
	if (targets.length === 0) return { verdict: "allow", rule: "path-read" };
	const results = targets.map((t) => gradeTarget(t, cwd, false, floorOn, host, overrides));
	const deny = results.find((r) => r.verdict === "deny");
	if (deny) return deny;
	const gray = results.find((r) => r.verdict === "gray");
	return withLifted(gray ?? { verdict: "allow", rule: sharedRule(results, "path-read") }, results);
}

/** The rule id every target's allow shares, such as `device` for an omp device URL, else `fallback`. */
function sharedRule(results: readonly RuleResult[], fallback: string): string {
	const first = results[0]?.rule;
	return first !== undefined && results.every((r) => r.rule === first) ? first : fallback;
}

/** Returns a combined grade that keeps the first carried ask and every lifted id of the per-target grades. */
function withLifted(grade: RuleResult, parts: readonly RuleResult[]): RuleResult {
	const overridden = parts.flatMap((p) => p.overridden ?? []);
	if (overridden.length === 0) return grade;
	const carriedAsk = parts.find((p) => p.carriedAsk !== undefined)?.carriedAsk;
	return { ...grade, overridden, ...(carriedAsk ? { carriedAsk } : {}) };
}
