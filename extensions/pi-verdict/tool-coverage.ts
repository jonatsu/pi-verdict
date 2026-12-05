import { hasCallShape, MUTATING_TOOL_NAMES, OBSERVING_TOOL_NAMES } from "./access.ts";
import { isCommandTool } from "./command-call.ts";

// ============================================================================
// Tool coverage: session-start checks of the host's tools against what the adapter models
// ============================================================================

/** Side-effecting tools that the starter `tools` list (`DEFAULT_ALLOWED_TOOLS` in `config.ts`) leaves out by default
 *  without saying why. A user who lists one in `tools` gets a one-time session_start warning, not a quiet classifier
 *  bypass for persistent-memory writes. */
const SIDE_EFFECTING_TOOL_NAMES: ReadonlySet<string> = new Set(["learn", "memory_edit", "retain"]);

/** Session-start coverage report signal fields, kept in lockstep with the
 *  adapter's own mutation triggers — `toolAccess`'s `readStringField`/`readStringArrayField`
 *  calls read `path`, `_path`, `paths`, `input`, `_input`, `code`, `command`; `content` is an
 *  additional signal — omp's own `write = {path, content?}` — not itself extracted as a target).
 *  A schema exposing none of these will stay gray/classifier-only forever; one exposing a
 *  matching field name under an unrecognized JSON-Schema type is a field the adapter cannot
 *  read (it silently treats the field as absent). */
const COVERAGE_SIGNAL_FIELDS = ["path", "_path", "paths", "input", "_input", "code", "command", "content"] as const;
/** Expected top-level JSON-Schema `type` keyword per signal field — `paths` is the only array. */
const COVERAGE_SIGNAL_FIELD_TYPE: Readonly<Record<(typeof COVERAGE_SIGNAL_FIELDS)[number], string>> = {
	path: "string",
	_path: "string",
	paths: "array",
	input: "string",
	_input: "string",
	code: "string",
	command: "string",
	content: "string",
};

/** Minimal local shape of what the coverage report needs from a host tool (zero-dependency
 *  constraint: not imported) — `ToolInfo.parameters` is a TypeBox `TSchema`, whose
 *  `.properties` carries each declared field's own schema for an object schema. */
export interface CoverageToolInfo {
	name: string;
	parameters?: { properties?: Record<string, { type?: unknown }> };
}

/** Schema-driven session_start coverage report. The adapter is payload-keyed and session_start
 *  has no payload to run it on, so this inspects each ACTIVE tool's declared schema instead. Only tools outside the user's `tools`
 *  allowlist and outside the adapter's known observing/mutating/command names are examined —
 *  everything else is already graded. `noFields`: a schema exposing none of
 *  COVERAGE_SIGNAL_FIELDS — the tool will stay gray/classifier-only forever. `untyped`: a
 *  schema field matching a signal name under a JSON-Schema `type` the adapter's
 *  string/string-array readers do not recognize (today silently treated as absent). A future
 *  host tool then surfaces here instead of a silent gap. */
export function toolCoverageReport(
	allTools: readonly CoverageToolInfo[],
	activeNames: ReadonlySet<string>,
	userTools: readonly string[],
): { noFields: string[]; untyped: Array<{ tool: string; field: string }> } {
	const userToolSet = new Set(userTools);
	const noFields: string[] = [];
	const untyped: Array<{ tool: string; field: string }> = [];
	for (const tool of allTools) {
		if (!activeNames.has(tool.name) || userToolSet.has(tool.name)) continue;
		if (OBSERVING_TOOL_NAMES.has(tool.name) || MUTATING_TOOL_NAMES.has(tool.name) || isCommandTool(tool.name)) continue;
		const properties = tool.parameters?.properties;
		if (!properties || typeof properties !== "object") {
			noFields.push(tool.name);
			continue;
		}
		let anyField = false;
		for (const field of COVERAGE_SIGNAL_FIELDS) {
			if (!Object.hasOwn(properties, field)) continue;
			anyField = true;
			if (properties[field]?.type !== COVERAGE_SIGNAL_FIELD_TYPE[field]) untyped.push({ tool: tool.name, field });
		}
		if (!anyField) noFields.push(tool.name);
	}
	return { noFields, untyped };
}

/** One-time session_start warning, or null: `tools` names a path or command tool, which the rule layer never
 *  exempts by name, so the entry has no effect and its calls still reach the classifier. */
export function shapedToolsWarning(userTools: readonly string[]): string | null {
	const hit = userTools.filter(hasCallShape);
	if (hit.length === 0) return null;
	return `pi-verdict: tools lists ${hit.join(", ")}, which the gate reads by path or command; those entries are ignored, so write an allow rule instead`;
}

/** One-time session_start warning: a known side-effecting tool
 *  (persistent-memory writes) listed in the user's `tools` exact-name allowlist bypasses the
 *  classifier entirely for every call. The consumer's choice stays theirs — this just stops
 *  the gate being silent about it. */
export function sideEffectingToolsWarning(userTools: readonly string[]): string | null {
	const hit = userTools.filter((t) => SIDE_EFFECTING_TOOL_NAMES.has(t));
	if (hit.length === 0) return null;
	return `pi-verdict: tools lists side-effecting tool(s) ${hit.join(", ")} — calls bypass the classifier entirely (persistent-memory writes get no further scrutiny)`;
}
