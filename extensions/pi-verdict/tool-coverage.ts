import { MUTATING_TOOL_NAMES, OBSERVING_TOOL_NAMES } from "./access.ts";
import { isCommandTool } from "./command-call.ts";
import { COVERAGE_SIGNAL_FIELD_TYPE, COVERAGE_SIGNAL_FIELDS, SIDE_EFFECTING_TOOL_NAMES } from "./config.ts";

// ============================================================================
// Tool coverage: session-start checks of the host's tools against what the adapter models
// ============================================================================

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

/** One-time session_start warning: a known side-effecting tool
 *  (persistent-memory writes) listed in the user's `tools` exact-name allowlist bypasses the
 *  classifier entirely for every call. The consumer's choice stays theirs — this just stops
 *  the gate being silent about it. */
export function sideEffectingToolsWarning(userTools: readonly string[]): string | null {
	const hit = userTools.filter((t) => SIDE_EFFECTING_TOOL_NAMES.has(t));
	if (hit.length === 0) return null;
	return `pi-verdict: tools lists side-effecting tool(s) ${hit.join(", ")} — calls bypass the classifier entirely (persistent-memory writes get no further scrutiny)`;
}
