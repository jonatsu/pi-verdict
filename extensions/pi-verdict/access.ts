import * as path from "node:path";
import { commandText, isCommandTool } from "./command-call.ts";
import { toRuleForm } from "./floor.ts";
import { hostPathForms, isHostInternalUrl } from "./host-paths.ts";
import { parseHashlineTargets, unwrapHashlineHeaderPath } from "./patch-targets.ts";
import { expandTilde, kernelPath } from "./paths.ts";
import { isRecord } from "./untyped.ts";

// ============================================================================
// Tool-access adapter (ADR-0009): one host-agnostic model of what a tool call
// touches — built from the call's own payload alone, with no host import.
// Every file-tool consumer (user rules, denyPaths, the built-in floor,
// self-protection) grades "every target the payload names", not one path:
// a multi-header omp `edit` leaves `input.path` unset.
// ============================================================================

/** Known observing (read-only) and mutating (write) tool names; "everything
 *  else" is `direction: "unknown"` — not "unrecognized by the gate" but "not a
 *  known file-access tool" (bash/powershell grade through the separate command
 *  channel unchanged; eval/task/MCP tools fall here too). Adding a file tool
 *  means adding its name to one of these two sets. */
export const OBSERVING_TOOL_NAMES: ReadonlySet<string> = new Set(["read", "grep", "find", "ls", "glob", "ast_grep"]);
export const MUTATING_TOOL_NAMES: ReadonlySet<string> = new Set(["write", "edit", "ast_edit"]);
/** Scope tools: `path`/`paths` accept a directory/glob and the search covers a
 *  SUBTREE — an omitted path means the workspace root/cwd (#48), and the
 *  denyPaths compare is bidirectional (hitDenyPaths/hitOmpDir). */
const SCOPE_TOOL_NAMES: ReadonlySet<string> = new Set(["grep", "find", "ls", "glob", "ast_grep", "ast_edit"]);

/** Scope tools whose `path`/`paths` may carry a glob. `ls` takes a directory only. */
const GLOB_PATH_TOOL_NAMES: ReadonlySet<string> = new Set(["grep", "find", "glob", "ast_grep", "ast_edit"]);
const GLOB_METACHARACTER = /[*?[{]/;

/** The part of a glob path before the first segment that holds a metacharacter, with its trailing
 *  separator; a path that starts with a glob segment grades as the cwd. The whole subtree below
 *  the prefix is what the call can reach, so grading the prefix is the most the gate can say
 *  without expanding the glob. */
function globLiteralPrefix(target: string): string {
	const at = target.search(GLOB_METACHARACTER);
	if (at < 0) return target;
	const separators = path.sep === "\\" ? ["/", "\\"] : ["/"];
	const cut = Math.max(...separators.map((sep) => target.lastIndexOf(sep, at)));
	return cut < 0 ? "." : target.slice(0, cut + 1);
}

/** A known observing tool's access: only reads, so a payload target is never a write. */
export interface ObservingAccess {
	readonly direction: "observing";
	readonly reads: readonly string[];
	/** `reads` as the floor and the path layers must grade them. A glob-capable tool's target also contributes
	 *  its literal prefix (see globLiteralPrefix); every other target is unchanged. */
	readonly gradedReads: readonly string[];
	readonly scope: boolean;
	/** A glob-capable tool names a target with a glob metacharacter. The literal prefix cannot say
	 *  what such a target matches, so no rule layer may allow the call. */
	readonly globbed: boolean;
}

/** A known mutating tool's access (write/edit/ast_edit): only writes. */
export interface MutatingAccess {
	readonly direction: "mutating";
	readonly writes: readonly string[];
	/** `writes` as the floor and the path layers must grade them (see `ObservingAccess.gradedReads`). */
	readonly gradedWrites: readonly string[];
	/** The payload names no target at all: a deterministic ask (headless → deny). Only a known mutating
	 *  tool is opaque: the opaque ask exists to catch a file write whose target can't be found, which a tool
	 *  naming no file at all is not. */
	readonly opaque: boolean;
	readonly scope: boolean;
	/** As `ObservingAccess.globbed`. */
	readonly globbed: boolean;
}

/** The command or code text a tool outside the known sets carries in its payload. */
export interface InferredText {
	readonly kind: "command" | "code";
	readonly text: string;
}

/** A tool the gate does not model as a file tool (bash/powershell grade through the separate command channel;
 *  eval, task and MCP tools fall here too). It is never opaque, never a scope tool and never globbed. Whatever
 *  targets its payload yields still feed the deny-side layers. */
export interface UnknownAccess {
	readonly direction: "unknown";
	readonly reads: readonly string[];
	readonly writes: readonly string[];
	readonly gradedReads: readonly string[];
	readonly gradedWrites: readonly string[];
	/** What the payload's `code` or `command` field holds, or null when it has neither. */
	readonly inferred: InferredText | null;
}

/** One pure, host-agnostic model of what a tool call touches. A function of the
 *  call's own payload only; the one permitted exception is a version-targeted
 *  branch citing a specific documented host fact, never the development host's own state. */
export type ToolAccess = ObservingAccess | MutatingAccess | UnknownAccess;

function readStringField(input: Record<string, unknown>, key: string): string | null {
	const v = input[key];
	return typeof v === "string" && v.length > 0 ? v : null;
}
function readStringArrayField(input: Record<string, unknown>, key: string): string[] {
	const v = input[key];
	return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.length > 0) : [];
}
/** Patch-mode `edits[].rename` values are also targets: the structured `patch`
 *  edit mode (`{path, edits:[{op?, diff?, rename?}]}`) can rename a file as part
 *  of one section's edit. */
function readPatchRenameTargets(input: Record<string, unknown>): string[] {
	if (!Array.isArray(input.edits)) return [];
	const out: string[] = [];
	for (const e of input.edits) {
		if (isRecord(e)) {
			const rename = e.rename;
			if (typeof rename === "string" && rename) out.push(rename);
		}
	}
	return out;
}

/** code/command shape inference for a tool outside the known observing/mutating
 *  sets (payload shape, not the tool name). A shape-inferred
 *  `command` (e.g. `debug`'s DAP request) never enters `classifyBash` — every
 *  consumer of the inferred text stays scoped to known tool names. */
function inferUnknownShape(input: Record<string, unknown>): InferredText | null {
	const code = readStringField(input, "code");
	if (code !== null) return { kind: "code", text: code };
	const command = readStringField(input, "command");
	if (command !== null) return { kind: "command", text: command };
	return null;
}

/** True for a tool the gate reads by path or by command line: a user allow of its calls must grade their
 *  targets or operands, so naming it in `tools` never exempts it (ADR-0008). */
export function hasCallShape(toolName: string): boolean {
	return OBSERVING_TOOL_NAMES.has(toolName) || MUTATING_TOOL_NAMES.has(toolName) || isCommandTool(toolName);
}

/** `toolAccess(toolName, input): ToolAccess` — see the file banner above. */
export function toolAccess(toolName: string, input: Record<string, unknown>): ToolAccess {
	const scope = SCOPE_TOOL_NAMES.has(toolName);
	const rawPath = readStringField(input, "path") ?? readStringField(input, "_path");
	const unwrapped = rawPath !== null ? unwrapHashlineHeaderPath(rawPath) : null;
	const pathsField = readStringArrayField(input, "paths");
	const patchText = readStringField(input, "input") ?? readStringField(input, "_input");

	if (OBSERVING_TOOL_NAMES.has(toolName)) {
		const reads = new Set<string>();
		if (unwrapped !== null) reads.add(unwrapped);
		for (const p of pathsField) reads.add(p);
		const targets = [...reads];
		return {
			direction: "observing",
			reads: targets,
			gradedReads: gradedForms(toolName, targets),
			scope,
			globbed: hasGlobTarget(toolName, targets),
		};
	}
	if (MUTATING_TOOL_NAMES.has(toolName)) {
		const writes = new Set<string>();
		if (unwrapped !== null) writes.add(unwrapped);
		for (const p of pathsField) writes.add(p);
		for (const t of readPatchRenameTargets(input)) writes.add(t);
		// A host-derived or model-supplied path/paths is added to the target set above (for
		// deny-side grading) but never makes a call non-opaque: when patch text is present,
		// opaqueness is grammar-driven — only what the grammar itself recognizes counts, so a
		// sloppy/unrecognized payload stays opaque even if path/paths also names something
		// (a spoofed paths value must not rescue an unparseable patch). When no patch text
		// exists at all (replace/patch-mode edit, write), path/paths/rename ARE authoritative.
		let opaque: boolean;
		if (patchText !== null) {
			const parsed = parseHashlineTargets(patchText);
			for (const t of parsed) writes.add(t);
			opaque = parsed.length === 0;
		} else {
			opaque = writes.size === 0;
		}
		const targets = [...writes];
		return {
			direction: "mutating",
			writes: targets,
			gradedWrites: gradedForms(toolName, targets),
			opaque,
			scope,
			globbed: hasGlobTarget(toolName, targets),
		};
	}
	// unknown: never opaque, never mutating-by-shape. Whatever targets the payload yields
	// still feed the deny-side layers; otherwise the call is gray.
	const reads = new Set<string>();
	if (unwrapped !== null) reads.add(unwrapped);
	for (const p of pathsField) reads.add(p);
	const writes = new Set<string>();
	if (patchText !== null) for (const t of parseHashlineTargets(patchText)) writes.add(t);
	const readTargets = [...reads];
	const writeTargets = [...writes];
	return {
		direction: "unknown",
		reads: readTargets,
		writes: writeTargets,
		gradedReads: gradedForms(toolName, readTargets),
		gradedWrites: gradedForms(toolName, writeTargets),
		inferred: inferUnknownShape(input),
	};
}

/** The tools whose path argument the host splits a read selector from. A tool the gate does not model
 *  is read both ways: an extra form only widens what is graded. */
function peelsHostSelector(toolName: string): boolean {
	return toolName === "read" || toolName === "grep" || !(OBSERVING_TOOL_NAMES.has(toolName) || MUTATING_TOOL_NAMES.has(toolName));
}

/** The tools whose path argument the host splits into a list of paths: every tool that reads or
 *  searches, including `ast_edit`. `write` and `edit` open one file. */
function splitsHostList(toolName: string): boolean {
	return toolName !== "write" && toolName !== "edit";
}

/** omp's search tools turn every backslash in a path into a slash on every platform, so
 *  a path written with backslashes after a tilde opens the slash spelling even on POSIX. Only a URL of a
 *  scheme the host registers is left alone; any other `scheme://` text is an ordinary relative path. */
function hostSeparators(target: string): string {
	return isHostInternalUrl(target) ? target : target.replace(/\\/g, "/");
}

/** Every form of each target that the floor and the path layers grade (see hostPathForms). A
 *  glob-capable tool's forms also contribute their literal prefix, so the worst grade of the spelling
 *  and of the directory the glob walks wins: the spelling still matches a floor rule on its tail
 *  (`**` + `/*.pem`), the prefix covers the directory. */
function gradedForms(toolName: string, targets: string[]): string[] {
	const readSpellings = toolName !== "grep" && peelsHostSelector(toolName);
	const how = {
		peelSelector: peelsHostSelector(toolName),
		splitList: splitsHostList(toolName),
		peelImageQuestion: readSpellings,
		unescapeShell: readSpellings,
	};
	const forms = targets.flatMap((t) => hostPathForms(t, how));
	if (!GLOB_PATH_TOOL_NAMES.has(toolName)) return [...new Set(forms)];
	return [...new Set(forms.flatMap((f) => [f, hostSeparators(f), globLiteralPrefix(hostSeparators(f))]))];
}

/** Whether a glob-capable tool names a target with a glob metacharacter in any spelling the host reads it as. */
function hasGlobTarget(toolName: string, targets: readonly string[]): boolean {
	return GLOB_PATH_TOOL_NAMES.has(toolName) && targets.flatMap((t) => hostPathForms(t)).some((t) => GLOB_METACHARACTER.test(t));
}

/** The targets a call names: a mutating call's writes, every other call's reads. An unknown tool's reads
 *  are included, so the protected-path asks name them. */
export function accessTargets(access: ToolAccess): readonly string[] {
	switch (access.direction) {
		case "mutating":
			return access.writes;
		case "observing":
		case "unknown":
			return access.reads;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Every graded form of the call's targets, reads first: what the floor and the path layers grade. */
export function gradedTargets(access: ToolAccess): readonly string[] {
	switch (access.direction) {
		case "observing":
			return access.gradedReads;
		case "mutating":
			return access.gradedWrites;
		case "unknown":
			return [...access.gradedReads, ...access.gradedWrites];
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Whether a glob-capable tool names a glob target, so no rule layer may allow the call. An unknown tool never does. */
export function isGlobbed(access: ToolAccess): boolean {
	switch (access.direction) {
		case "observing":
		case "mutating":
			return access.globbed;
		case "unknown":
			return false;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Whether a known mutating call names no target at all. Only a known mutating tool is opaque. */
export function isOpaque(access: ToolAccess): boolean {
	switch (access.direction) {
		case "mutating":
			return access.opaque;
		case "observing":
		case "unknown":
			return false;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Whether the call is a scope tool, whose target stands for a subtree. An unknown tool never is. */
export function searchesSubtree(access: ToolAccess): boolean {
	switch (access.direction) {
		case "observing":
		case "mutating":
			return access.scope;
		case "unknown":
			return false;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Whether the call is a scope tool that writes, so it edits entries below its target. */
export function editsSubtree(access: ToolAccess): boolean {
	switch (access.direction) {
		case "mutating":
			return access.scope;
		case "observing":
		case "unknown":
			return false;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** The wording for a multi-target call's full target set, shared by the action line and the dialog detail. */
export function multiTargetLabel(targets: readonly string[]): string {
	return `${targets.length} targets: ${targets.join(", ")}`;
}

/** Returns the code text of an `eval`-style call, or null when the call carries none. */
export function codeText(access: ToolAccess): string | null {
	const inferred = inferredOf(access);
	return inferred?.kind === "code" ? inferred.text : null;
}

/** The text field an unknown tool carries; a known tool carries none. */
function inferredOf(access: ToolAccess): InferredText | null {
	switch (access.direction) {
		case "unknown":
			return access.inferred;
		case "observing":
		case "mutating":
			return null;
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

/** Returns the text of a `code` or `command` field of a tool the gate does not model, or null when the call carries none. */
export function inferredText(access: ToolAccess): string | null {
	return inferredOf(access)?.text ?? null;
}

/** Dialog-only suffix (ADR-0002: local plaintext, never a block reason) naming a multi-target
 *  edit's full target set — the matched denyPaths/gateOmpDir base alone does not say which of
 *  N targets in a multi-header edit it was. Empty for a single-target call (bit-for-bit
 *  unchanged `detail`). */
export function multiTargetDetailSuffix(access: ToolAccess): string {
	const all = accessTargets(access);
	return all.length > 1 ? ` (${multiTargetLabel(all)})` : "";
}

/** Lexical + kernel-true forms of each target: omp opens an absolute input verbatim, so a
 *  symlink-aliased target reaches a different file than path.resolve names
 *  when the raw spelling contains `..`. Deduped. */
function expandTargetForms(targets: readonly string[], cwd: string): string[] {
	const forms = new Set<string>();
	for (const t of targets) {
		forms.add(toRuleForm(path.resolve(cwd, expandTilde(t))));
		const kernel = kernelPath(t, cwd);
		if (kernel !== null) forms.add(toRuleForm(kernel));
	}
	return [...forms];
}

/** User-rule match targets: bash/powershell = the full command string; a known
 *  observing/mutating tool = every read/write target the adapter extracts (an
 *  unlisted tool's shape-inferred fields never reach user rules, so a `deny`/`allow`
 *  regex can never key on an MCP tool's payload by accident). A pathless observing call's effective target is the cwd (#48); a
 *  pathless mutating call stays targetless here (opaque — nothing to match).
 *  Semantics unchanged: deny = ANY target matches; allow = EVERY target
 *  matches. */
export function userRuleTargets(toolName: string, input: Record<string, unknown>, cwd: string): string[] {
	if (isCommandTool(toolName)) return [commandText(input)];
	const access = toolAccess(toolName, input);
	switch (access.direction) {
		case "unknown":
			return [];
		case "mutating":
			return expandTargetForms(access.gradedWrites, cwd);
		case "observing":
			return expandTargetForms(access.gradedReads.length > 0 ? access.gradedReads : [cwd], cwd);
		default: {
			const unhandled: never = access;
			return unhandled;
		}
	}
}

// A string nested deeper than this is not collected: self-protection then sees only the targets
// `toolAccess` extracts, and the redactor still scans the arguments' JSON text.
const MAX_STRING_DEPTH = 6;

/** Returns every string value in a tool input, down to `MAX_STRING_DEPTH` levels of nesting: the candidates
 *  the redactor and the self-protection scan test for a protected path. */
export function collectStrings(value: unknown): string[] {
	const out: string[] = [];
	collectStringsInto(value, out, 0);
	return out;
}

function collectStringsInto(value: unknown, out: string[], depth: number): void {
	if (depth > MAX_STRING_DEPTH || value === null || value === undefined) return;
	if (typeof value === "string") out.push(value);
	else if (Array.isArray(value)) for (const v of value) collectStringsInto(v, out, depth + 1);
	else if (typeof value === "object") for (const v of Object.values(value)) collectStringsInto(v, out, depth + 1);
}
