import * as fs from "node:fs";
import * as path from "node:path";
import { findProjectConfig, userConfigPath } from "./agent-dir.ts";
import { type CommandRuleSet, loadCommandRules, NO_COMMAND_RULES } from "./command-rules.ts";
import { type FloorOverrides, NO_OVERRIDES, parseFloorOverrides } from "./floor-overrides.ts";
import { projectRootOf, projectTrustState, readTrustStore, rootIn } from "./trust.ts";
import { errorMessage, isRecord, readJsonObject } from "./untyped.ts";

// ============================================================================
// User configuration: the `UserRules` schema, the config key table, the starter template, and `loadUserRules`
//
// `loadUserRules` reads <agentDir>/config/pi-verdict.json (the caller passes the agent dir) and, when the
// project is trusted, narrows it with the project override (ADR-0006). Match targets: bash/powershell = the
// full command string; file tools = the parsed absolute path. Tools outside those families (MCP and custom tools)
// go to the classifier unless `tools` names them exactly; a match allows directly, bypassing the classifier.
// Priority: built-in deny floor, user deny, user allow, then the gray zone; the floor is on unless
// `builtinDenyFloor` is false. A malformed entry is skipped and reported, never fatal; changes take effect next session.
// ============================================================================

// ============================================================================
// Master toggle shortcut
//
// Same effect as the /automode command, with no confirmation dialog and no write back to the config (a write
// would blur the "edited by the user only" boundary). The footer is the only feedback; there is no notification.
// Default `ctrl+shift+a`: two modifiers make an accidental press unlikely, and `super` is avoided because it
// needs the Kitty keyboard protocol. null or an empty string disables the shortcut.
// ============================================================================

/** Default toggle shortcut: free in the main editor context, memorable meaning (A for Auto), hard to trigger accidentally. */
const DEFAULT_TOGGLE_SHORTCUT = "ctrl+shift+a";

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
function resolveToggleShortcut(raw: unknown): { key: string | null; warning: string | null } {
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

export interface UserRules {
	allow: RegExp[];
	deny: RegExp[];
	/** User-declared protected paths (ADR-0002): plain paths, tool-owned normalization; hit → ask */
	denyPaths: string[];
	/** [tools allowlist] exact tool-name allowlist for the MCP/custom family (adapter direction "unknown", e.g. "ask", "propose_commit", "propose_changelog") — a case-sensitive exact match on the tool's registered name bypasses the classifier and returns allow directly. Does not touch the built-in floor or denyPaths (none of those cover this family either). Empty = unchanged default (always classifier). Config key: "tools". */
	tools: string[];
	/** Built-in deny floor switch (danger regexes + path-sensitivity deny), true by default; when off, relies on user rules and the classifier. */
	builtinDenyFloor: boolean;
	/** Per-rule changes to the built-in floor, by rule id (ADR-0013); user-only. Config key: "floorOverrides". */
	floorOverrides: FloorOverrides;
	/** The user's and a trusted project's command rules, indexed by command (ADR-0013). Config keys: "commandRules" and the
	 *  user-only "commandRuleFiles". */
	commandRules: CommandRuleSet;
	/** Forced gate on `.omp` directories: any file-tool path or bash token that resolves into a `.omp` path segment (lexical or realpath form) is a terminal ask (non-interactive → deny). Default false (the self-protection layer carries the protection; ADR-0005); checked after the built-in floor and user deny, before denyPaths/user allow. Config key: "gateOmpDir". */
	gateOmpDir: boolean;
	/** false → auto-review denies become interactive asks (headless still denies). Default true. */
	autoDeny: boolean;
	/** User-authored free-text rules appended to every classifier prompt (LLM + jev). Config key: "rules". */
	classifierRules: string[];
	/** Classifier model spec (provider/id); null = not configured (self-inspection inherits the session model). */
	classifierModel: string | null;
	/** EXPLAIN-GATE role model spec (provider/id[:thinking]) behind the dialog's "Explain" option; null = inherit the session model */
	explainGateModel: string | null;
	/** EXPLAIN-GATE role: replaces the built-in default explanation prompt; null = EXPLAIN_GATE_DEFAULT_PROMPT */
	explainGatePrompt: string | null;
	/** Master toggle shortcut key (#15); null = disabled; defaults to DEFAULT_TOGGLE_SHORTCUT. */
	toggleShortcut: string | null;
	/** Opt-in adjudication audit (#54): per-session JSONL under <agentDir>/verdicts/ */
	audit: boolean;
	/** Allow visibility (#60): info notification on classifier allows; mechanical passes stay silent. Default off. */
	notifyAllows: boolean;
	/** #67: autonomy floor for the first layer — a jev verdict with confidence strictly
	 *  below this is demoted (cascaded to the fallback if configured, else asked of the
	 *  user; non-interactive degrades to deny). null = floor off. */
	classifierMinConfidence: number | null;
	/** #63/#67: second-layer model spec (provider/id[:thinking]); consulted on demotion
	 *  and fail-closed only. null = no second layer. */
	classifierFallbackModel: string | null;
	/** #67: does the second layer adjudicate cascaded calls ("enforce", default) or only record its opinion while the human decides ("shadow")? */
	classifierFallbackMode: "shadow" | "enforce";
	/** Subagent gate mode (omp only): "off" = gate inert in subagents; "normal" = asks prompt on the root UI, unanswered within subagentAskTimeoutMs → resolved by the second model; "auto" = never prompt, resolved by the second model. Default "normal", because "off" skips the rule layer, floor and classifier inside every subagent (ADR-0006). */
	subagentGate: "off" | "normal" | "auto";
	/** normal-mode root-dialog deadline in ms, measured from enqueue (queue wait counts). Default 60000. */
	subagentAskTimeoutMs: number;
	/** Footer status style: "full" = Nerd Font powerline blocks, "compact" = plain one-line text, "off" = no status. Default "full". */
	footer: "full" | "compact" | "off";
}

/**
 * Starter `tools` allowlist written into the first-run config template (a pre-filled
 * user declaration, like the denyPaths starter list — existing configs are never
 * rewritten). Only tools outside the tool-access adapter's observing/mutating sets
 * (adapter direction "unknown") can be listed. Selection criterion: no filesystem/process/
 * network side effect of their own, or an effect already gated elsewhere.
 *  - ask:        prompts the user; the user is the gate
 *  - todo:       session task list (UI/session metadata only)
 *  - wait:       blocks on already-started background jobs
 *  - yield:      subagent result submission (hidden tool)
 *  - think:      private scratchpad (hidden tool)
 *  - checkpoint, rewind: in-memory session context only — message count + session-tree
 *                entry id, no file or git restore (per omp's checkpoint tool)
 *  - recall, reflect:    read from the configured memory backend
 * Deliberately NOT listed: task (spawns a subagent — exempting it would be a fail-open
 * relative to the subagent gate; gate its calls instead), glob/ast_grep (path-scoped reads
 * the tool-access adapter grades like grep/find; exempting them would bypass denyPaths), lsp
 * (no declared path shape yet, but may gain one), web_search (query text leaves the machine),
 * retain/learn/memory_edit/manage_skill (persist content into future prompts),
 * eval/github/debug/ida/security_scan/ast_edit (execute code or mutate state).
 */
const DEFAULT_ALLOWED_TOOLS = ["ask", "todo", "wait", "yield", "think", "checkpoint", "rewind", "recall", "reflect"];

/** Side-effecting tools whose starter-template exclusion (above) is a silent default, not a
 *  stated warning: a user who lists one of these in `tools` gets a one-time
 *  session_start warning instead of a quiet classifier bypass for persistent-memory writes. */
export const SIDE_EFFECTING_TOOL_NAMES: ReadonlySet<string> = new Set(["learn", "memory_edit", "retain"]);

/** Session-start coverage report signal fields, kept in lockstep with the
 *  adapter's own mutation triggers — `toolAccess`'s `readStringField`/`readStringArrayField`
 *  calls read `path`, `_path`, `paths`, `input`, `_input`, `code`, `command`; `content` is an
 *  additional signal — omp's own `write = {path, content?}` — not itself extracted as a target).
 *  A schema exposing none of these will stay gray/classifier-only forever; one exposing a
 *  matching field name under an unrecognized JSON-Schema type is a field the adapter cannot
 *  read (it silently treats the field as absent). */
export const COVERAGE_SIGNAL_FIELDS = ["path", "_path", "paths", "input", "_input", "code", "command", "content"] as const;
/** Expected top-level JSON-Schema `type` keyword per signal field — `paths` is the only array. */
export const COVERAGE_SIGNAL_FIELD_TYPE: Record<(typeof COVERAGE_SIGNAL_FIELDS)[number], string> = {
	path: "string",
	_path: "string",
	paths: "array",
	input: "string",
	_input: "string",
	code: "string",
	command: "string",
	content: "string",
};

/** The template's `_hint` text: a one-paragraph reference for the user editing the file. */
const CONFIG_HINT =
	'pi-verdict user rules — full reference: https://github.com/jonatsu/pi-verdict/blob/main/docs/configuration.md. deny beats allow. denyPaths: protected paths, any touch asks for your confirmation (non-interactive degrades to deny); the pre-filled starter list is your declaration, edit or empty freely. builtinDenyFloor=false disables the built-in danger floor and the code-loading ask (writes where omp or pi loads code in later sessions ask for your confirmation) at your own risk. floorOverrides switches off ("off") or softens to a confirmation ("ask") one built-in floor rule by its id, optionally only under listed paths, e.g. {"S0:pem": {"action": "ask", "paths": ["~/src/project/test-keys"]}}; the rule ids are listed in the reference, and a project config cannot set it. commandRules: cc-safety-net rulebook rules matched on a command\'s words, with "action" "deny" (default) or "ask", e.g. {"name": "no-bulk-add", "command": "git", "subcommand": "add", "block_args": ["-A", "."], "reason": "Name the paths."}; an allow rule never overrides them. commandRuleFiles names rulebook.json files in <agentDir>/config/pi-verdict-rules/; check their fixtures with bun run rules-verify. gateOmpDir (default false; the self-protection layer over the gate\'s own files stays on regardless): true makes any read/write touching a .omp directory ask for your confirmation (non-interactive degrades to deny); false disables it; also togglable via /verdict. tools (the legacy key ignoreTools is accepted as a deprecated alias): exact names of non-path, non-command tools (e.g. todo, ask) that skip the classifier and are allowed directly; the pre-filled starter list holds only tools without side effects of their own, edit or empty freely. classifierModel pins the classifier (provider/id, e.g. zai/glm-5.3-flash; empty = session model). classifierFallbackModel (optional) adds a second-layer classifier consulted only when the first layer fails closed or, with the jev classifier, reports a confidence below classifierMinConfidence (0-100; null = off); mode enforce (default) lets the second layer adjudicate, shadow only records its opinion while the human decides. toggleShortcut sets the master-switch toggle key (null or empty disables). Changes apply to new sessions. autoDeny=false turns every auto-review deny (danger floor, deny rules, classifier) into a confirmation prompt; non-interactive sessions still deny. rules: free-text rules for the classifier (e.g. "npm install is expected in this repo"); they take precedence over its default criteria. explainGateModel (provider/id[:thinking]; empty = session model) and explainGatePrompt (empty = built-in default) configure the EXPLAIN-GATE role behind the Explain option of the confirmation dialog; it is never offered for protected-path or .omp asks. subagentGate (omp only: normal default / off / auto; off makes the gate inert in subagents) routes asks raised inside subagents to the root UI (normal) or straight to the second model (auto); unanswered within subagentAskTimeoutMs (default 60000) an ask is resolved by classifierFallbackModel, and only its explicit allow permits the call — set omp\'s extensionHandlers.toolCallTimeoutMs to at least subagentAskTimeoutMs + 60000. footer: "full" (Nerd Font powerline blocks, default) | "compact" (plain text) | "off" (no footer status).';

/** The `subagentAskTimeoutMs` default and the value a project may only raise from. */
const DEFAULT_SUBAGENT_ASK_TIMEOUT_MS = 60_000;

// ============================================================================
// The config key table
//
// One row per key the user config may carry, in the order the starter template lists them. `KNOWN_USER_KEYS`,
// `RawConfig`, `EMPTY_RULES` and `USER_CONFIG_TEMPLATE` all derive from it, so adding a key means one row here, a
// `UserRules` field and its coercion in the loader. A `UserRules` field with no row fails the typecheck.
// ============================================================================

/** A key that loads into `UserRules[field]`. `empty` is the field's value with no config; `starter` is the value
 *  the first-run template writes, and defaults to `empty`. */
const rulesKey = <K extends string, F extends keyof UserRules>(key: K, field: F, empty: UserRules[F], starter: unknown = empty) => ({
	key,
	field,
	empty,
	starter,
});

/** A key the loader reads or warns about that has no `UserRules` field. An undefined `starter` keeps it out of the template. */
const extraKey = <K extends string>(key: K, starter?: unknown) => ({ key, field: null, empty: undefined, starter });

const CONFIG_KEYS = [
	extraKey("_hint", CONFIG_HINT),
	rulesKey("allow", "allow", [], ["^ls\\b"]),
	rulesKey("deny", "deny", []),
	rulesKey("tools", "tools", [], DEFAULT_ALLOWED_TOOLS),
	rulesKey("denyPaths", "denyPaths", [], ["~/.ssh/", "~/.profile", "~/.gnupg", "~/.mc", "~/.zshrc", "~/.bashrc"]),
	rulesKey("builtinDenyFloor", "builtinDenyFloor", true),
	rulesKey("floorOverrides", "floorOverrides", NO_OVERRIDES, {}),
	rulesKey("commandRules", "commandRules", NO_COMMAND_RULES, []),
	extraKey("commandRuleFiles", []),
	rulesKey("gateOmpDir", "gateOmpDir", false),
	rulesKey("autoDeny", "autoDeny", true),
	rulesKey("classifierModel", "classifierModel", null),
	rulesKey("explainGateModel", "explainGateModel", null),
	rulesKey("explainGatePrompt", "explainGatePrompt", null),
	rulesKey("toggleShortcut", "toggleShortcut", DEFAULT_TOGGLE_SHORTCUT),
	rulesKey("audit", "audit", false),
	rulesKey("notifyAllows", "notifyAllows", false),
	rulesKey("footer", "footer", "full"),
	rulesKey("classifierMinConfidence", "classifierMinConfidence", null),
	rulesKey("classifierFallbackModel", "classifierFallbackModel", null),
	rulesKey("classifierFallbackMode", "classifierFallbackMode", "enforce"),
	rulesKey("subagentGate", "subagentGate", "normal"),
	rulesKey("subagentAskTimeoutMs", "subagentAskTimeoutMs", DEFAULT_SUBAGENT_ASK_TIMEOUT_MS),
	rulesKey("rules", "classifierRules", []),
	// Accepted but not written to the template: a deprecated alias of `tools` and a renamed key (both warn).
	extraKey("ignoreTools"),
	extraKey("classifierFallbackConfidence"),
];

type ConfigKey = (typeof CONFIG_KEYS)[number]["key"];
type TableField<Row> = Row extends { field: infer F extends keyof UserRules } ? F : never;
type AssertNever<_T extends never> = true;
/** Fails the typecheck, naming the field, when `UserRules` has a field that no row loads. */
type _EveryFieldHasARow = AssertNever<Exclude<keyof UserRules, TableField<(typeof CONFIG_KEYS)[number]>>>;

/** The parsed config file: every key present or absent, every value unchecked. */
type RawConfig = { [K in ConfigKey]?: unknown };

/** Every key the user config may carry; anything else warns, because a typo in `deny` or `denyPaths` would
 *  otherwise silently drop that protection. */
const KNOWN_USER_KEYS: ReadonlySet<string> = new Set(CONFIG_KEYS.map((row) => row.key));

export const EMPTY_RULES: Readonly<UserRules> =
	// Safe: the rows cover every `UserRules` field (checked by `_EveryFieldHasARow`) and each `empty` is typed to its field.
	Object.fromEntries(CONFIG_KEYS.flatMap((row) => (row.field === null ? [] : [[row.field, row.empty]]))) as unknown as UserRules;

export const USER_CONFIG_TEMPLATE = `${JSON.stringify(Object.fromEntries(CONFIG_KEYS.map((row) => [row.key, row.starter])), null, 2)}\n`;

export interface LoadedRules {
	rules: UserRules;
	skipped: string[];
	shortcutWarning: string | null;
	project: { path: string; trusted: boolean; applied: boolean } | null;
	/** Set when the user's own declarations did not load in full: a config parse or load failure, a trusted-project
	 *  parse or shape failure, or a skipped `deny` or `denyPaths` entry. While set, every model-originated allow
	 *  becomes an ask (ADR-0010). */
	degraded: boolean;
}

/** What one load reports besides the rules. `dropProtection` is the only way to set `degraded` (ADR-0010): it
 *  covers a lost protection (a `deny` or `denyPaths` entry, a command rule, a trusted project override), never a
 *  skipped `allow` entry, which cannot make the gate more permissive than it already is. */
class LoadReport {
	readonly skipped: string[] = [];
	degraded = false;

	note(message: string): void {
		this.skipped.push(message);
	}

	dropProtection(message: string): void {
		this.degraded = true;
		this.skipped.push(message);
	}

	/** Notes `message`, as a lost protection when `degrades` is set. */
	skip(message: string, degrades: boolean): void {
		if (degrades) this.dropProtection(message);
		else this.note(message);
	}
}

type JsonFile = { ok: true; value: unknown } | { ok: false; message: string };

function readJsonFile(file: string): JsonFile {
	try {
		return { ok: true, value: JSON.parse(fs.readFileSync(file, "utf8")) };
	} catch (err) {
		return { ok: false, message: errorMessage(err) };
	}
}

/** Names the JSON type of a parsed value for a load failure message. */
function describeJsonKind(value: unknown): string {
	if (value === null) return "null";
	return Array.isArray(value) ? "an array" : `a ${typeof value}`;
}

/** Empty rules with the floor on and the degraded policy set: a config that cannot load never disables the gate. */
function failedLoad(message: string): LoadedRules {
	return { rules: EMPTY_RULES, skipped: [message], shortcutWarning: null, project: null, degraded: true };
}

const stringList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** A single string where `deny` or `denyPaths` expects a list has an unambiguous intent, so it
 *  becomes a one-element list and keeps its protection; the note names the key. Other wrong
 *  types are left for the loader's degrading checks. */
const coerceSingleStringLists = (obj: Record<string, unknown>, skipped: string[], where: string): void => {
	for (const key of ["deny", "denyPaths"]) {
		const v = obj[key];
		if (typeof v !== "string") continue;
		obj[key] = [v];
		skipped.push(`${key}: ${JSON.stringify(v)} is a string, not a list — treated as a one-element list (${where})`);
	}
};

const FALLBACK_MODES = ["shadow", "enforce"] as const;
const FOOTER_STYLES = ["full", "compact", "off"] as const;
const SUBAGENT_GATES = ["off", "normal", "auto"] as const;

/** Union of two deny-side lists that keeps type-invalid values (a non-array, a non-string entry)
 *  in the result, so the loader's own checks still see and report them after a project merge. */
const unionKeepingInvalid = (userVal: unknown, projVal: unknown): unknown[] => {
	const out: unknown[] = [];
	for (const v of [userVal, projVal]) {
		if (v === undefined || v === null) continue;
		if (Array.isArray(v)) out.push(...v);
		else out.push(v);
	}
	return [...new Set(out)];
};

/** subagentAskTimeoutMs feeds AbortSignal.timeout/setTimeout (below): a value above 2^31-1ms
 *  overflows those Node/Bun timers, which then fire almost immediately — acting like "auto"
 *  instead of waiting. The cap applies to the user's own value and to any project narrowing
 *  alike. */
const SUBAGENT_ASK_TIMEOUT_MAX_MS = 2_147_483_647;
const validSubagentAskTimeoutMs = (v: unknown): number | null =>
	typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= SUBAGENT_ASK_TIMEOUT_MAX_MS ? v : null;
const widenSkip = (key: string, v: unknown, pp: string): string =>
	`${key}: ${JSON.stringify(v)} would widen the gate — project override ignored (${pp})`;

/** Each overridable key's narrowing merge, given the user's own raw value and the project's
 *  raw value (ADR-0006; direction table). This table IS the overridability
 *  list — a key absent from it is not overridable per project at all (the loop below warns and
 *  ignores it) — so a new key cannot be added to the merge without choosing a narrowing
 *  direction. The gate's decision inputs stay user-only regardless: the classifier and
 *  EXPLAIN-GATE model specs (an egress channel), the free-text `rules` (injected into the
 *  classifier prompt with "takes precedence" wording), toggleShortcut, and the authority/
 *  egress keys `autoDeny`, `audit`, `classifierMinConfidence` and `classifierFallbackModel`.
 *  `footer` is user-only too: `footer:"off"` would hide the `subagent off` warning badge that
 *  exists to expose a widened state, so a project must not be able to silence it. The trust
 *  prompt names this set. */
type ProjectOverrideNarrow = (userVal: unknown, projVal: unknown, skipped: string[], pp: string) => unknown;
/** The shared shape of the scalar direction-table arms: an identical project
 *  value is a no-op with no note, an accepted value applies, anything else is a
 *  widening the skip channel names. */
const narrowScalar = (key: string, userVal: unknown, projVal: unknown, accept: unknown, skipped: string[], pp: string): unknown => {
	if (projVal === userVal) return userVal;
	if (projVal === accept) return projVal;
	skipped.push(widenSkip(key, projVal, pp));
	return userVal;
};
const PROJECT_OVERRIDE_DIRECTION: Record<string, ProjectOverrideNarrow> = {
	deny: (userVal, projVal) => unionKeepingInvalid(userVal, projVal),
	denyPaths: (userVal, projVal) => unionKeepingInvalid(userVal, projVal),
	// A project's command rules only add rules; they load apart from the user's, under project ids.
	commandRules: (userVal) => userVal,
	allow: (userVal, projVal) => stringList(userVal).filter((x) => stringList(projVal).includes(x)),
	tools: (userVal, projVal) => stringList(userVal).filter((x) => stringList(projVal).includes(x)),
	ignoreTools: (userVal, projVal) => stringList(userVal).filter((x) => stringList(projVal).includes(x)),
	builtinDenyFloor: (userVal, projVal, skipped, pp) => narrowScalar("builtinDenyFloor", userVal, projVal, true, skipped, pp),
	gateOmpDir: (userVal, projVal, skipped, pp) => narrowScalar("gateOmpDir", userVal, projVal, true, skipped, pp),
	notifyAllows: (userVal, projVal, skipped, pp) => narrowScalar("notifyAllows", userVal, projVal, true, skipped, pp),
	classifierFallbackMode: (userVal, projVal, skipped, pp) =>
		narrowScalar("classifierFallbackMode", userVal, projVal, "shadow", skipped, pp),
	subagentGate: (userVal, projVal, skipped, pp) => narrowScalar("subagentGate", userVal, projVal, "normal", skipped, pp),
	subagentAskTimeoutMs: (userVal, projVal, skipped, pp) => {
		const userEff = validSubagentAskTimeoutMs(userVal) ?? DEFAULT_SUBAGENT_ASK_TIMEOUT_MS;
		const projEff = validSubagentAskTimeoutMs(projVal);
		if (projEff === userEff) return userVal; // an equal effective value changes nothing — no note
		if (projEff !== null && projEff > userEff) return projEff;
		skipped.push(widenSkip("subagentAskTimeoutMs", projVal, pp));
		return userVal;
	},
};

// ============================================================================
// Project override: the nearest trusted project config, narrowing only (ADR-0006)
// ============================================================================

interface ProjectOverlay {
	/** The user's raw config, narrowed by the project's when that applied. */
	raw: RawConfig;
	project: LoadedRules["project"];
	/** The project's `commandRules`, which load apart from the user's under project ids. */
	commandRules: unknown;
}

/** Whether the project at `root` is trusted: a stored decision bound to the file's hash (a stale override
 *  re-prompts instead of applying), or the root the user trusted for this session. */
function isProjectTrusted(
	root: string,
	projectFile: string,
	store: ReturnType<typeof readTrustStore>,
	sessionTrustedRoot: string | null,
): boolean {
	return projectTrustState(root, projectFile, store) === "trusted" || (sessionTrustedRoot !== null && rootIn(root, [sessionTrustedRoot]));
}

/** Reads a trusted project config. A failure drops the override and degrades the policy (ADR-0010). */
function readProjectConfig(projectFile: string, report: LoadReport): Record<string, unknown> | undefined {
	const read = readJsonObject(projectFile);
	if (read.kind === "unreadable") {
		report.dropProtection(`project config parse failed: ${read.detail} — project overrides not loaded (${projectFile})`);
		return undefined;
	}
	if (read.kind === "not-object") {
		report.dropProtection(`project config ${projectFile}: top level must be a JSON object — project overrides not loaded`);
		return undefined;
	}
	return read.value;
}

/** Merges the project's keys over the user's through `PROJECT_OVERRIDE_DIRECTION`, so a key the table lacks is
 *  ignored with a note. The classifier and EXPLAIN-GATE models are an egress channel and the free-text `rules` reach
 *  the classifier prompt with "takes precedence" wording, so a project never steers them. */
function narrowByProject(user: RawConfig, projectRaw: Record<string, unknown>, projectFile: string, report: LoadReport): RawConfig {
	coerceSingleStringLists(projectRaw, report.skipped, projectFile);
	const merged: Record<string, unknown> = { ...user };
	for (const [key, value] of Object.entries(projectRaw)) {
		const narrow = Object.hasOwn(PROJECT_OVERRIDE_DIRECTION, key) ? PROJECT_OVERRIDE_DIRECTION[key] : undefined;
		if (!narrow) {
			if (key !== "_hint") report.note(`${key}: not overridable per project — key ignored (${projectFile})`);
			continue;
		}
		merged[key] = narrow(merged[key], value, report.skipped, projectFile);
	}
	return merged;
}

/** Applies the nearest project config when `cwd` is inside a trusted project. An untrusted or undecided project
 *  is never parsed; the `session_start` prompt owns that notice. */
function applyProjectOverride(
	user: RawConfig,
	where: { agentDir: string; cwd: string | null; sessionTrustedRoot: string | null },
	report: LoadReport,
): ProjectOverlay {
	const projectFile = where.cwd === null ? null : findProjectConfig(where.cwd, where.agentDir);
	if (!projectFile) return { raw: user, project: null, commandRules: undefined };
	const root = projectRootOf(projectFile);
	const store = readTrustStore(where.agentDir);
	if (store.error) report.note(store.error);
	const trusted = isProjectTrusted(root, projectFile, store, where.sessionTrustedRoot);
	const unapplied: ProjectOverlay = { raw: user, project: { path: projectFile, trusted, applied: false }, commandRules: undefined };
	if (!trusted) return unapplied;
	const projectRaw = readProjectConfig(projectFile, report);
	if (projectRaw === undefined) return unapplied;
	return {
		raw: narrowByProject(user, projectRaw, projectFile, report),
		project: { path: projectFile, trusted: true, applied: true },
		commandRules: projectRaw.commandRules,
	};
}

// ============================================================================
// Coercion: each key's raw value becomes its `UserRules` field, or its default with a note
// ============================================================================

const trimmedOrNull = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);

/** Notes a present value that is not a list; `degrades` marks a list whose loss removes a protection. */
function noteNotList(key: string, v: unknown, report: LoadReport, degrades = false): void {
	if (v === undefined || v === null || Array.isArray(v)) return;
	report.skip(`${key}: ${JSON.stringify(v)} (must be an array of strings)`, degrades);
}

/** The trimmed, non-blank string entries of a list; each other entry is noted, and a null entry drops silently. */
function trimmedEntries(key: string, v: unknown, report: LoadReport, degrades = false): string[] {
	return (Array.isArray(v) ? v : []).flatMap((x: unknown) => {
		if (typeof x === "string" && x.trim()) return [x.trim()];
		if (x !== undefined && x !== null) report.skip(`${key}: ${JSON.stringify(x)}`, degrades);
		return [];
	});
}

function trimmedList(key: string, v: unknown, report: LoadReport, degrades = false): string[] {
	noteNotList(key, v, report, degrades);
	return trimmedEntries(key, v, report, degrades);
}

/** The value when it is one of `allowed`, else `fallback`, noting a present value that is none of them. */
function oneOf<T extends string>(key: string, v: unknown, allowed: readonly T[], fallback: T, report: LoadReport): T {
	const hit = allowed.find((a) => a === v);
	if (hit !== undefined) return hit;
	if (v !== undefined) report.note(`${key}: ${JSON.stringify(v)}`);
	return fallback;
}

function coerceMinConfidence(v: unknown, report: LoadReport): number | null {
	if (typeof v === "number" && Number.isFinite(v) && v >= 0 && v <= 100) return v;
	if (v !== undefined && v !== null) report.note(`classifierMinConfidence: ${JSON.stringify(v)}`);
	return null;
}

function coerceAskTimeout(v: unknown, report: LoadReport): number {
	const valid = validSubagentAskTimeoutMs(v);
	if (v !== undefined && valid === null) report.note(`subagentAskTimeoutMs: ${JSON.stringify(v)}`);
	return valid ?? DEFAULT_SUBAGENT_ASK_TIMEOUT_MS;
}

type ListFields = "denyPaths" | "classifierRules" | "tools";

/** `denyPaths` entries are plain paths, and a dropped one removes a protection (ADR-0010). */
function coerceStringLists(raw: RawConfig, report: LoadReport): Pick<UserRules, ListFields> {
	const denyPaths = trimmedList("denyPaths", raw.denyPaths, report, true);
	const classifierRules = trimmedList("rules", raw.rules, report);
	noteNotList("tools", raw.tools, report);
	// `ignoreTools` is the pre-0.17 key name for `tools`; accepted so an unmigrated policy keeps its exemption
	// instead of silently losing it. The canonical key wins on a duplicate name.
	if (raw.ignoreTools !== undefined) report.note("ignoreTools: deprecated key name — use tools (accepted as an alias this session)");
	const tools = [...new Set([...trimmedEntries("tools", raw.tools, report), ...trimmedEntries("ignoreTools", raw.ignoreTools, report)])];
	return { denyPaths, classifierRules, tools };
}

type ScalarFields = Exclude<keyof UserRules, ListFields | "allow" | "deny" | "floorOverrides" | "commandRules">;

/** The single-value keys. A wrong type falls back to the default with a note; a bad `toggleShortcut` also yields
 *  the warning `session_start` shows. */
function coerceScalars(raw: RawConfig, report: LoadReport): { rules: Pick<UserRules, ScalarFields>; shortcutWarning: string | null } {
	const shortcut = resolveToggleShortcut(raw.toggleShortcut);
	if (raw.classifierFallbackConfidence !== undefined)
		report.note("classifierFallbackConfidence: renamed to classifierMinConfidence (0.11.0) — key ignored");
	const rules = {
		builtinDenyFloor: raw.builtinDenyFloor !== false,
		gateOmpDir: raw.gateOmpDir === true,
		autoDeny: raw.autoDeny !== false,
		audit: raw.audit === true,
		notifyAllows: raw.notifyAllows === true,
		classifierModel: trimmedOrNull(raw.classifierModel),
		explainGateModel: trimmedOrNull(raw.explainGateModel),
		explainGatePrompt: trimmedOrNull(raw.explainGatePrompt),
		classifierFallbackModel: trimmedOrNull(raw.classifierFallbackModel),
		toggleShortcut: shortcut.key,
		classifierMinConfidence: coerceMinConfidence(raw.classifierMinConfidence, report),
		classifierFallbackMode: oneOf("classifierFallbackMode", raw.classifierFallbackMode, FALLBACK_MODES, "enforce", report),
		footer: oneOf("footer", raw.footer, FOOTER_STYLES, "full", report),
		subagentGate: oneOf("subagentGate", raw.subagentGate, SUBAGENT_GATES, "normal", report),
		subagentAskTimeoutMs: coerceAskTimeout(raw.subagentAskTimeoutMs, report),
	};
	return { rules, shortcutWarning: shortcut.warning };
}

/** `floorOverrides` and the command rules. A broken override entry leaves its rule on, so it is named but never
 *  degrades the policy; a skipped command rule silently removes a protection, as a skipped deny entry does (ADR-0010). */
function coerceFloorAndCommands(
	raw: RawConfig,
	where: { file: string; agentDir: string; projectCommandRules: unknown },
	report: LoadReport,
): Pick<UserRules, "floorOverrides" | "commandRules"> {
	const overrides = parseFloorOverrides(raw.floorOverrides);
	for (const warning of overrides.warnings) report.note(`${warning} (${where.file})`);
	const commands = loadCommandRules({
		inline: raw.commandRules,
		files: raw.commandRuleFiles,
		project: where.projectCommandRules,
		agentDir: where.agentDir,
	});
	for (const error of commands.errors) report.dropProtection(error);
	return { floorOverrides: overrides.overrides, commandRules: commands.set };
}

/** Compiles a regex list, skipping each entry that is not a string or does not compile. `degrades` marks `deny`:
 *  a dropped deny regex silently removes a protection (ADR-0010). */
function compileRegexes(key: string, list: unknown, report: LoadReport, degrades: boolean): RegExp[] {
	noteNotList(key, list, report, degrades);
	return (Array.isArray(list) ? list : []).flatMap((src: unknown) => {
		if (typeof src !== "string") {
			report.skip(`${key}: ${JSON.stringify(src)}`, degrades);
			return [];
		}
		try {
			return [new RegExp(src)];
		} catch {
			report.skip(src, degrades);
			return [];
		}
	});
}

/** Runs every key's coercion. The order fixes the order of the skip notes the user reads. */
function coerceRules(
	raw: RawConfig,
	where: { file: string; agentDir: string; projectCommandRules: unknown },
	report: LoadReport,
): { rules: UserRules; shortcutWarning: string | null } {
	const lists = coerceStringLists(raw, report);
	const scalars = coerceScalars(raw, report);
	const floorAndCommands = coerceFloorAndCommands(raw, where, report);
	const allow = compileRegexes("allow", raw.allow, report, false);
	const deny = compileRegexes("deny", raw.deny, report, true);
	return { rules: { ...lists, ...scalars.rules, ...floorAndCommands, allow, deny }, shortcutWarning: scalars.shortcutWarning };
}

// ============================================================================
// Loading
// ============================================================================

/**
 * Loads the user rules from `<agentDir>/config/pi-verdict.json` and, when `cwd` is in a trusted project, narrows
 * them with that project's override (ADR-0006). Returns rules, the notes for `session_start`, and `degraded`
 * (ADR-0010). Fails closed: a missing config gives empty rules, and an unreadable, malformed or unexpectedly failing
 * one gives empty rules with the floor on and `degraded` set. It writes nothing; `ensureStarterConfig` creates the file.
 */
export function loadUserRules(agentDir: string, cwd: string | null = null, sessionTrustedRoot: string | null = null): LoadedRules {
	try {
		const file = userConfigPath(agentDir);
		if (!fs.existsSync(file)) return { rules: EMPTY_RULES, skipped: [], shortcutWarning: null, project: null, degraded: false };
		const parsed = readJsonFile(file);
		if (!parsed.ok) return failedLoad(`config parse failed: ${parsed.message} — user rules not loaded (${file})`);
		// An array or a scalar carries none of the user's rules, so it is a failed load, not an empty config.
		if (!isRecord(parsed.value)) {
			return failedLoad(`config ${file}: top level must be a JSON object, found ${describeJsonKind(parsed.value)} — user rules not loaded`);
		}
		// Safe: the top level is an object, and every field is read as `unknown` and narrowed.
		const raw = parsed.value as RawConfig;
		const report = new LoadReport();
		for (const key of Object.keys(raw)) {
			// An unrecognised key is a typo that would silently drop a protection: name it and the file, keep loading.
			if (!KNOWN_USER_KEYS.has(key)) report.note(`unknown key: ${key} — ignored (${file})`);
		}
		coerceSingleStringLists(raw, report.skipped, file);
		const overlay = applyProjectOverride(raw, { agentDir, cwd, sessionTrustedRoot }, report);
		const { rules, shortcutWarning } = coerceRules(overlay.raw, { file, agentDir, projectCommandRules: overlay.commandRules }, report);
		return { rules, skipped: report.skipped, shortcutWarning, project: overlay.project, degraded: report.degraded };
	} catch (err) {
		// An unexpected failure must not vanish: empty rules with the floor on, surfaced through the same channel.
		return failedLoad(`config load failed: ${errorMessage(err)} — user rules not loaded`);
	}
}

/** Writes the starter template to `<agentDir>/config/pi-verdict.json` when no user config exists. Never rewrites an
 *  existing file; a read-only environment skips the write silently and the gate runs on the empty rules. */
export function ensureStarterConfig(agentDir: string): void {
	const file = userConfigPath(agentDir);
	if (fs.existsSync(file)) return;
	try {
		fs.mkdirSync(path.dirname(file), { recursive: true });
		fs.writeFileSync(file, USER_CONFIG_TEMPLATE);
	} catch {
		/* Silently skip in read-only environments */
	}
}
