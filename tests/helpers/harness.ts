/**
 * The fake host the gate tests drive: a hand-built `ExtensionAPI` and `ExtensionContext`, a scripted model, and a real
 * JSON config in a temporary agent directory selected by `PI_CODING_AGENT_DIR`. Entirely offline.
 * `session(cfg, opts)` writes the config, builds the harness and installs the extension in that order.
 */
import { afterAll, beforeAll } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import autoMode, { type AuditRecord, type CompatLoader, type CompletionFn, type GateClock } from "../../extensions/pi-verdict/index.ts";
import type { GateBlock } from "../../extensions/pi-verdict/present.ts";
import type { HostBudget } from "../../extensions/pi-verdict/subagent.ts";
import { failOnLeakedTempDirs, makeTempDir } from "./temp.ts";

/** The agent directory of the test file that is running. */
let agentDir: string | undefined;

/** Creates this test file's temporary agent directory and returns it. Call it once from the file's top level: it
 *  points `PI_CODING_AGENT_DIR` at the directory while the file's tests run, removes the directory afterwards, and
 *  registers the temp-directory leak check, which has to be the file's last `afterAll`. */
export function useTestAgentDir(): string {
	const dir = makeTempDir(os.tmpdir(), "pi-verdict-test-");
	agentDir = dir;
	beforeAll(() => {
		process.env.PI_CODING_AGENT_DIR = dir;
	});
	afterAll(() => {
		delete process.env.PI_CODING_AGENT_DIR;
		fs.rmSync(dir, { recursive: true, force: true });
	});
	failOnLeakedTempDirs();
	return dir;
}

function currentAgentDir(): string {
	if (agentDir === undefined) throw new Error("call useTestAgentDir() at the top of the test file first");
	return agentDir;
}

// ============================================================================
// Fake host
// ============================================================================

/** Host handler budget the extension sees (omp's `extensionHandlers.toolCallTimeoutMs`); null means no budget. */
export type HostBudgetFixture = HostBudget | null;

export interface ToolInfo {
	name: string;
	parameters: { properties?: Record<string, { type?: unknown }> };
}

/** One scripted model reply: an `Error` is thrown, and the last entry repeats. */
export type ModelResponse = Error | { text: string; stopReason?: string };

/** What the fake `modelRegistry.complete` recorded for one model call. */
export interface ModelCall {
	model: string | undefined;
	maxTokens: unknown;
	temperature: unknown;
	thinkingEnabled: unknown;
	effort: unknown;
	systemPrompt: string | null;
	messages: Array<{ role?: unknown; content?: unknown }>;
}

/** An entry of the session branch the transcript is built from. */
export interface BranchEntry {
	type: string;
	[key: string]: unknown;
}

/** The fake `ctx.ui`. A test may replace a member, and may add `custom` to drive the rich dialog. */
export interface HostUi {
	notify(msg: string, level: string): void;
	confirm(title: string, message: string, options?: { signal?: AbortSignal }): Promise<boolean>;
	select(title: string, options: string[]): Promise<string | undefined>;
	input(): Promise<string | undefined>;
	editor(): Promise<string | undefined>;
	setStatus(id: string, text: string): void;
	theme: { fg(color: string, text: string): string };
	setWidget(key: string, content: string[] | undefined): void;
	custom?: (factory: unknown) => Promise<unknown>;
}

export interface HostContext {
	cwd: string;
	hasUI: boolean;
	signal: AbortSignal | undefined;
	/** Null models a host with no session model. */
	model: { id: string; [key: string]: unknown } | null;
	/** Set to present the session as an omp subagent. */
	agent?: { kind: string; id?: string; name?: string };
	sessionManager: { getBranch(): BranchEntry[]; getSessionId(): string };
	modelRegistry: {
		/** Absent on the omp 18 shape (`ompRegistry`), where completion goes through the compat loader. */
		complete?: CompletionFn;
		find(provider: string, id: string): unknown;
		hasConfiguredAuth(): boolean;
	};
	ui: HostUi;
}

export type HostHandler = (event: Record<string, unknown>, ctx: HostContext) => Promise<unknown>;

export interface Harness {
	handlers: Record<string, HostHandler>;
	commands: Record<string, { description?: string; handler: (args: string, ctx: HostContext) => Promise<void> }>;
	shortcuts: Record<string, { description?: string; handler: (ctx: HostContext) => Promise<void> | void }>;
	notifies: Array<[string, string]>;
	statusSets: Array<[string, string]>;
	/** ui.setWidget calls: [key, content]; undefined content = cleared */
	widgetSets: Array<[string, string[] | undefined]>;
	/** theme.fg calls: [color, text] — asserts footer status colors */
	fgCalls: Array<[string, string]>;
	branch: BranchEntry[];
	ctx: HostContext;
	calls: ModelCall[];
	responses: ModelResponse[];
	confirms: number;
	confirmMsgs: string[];
	confirmAnswer: boolean;
	confirmError: unknown;
	selects: number;
	/** Index `select` answers with when `selectPicks` is null; null answers escape. */
	selectIndex: number | null;
	selectMsgs: string[];
	/** When non-null, select answers from this queue of option prefixes (undefined = escape); null keeps selectIndex behaviour */
	selectPicks: Array<string | undefined> | null;
	/** Queued answers for ui.input / ui.editor (undefined = escape) */
	inputs: Array<string | undefined>;
	editors: Array<string | undefined>;
	/** What `modelRegistry.find` returns, keyed `provider/id`. */
	findMap: Record<string, unknown> | undefined;
	/** Coverage-report fixtures: undefined on both = host lacks getActiveTools/
	 *  getAllTools entirely, exercising the capability-absent branch. */
	activeTools: string[] | undefined;
	allTools: ToolInfo[] | undefined;
	install: (opts?: InstallOpts) => void;
}

export interface InstallOpts {
	flag?: boolean;
	debug?: boolean;
	modelFlag?: string;
	compatLoader?: CompatLoader;
	hostBudget?: HostBudgetFixture;
	clock?: GateClock;
	/** Presents the fake host as omp (`logger` and `typebox` on the API object); the default is pi. */
	omp?: boolean;
}

export function makeHarness(
	cwd: string = "/proj",
	opts?: {
		ompRegistry?: boolean;
		activeTools?: string[];
		allTools?: ToolInfo[];
	},
): Harness {
	const handlers: Harness["handlers"] = {};
	const commands: Harness["commands"] = {};
	const shortcuts: Harness["shortcuts"] = {};
	const notifies: Harness["notifies"] = [];
	const statusSets: Harness["statusSets"] = [];
	const widgetSets: Harness["widgetSets"] = [];
	const fgCalls: Harness["fgCalls"] = [];
	let flags: Record<string, unknown> = {};
	const branch: BranchEntry[] = [];

	const ctx: HostContext = {
		cwd,
		hasUI: true,
		signal: undefined,
		model: { id: "mock/glm" },
		sessionManager: { getBranch: () => branch, getSessionId: () => "s1" },
		modelRegistry: {
			// omp 18 shape (#35): no `complete` on the registry — the extension must
			// resolve completion through the compat fallback instead
			...(opts?.ompRegistry
				? {}
				: {
						complete: async (m, req, options) => {
							h.calls.push({
								model: m?.id,
								maxTokens: options?.maxTokens,
								temperature: options?.temperature,
								thinkingEnabled: options?.thinkingEnabled,
								effort: options?.effort,
								systemPrompt: req?.systemPrompt ?? null,
								messages: (req?.messages ?? []) as ModelCall["messages"],
							});
							const r = h.responses[Math.min(h.calls.length - 1, h.responses.length - 1)];
							if (r instanceof Error) throw r;
							return { content: [{ type: "text", text: r.text }], stopReason: r.stopReason ?? "stop" };
						},
					}),
			find: (p, id) => h.findMap?.[`${p}/${id}`] ?? null,
			hasConfiguredAuth: () => true,
		},
		ui: {
			notify: (msg, level) => {
				notifies.push([msg, level]);
			},
			confirm: async (_t, m) => {
				if (h.confirmError !== undefined) throw h.confirmError;
				h.confirms++;
				h.confirmMsgs.push(m);
				return h.confirmAnswer;
			},
			select: async (title, options) => {
				h.selects++;
				h.selectMsgs.push(title);
				if (h.selectPicks === null) return h.selectIndex === null ? undefined : options[h.selectIndex];
				const prefix = h.selectPicks.shift();
				return prefix === undefined ? undefined : options.find((o) => o.startsWith(prefix));
			},
			input: async () => h.inputs.shift(),
			editor: async () => h.editors.shift(),
			setStatus: (id, text) => {
				statusSets.push([id, text]);
			},
			theme: {
				fg: (c, s) => {
					fgCalls.push([c, s]);
					return s;
				},
			},
			setWidget: (key, content) => {
				widgetSets.push([key, content]);
			},
		},
	};

	const h: Harness = {
		handlers,
		commands,
		shortcuts,
		notifies,
		statusSets,
		widgetSets,
		fgCalls,
		branch,
		ctx,
		calls: [],
		responses: [],
		confirms: 0,
		confirmMsgs: [],
		confirmAnswer: true,
		confirmError: undefined,
		selects: 0,
		selectIndex: 0,
		selectPicks: null,
		selectMsgs: [],
		inputs: [],
		editors: [],
		findMap: undefined,
		activeTools: opts?.activeTools,
		allTools: opts?.allTools,
		install: (installOpts) => {
			flags = {
				"auto-mode": installOpts?.flag ?? true,
				"auto-mode-debug": installOpts?.debug ?? false,
				...(installOpts?.modelFlag ? { "auto-mode-model": installOpts.modelFlag } : {}),
			};
			const prev = process.env.PI_AUTO_MODE_DEBUG;
			if (installOpts?.debug) process.env.PI_AUTO_MODE_DEBUG = "1";
			else delete process.env.PI_AUTO_MODE_DEBUG;
			const api = {
				registerFlag: (n: string, d: { default?: unknown }) => {
					if (!(n in flags)) flags[n] = d.default;
				},
				getFlag: (n: string) => flags[n],
				on: (e: string, fn: HostHandler) => {
					handlers[e] = fn;
				},
				registerCommand: (n: string, c: Harness["commands"][string]) => {
					commands[n] = c;
				},
				registerShortcut: (k: string, o: Harness["shortcuts"][string]) => {
					shortcuts[k] = o;
				},
				// Coverage-report fixtures: present only when a test set
				// h.allTools before install() — most tests exercise the capability-absent branch.
				...(h.allTools !== undefined
					? {
							getActiveTools: () => h.activeTools ?? h.allTools?.map((t) => t.name),
							getAllTools: () => h.allTools,
						}
					: {}),
				...(installOpts?.omp ? { logger: {}, typebox: {} } : {}),
			};
			autoMode(
				// Safe: the extension calls only the members built above, and a test reaches the rest through the handlers.
				api as unknown as ExtensionAPI,
				{
					...(installOpts?.compatLoader ? { compatLoader: installOpts.compatLoader } : {}),
					...(installOpts?.hostBudget !== undefined || installOpts?.omp
						? { hostHandlerBudget: async () => installOpts?.hostBudget ?? null }
						: {}),
					...(installOpts?.clock ? { clock: installOpts.clock } : {}),
				},
			);
			if (prev !== undefined) process.env.PI_AUTO_MODE_DEBUG = prev;
			else delete process.env.PI_AUTO_MODE_DEBUG;
		},
	};
	return h;
}

// ============================================================================
// Config and sessions
// ============================================================================

/** The config keys a test writes to `pi-verdict.json`. A value typed `unknown` lets a negative test write a wrong shape. */
export interface ConfigFixture {
	allow?: string[];
	deny?: string[];
	denyPaths?: unknown[];
	tools?: unknown[];
	ignoreTools?: unknown[];
	builtinDenyFloor?: boolean;
	gateOmpDir?: unknown;
	classifierModel?: string | null;
	explainGateModel?: string | null;
	explainGatePrompt?: string | null;
	toggleShortcut?: string | null;
	audit?: boolean;
	notifyAllows?: boolean;
	footer?: unknown;
	classifierFallbackModel?: string | null;
	classifierFallbackConfidence?: unknown;
	classifierMinConfidence?: unknown;
	classifierFallbackMode?: unknown;
	autoDeny?: boolean;
	subagentGate?: unknown;
	subagentAskTimeoutMs?: unknown;
	floorOverrides?: unknown;
	commandRules?: unknown;
	commandRuleFiles?: unknown;
}

/** Writes `cfg` as the user config of the test agent directory. `invalid` entries go straight into `allow`, for the
 *  invalid-regex test. */
export function setConfig(cfg: ConfigFixture, invalid?: string[]): void {
	const config = { allow: cfg.allow ?? [], deny: cfg.deny ?? [] };
	const p = path.join(currentAgentDir(), "config", "pi-verdict.json");
	fs.mkdirSync(path.dirname(p), { recursive: true });
	const raw: Record<string, unknown> = { ...config };
	if (cfg.classifierModel !== undefined) raw.classifierModel = cfg.classifierModel;
	if (cfg.explainGateModel !== undefined) raw.explainGateModel = cfg.explainGateModel;
	if (cfg.explainGatePrompt !== undefined) raw.explainGatePrompt = cfg.explainGatePrompt;
	if (cfg.builtinDenyFloor !== undefined) raw.builtinDenyFloor = cfg.builtinDenyFloor;
	if (cfg.gateOmpDir !== undefined) raw.gateOmpDir = cfg.gateOmpDir;
	if (cfg.toggleShortcut !== undefined) raw.toggleShortcut = cfg.toggleShortcut;
	if (cfg.audit !== undefined) raw.audit = cfg.audit;
	if (cfg.notifyAllows !== undefined) raw.notifyAllows = cfg.notifyAllows;
	if (cfg.classifierFallbackModel !== undefined) raw.classifierFallbackModel = cfg.classifierFallbackModel;
	if (cfg.classifierFallbackConfidence !== undefined) raw.classifierFallbackConfidence = cfg.classifierFallbackConfidence;
	if (cfg.classifierMinConfidence !== undefined) raw.classifierMinConfidence = cfg.classifierMinConfidence;
	if (cfg.classifierFallbackMode !== undefined) raw.classifierFallbackMode = cfg.classifierFallbackMode;
	if (cfg.autoDeny !== undefined) raw.autoDeny = cfg.autoDeny;
	if (cfg.footer !== undefined) raw.footer = cfg.footer;
	if (cfg.subagentGate !== undefined) raw.subagentGate = cfg.subagentGate;
	if (cfg.subagentAskTimeoutMs !== undefined) raw.subagentAskTimeoutMs = cfg.subagentAskTimeoutMs;
	if (cfg.floorOverrides !== undefined) raw.floorOverrides = cfg.floorOverrides;
	if (cfg.commandRules !== undefined) raw.commandRules = cfg.commandRules;
	if (cfg.commandRuleFiles !== undefined) raw.commandRuleFiles = cfg.commandRuleFiles;
	// denyPaths (ADR-0002): unknown[] lets negative tests mix in non-string entries
	if (cfg.denyPaths !== undefined) raw.denyPaths = cfg.denyPaths;
	// tools / ignoreTools (the deprecated alias): unknown[] lets negative tests mix in non-string entries
	if (cfg.tools !== undefined) raw.tools = cfg.tools;
	if (cfg.ignoreTools !== undefined) raw.ignoreTools = cfg.ignoreTools;
	// Invalid-regex test: insert invalid entries directly into the allow array
	if (invalid) raw.allow = [...config.allow, ...invalid];
	fs.writeFileSync(p, JSON.stringify(raw));
}

export interface SessionOpts {
	cwd?: string;
	ompRegistry?: boolean;
	invalid?: string[];
	flag?: boolean;
	debug?: boolean;
	modelFlag?: string;
	compatLoader?: CompatLoader;
	activeTools?: string[];
	allTools?: ToolInfo[];
	hostBudget?: HostBudgetFixture;
	clock?: GateClock;
	omp?: boolean;
}

/** Start a session: write real config from cfg → build harness → install extension. The ordering constraint (config before install)
 *  is internalized here; opts consolidates all variants: cwd/ompRegistry go to makeHarness,
 *  and invalid/flag/debug/modelFlag/compatLoader go to setConfig and install. */
export function session(cfg: ConfigFixture, opts: SessionOpts = {}): Harness {
	setConfig(cfg, opts.invalid);
	const h = makeHarness(opts.cwd, { ompRegistry: opts.ompRegistry, activeTools: opts.activeTools, allTools: opts.allTools });
	h.install({
		flag: opts.flag,
		debug: opts.debug,
		modelFlag: opts.modelFlag,
		compatLoader: opts.compatLoader,
		hostBudget: opts.hostBudget,
		clock: opts.clock,
		omp: opts.omp,
	});
	return h;
}

// ============================================================================
// Driving and reading
// ============================================================================

export const userMsg = (h: Harness, t: string): number => h.branch.push({ type: "message", message: { role: "user", content: t } });

/** Runs one tool call through the installed `tool_call` handler: `{ block, reason }` when the gate blocks it, else undefined. */
export const toolCall = (h: Harness, toolName: string, input: Record<string, unknown>): Promise<GateBlock | undefined> =>
	// Safe: the tool_call handler resolves to a `GateBlock` or nothing (tool-call.ts). It is not awaited here, so the
	// promise a test sees takes the same number of ticks as the handler's own.
	h.handlers.tool_call({ toolName, input }, h.ctx) as Promise<GateBlock | undefined>;

/** The audit directory of the test agent directory. */
export const VERDICTS = (): string => path.join(currentAgentDir(), "verdicts");

/** The records of session `s1`'s audit file. */
export const readAudit = (): AuditRecord[] =>
	fs
		.readFileSync(path.join(VERDICTS(), "s1.jsonl"), "utf8")
		.trim()
		.split("\n")
		.map((l) => JSON.parse(l));

export const clearAudit = (): void => fs.rmSync(VERDICTS(), { recursive: true, force: true });
