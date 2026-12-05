import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { baseForms } from "./paths.ts";

/** The location of this module (`import.meta.url` resolved; null = unresolvable), which stands in for the gate's
 *  entry file when self-protection and agent-dir anchoring read where the gate is installed. That holds only
 *  because this module sits directly in `extensions/pi-verdict/`, beside `index.ts`, so both share one install
 *  root and one protected directory prefix (pinned by the test `the anchor module sits in the gate directory`). */
export const OWN_FILE_PATH: string | null = (() => {
	try {
		return fileURLToPath(import.meta.url);
	} catch {
		return null;
	}
})();

/** Escapes every regex metacharacter in `s`, so a literal path can sit inside a `RegExp`. */
export function escapeRegExp(s: string): string {
	return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Resolve the agent directory the gate is anchored to (#35, dual-host):
 *   1. PI_CODING_AGENT_DIR — explicit user override, always wins.
 *   2. Self-anchoring from the extension's own installed path: a copy at
 *      <home>/<dot-dir>/(agent/)?(plugins/node_modules/<pkg>/)?extensions/…
 *      anchors to <home>/<dot-dir>/agent. Covers the pi forms
 *      (~/.pi/agent/extensions[/pkg]/…) and the two omp npm layouts:
 *      under the agent dir (~/.omp/agent/plugins/node_modules/<pkg>/…) and,
 *      since omp 18.1, next to it (~/.omp/plugins/node_modules/<pkg>/…) —
 *      omp keeps its config tree under <dot-dir>/agent in both layouts.
 *      Deliberately NO host-tree existence probing: on a dual-install machine
 *      running under pi, a present ~/.omp must not misroute the gate.
 *   3. Fallback: the default (~/.pi/agent) — dev checkouts and any
 *      unanchored location.
 * Both the lexical and the realpath form of ownFile are tried (symlinked
 * agent trees, macOS firmlink homes).
 */
export function resolveAgentDir(ownFile: string | null, home: string, envAgentDir: string | undefined): string {
	if (envAgentDir) return envAgentDir;
	if (ownFile) {
		// fileURLToPath() and os.homedir() return backslash-separated paths on Windows, but the
		// anchor regex is written with literal forward slashes. Normalize both sides before
		// matching, or the anchor never matches and the gate silently falls back to ~/.pi/agent
		// (the wrong host's config tree).
		const normalizedHome = home.replace(/\\/g, "/");
		const anchor = new RegExp(
			`^${escapeRegExp(normalizedHome)}(/(\\.[^/]+)/(?:agent/)?(?:plugins/node_modules/(?:@[^/]+/)?[^/]+/)?extensions/)`,
		);
		for (const f of baseForms(ownFile)) {
			const m = f.replace(/\\/g, "/").match(anchor);
			if (m) return path.join(home, m[2], "agent");
		}
	}
	return path.join(home, ".pi", "agent");
}

/** The gate's own files and directories below the agent directory, as path segments. Self-protection guards
 *  each one and the modules that read or write one build its path from here, so a rename cannot leave the
 *  guard behind. */
export const GATE_ASSETS = {
	/** The user policy file. */
	policy: ["config", "pi-verdict.json"],
	/** The project-trust store. */
	trust: ["config", "pi-verdict-trust.json"],
	/** The directory command-rule files load from. */
	rules: ["config", "pi-verdict-rules"],
	/** The verdict audit directory. */
	audit: ["verdicts"],
} as const;

/** The plugin enablement file in a host dot directory, which can disable the gate for a project. */
export const PLUGIN_OVERRIDES_FILE = "plugin-overrides.json";

/** Returns the path of one of the gate's assets under `agentDir`. */
export function gateAssetPath(agentDir: string, asset: keyof typeof GATE_ASSETS): string {
	return path.join(agentDir, ...GATE_ASSETS[asset]);
}

/** The file or directory name of an asset, which a shell command spells inside any longer path. */
export function gateAssetName(asset: keyof typeof GATE_ASSETS): string {
	const segments = GATE_ASSETS[asset];
	return segments[segments.length - 1];
}

export function agentDirPath(): string {
	return resolveAgentDir(OWN_FILE_PATH, os.homedir(), process.env.PI_CODING_AGENT_DIR);
}

export function userConfigPath(agentDir: string = agentDirPath()): string {
	return gateAssetPath(agentDir, "policy");
}

/** The project directory name mirrors the host tree: ~/.omp/agent → ".omp", ~/.pi/agent → ".pi" */
export function projectDotDir(agentDir: string): string {
	const d = path.basename(path.dirname(agentDir));
	return d.startsWith(".") ? d : ".pi";
}

export function samePath(a: string, b: string): boolean {
	const n = (p: string) => {
		const r = path.resolve(p);
		return process.platform === "win32" ? r.toLowerCase() : r;
	};
	return n(a) === n(b);
}

/** Whether `dir` is a directory the project-config search never reads from: the home dir and the agent tree's
 *  root parent, so the global tree is never mistaken for a project. */
export function isProjectConfigStop(dir: string, agentDir: string): boolean {
	return [os.homedir(), path.dirname(path.dirname(agentDir))].some((stop) => samePath(stop, dir));
}

/** Nearest <dir>/<dotDir>/pi-verdict.json walking up from cwd, stopping (exclusive) at `isProjectConfigStop`.
 *  Applied only when the project is trusted (see readTrustStore). */
export function findProjectConfig(cwd: string, agentDir: string): string | null {
	const dot = projectDotDir(agentDir);
	let dir = path.resolve(cwd);
	for (;;) {
		if (isProjectConfigStop(dir, agentDir)) return null;
		const candidate = path.join(dir, dot, gateAssetName("policy"));
		if (fs.existsSync(candidate)) return candidate;
		const parent = path.dirname(dir);
		if (parent === dir) return null;
		dir = parent;
	}
}
