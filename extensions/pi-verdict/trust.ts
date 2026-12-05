import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { agentDirPath, gateAssetPath, samePath } from "./agent-dir.ts";
import { baseForms } from "./paths.ts";
import { errorMessage, isRecord, readJsonObject } from "./untyped.ts";

// ---- project trust (gate-owned; the host's own trust notion is not usable: omp always reports trusted) ----

export const TRUST_CHOICE = "Trust — apply this project's config (remembered)";
export const NOT_NOW_CHOICE = "Not now — ignore it this session";
export const NEVER_CHOICE = "Never — ignore it and don't ask again";

/** The trust store of `agentDir`, the global agent directory when none is given. */
export function trustStorePath(agentDir: string = agentDirPath()): string {
	return gateAssetPath(agentDir, "trust");
}

/** The directory that contains the project's dot dir */
export function projectRootOf(configPath: string): string {
	return path.dirname(path.dirname(configPath));
}

/** Exact-root match only, never subtrees */
export function rootIn(root: string, list: readonly string[]): boolean {
	const rootForms = baseForms(root);
	return list.some((t) => baseForms(t).some((tf) => rootForms.some((rf) => samePath(tf, rf))));
}

interface TrustLists {
	readonly trusted: readonly string[];
	readonly untrusted: readonly string[];
	readonly hashes: Readonly<Record<string, string>>;
}

/** The trust store as read. A `damaged` store carries the lists that could be read (an unreadable file leaves
 *  them empty), so a root the user refused stays refused; `error` says what was wrong. */
export type TrustStore = (TrustLists & { readonly status: "ok" }) | (TrustLists & { readonly status: "damaged"; readonly error: string });

/** Whether a trust decision was saved. */
export type TrustRecordResult = { readonly kind: "recorded" } | { readonly kind: "failed"; readonly error: string };

/** sha256 of a file's bytes, or null when it cannot be read. */
function hashFile(p: string): string | null {
	try {
		return createHash("sha256").update(fs.readFileSync(p)).digest("hex");
	} catch {
		return null;
	}
}

/** Reads the trust store of `agentDir`, the global agent directory when none is given; a missing file is an empty store. */
export function readTrustStore(agentDir: string = agentDirPath()): TrustStore {
	const p = trustStorePath(agentDir);
	if (!fs.existsSync(p)) return { status: "ok", trusted: [], untrusted: [], hashes: {} };
	const read = readJsonObject(p);
	if (read.kind !== "object") {
		const why = read.kind === "unreadable" ? read.detail : "top level must be a JSON object";
		return { status: "damaged", trusted: [], untrusted: [], hashes: {}, error: `trust file unreadable: ${why} (${p})` };
	}
	const obj = read.value;
	const list = (key: "trusted" | "untrusted"): { paths: string[]; error: string | null } => {
		const v = obj[key];
		if (v === undefined) return { paths: [], error: null };
		if (!Array.isArray(v)) return { paths: [], error: `trust file ${key}: must be an array of paths (${p})` };
		return { paths: v.flatMap((x) => (typeof x === "string" && x.trim() ? [path.resolve(x.trim())] : [])), error: null };
	};
	const trusted = list("trusted");
	const untrusted = list("untrusted");
	const error = trusted.error ?? untrusted.error;
	const hashes: Record<string, string> = {};
	const rawHashes = obj.hashes;
	if (isRecord(rawHashes)) {
		for (const [k, v] of Object.entries(rawHashes)) {
			if (typeof v === "string" && v) hashes[path.resolve(k)] = v;
		}
	}
	const lists = { trusted: trusted.paths, untrusted: untrusted.paths, hashes };
	return error === null ? { status: "ok", ...lists } : { status: "damaged", ...lists, error };
}

/** Trust state for a project root whose override config sits at `configPath`.
 *  "trusted" requires both a recorded root and a content-hash match: the approved
 *  override must be byte-for-byte the one the user saw (TOCTOU guard — a later commit
 *  or PR to a trusted repo re-prompts instead of silently widening the gate). */
export function projectTrustState(root: string, configPath: string, store: TrustStore): "trusted" | "untrusted" | "undecided" {
	if (rootIn(root, store.untrusted)) return "untrusted";
	if (!rootIn(root, store.trusted)) return "undecided";
	const approved = store.hashes[path.resolve(root)];
	if (!approved) return "undecided"; // legacy entry without a hash — re-prompt once
	return hashFile(configPath) === approved ? "trusted" : "undecided";
}

/** Persist a trust decision for a project root (and, for "trusted", the approved
 *  override's content hash). A damaged file is never overwritten (the user may have hand-edited it). */
export function recordTrust(
	root: string,
	decision: "trusted" | "untrusted",
	configPath: string | null = null,
	agentDir: string = agentDirPath(),
): TrustRecordResult {
	const store = readTrustStore(agentDir);
	if (store.status === "damaged") return { kind: "failed", error: store.error };
	const key = path.resolve(root);
	const trusted = store.trusted.filter((e) => !rootIn(root, [e]));
	const untrusted = store.untrusted.filter((e) => !rootIn(root, [e]));
	const hashes = { ...store.hashes };
	delete hashes[key];
	if (decision === "trusted") {
		trusted.push(key);
		const hash = configPath ? hashFile(configPath) : null;
		if (hash) hashes[key] = hash;
	} else {
		untrusted.push(key);
	}
	const p = trustStorePath(agentDir);
	try {
		fs.mkdirSync(path.dirname(p), { recursive: true });
		fs.writeFileSync(p, JSON.stringify({ trusted, untrusted, hashes }, null, 2) + "\n");
	} catch (err) {
		return { kind: "failed", error: `could not write ${p}: ${errorMessage(err)}` };
	}
	return { kind: "recorded" };
}
