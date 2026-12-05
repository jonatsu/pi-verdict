import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

// ============================================================================
// Canonical forms: the only implementation of both tiers of dual-form matching (see the “dual-form matching” entry in CONTEXT.md).
// ============================================================================

/**
 * Base tier (ADR-0002): lexical absolute form + full-path realpath form (realpath resolves symlinks transitively;
 * on failure—target does not exist, glob token—downgrade to lexical form only). denyPaths and all
 * “base-side” dual-form sets (cwd base, agentDir, install root) use this tier.
 */
export function baseForms(p: string): string[] {
	const out = [p];
	try {
		const r = fs.realpathSync(p);
		if (r !== p) out.push(r);
	} catch {
		/* Does not exist: lexical form only */
	}
	return out;
}

/**
 * Ancestor-rebuilt tier (#20): beyond base forms, when the target does not exist, rebuild its real form stepwise
 * from the nearest existing ancestor's realpath—symlink aliases expose their real location even if the final
 * segment does not exist. Use this tier for decisions where accidental allows are costly (path-sensitivity floor);
 * denyPaths do not move up a tier (ADR-0002).
 */
export function rebuiltForms(abs: string): string[] {
	const out = new Set<string>([abs]);
	let dir = abs;
	const tail: string[] = [];
	for (;;) {
		try {
			const real = fs.realpathSync(dir);
			out.add(path.join(real, ...tail));
			return [...out];
		} catch {
			const parent = path.dirname(dir);
			if (parent === dir) return [...out];
			tail.unshift(path.basename(dir));
			dir = parent;
		}
	}
}

/** Splitter for walk tails and readlink targets: on POSIX a backslash is a legal filename
 *  character, so only `/` separates components; win32 treats both. */
const SPLIT_PATH_SEPS = process.platform === "win32" ? /[\\/]+/ : /\/+/;

/** Linux's `PATH_MAX`. A longer spelling is content, not a path, so `kernelWalk` leaves it unwalked and fails to no form. */
export const MAX_WALKED_PATH_LENGTH = 4096;

/** Symlink-expansion budget for kernelWalk: a chain deeper than this is unresolvable, not walked. */
const SYMLINK_HOP_BUDGET = 8;

/** What `kernelWalk` found: the spelling the kernel opens, no walk (the spelling needs none, or is no path),
 *  or a spelling the walk cannot resolve (a symlink loop, an unreadable link target, too many hops). */
export type KernelWalk =
	| { readonly kind: "resolved"; readonly path: string }
	| { readonly kind: "unwalked" }
	| { readonly kind: "unresolvable" };

const UNWALKED: KernelWalk = { kind: "unwalked" };
const UNRESOLVABLE: KernelWalk = { kind: "unresolvable" };

/** The spelling a walk resolved to, or null when it has none: no walk ran, or the walk is unresolvable. */
export function resolvedPath(walk: KernelWalk): string | null {
	switch (walk.kind) {
		case "resolved":
			return walk.path;
		case "unwalked":
		case "unresolvable":
			return null;
		default: {
			const unhandled: never = walk;
			return unhandled;
		}
	}
}

/** Whether the spelling's target is unknowable, so a write to it must fail closed. */
export function isUnresolvable(walk: KernelWalk): boolean {
	switch (walk.kind) {
		case "unresolvable":
			return true;
		case "resolved":
		case "unwalked":
			return false;
		default: {
			const unhandled: never = walk;
			return unhandled;
		}
	}
}

/** Kernel-faithful walk of a spelling a host may open verbatim:
 *  symlinked components are resolved as the path descends and `..` applies to the already-resolved
 *  parent, unlike path.resolve's lexical collapse. omp's file tools return an *absolute* input to the
 *  filesystem verbatim (`resolveToCwd`: `isAbsolute ? expanded : path.resolve(cwd, expanded)`), so
 *  `link/../x` (link -> /) opens `/x` while path.resolve names `<dir>/x` — the floor must see the
 *  spelling the kernel would. The walk runs when the spelling contains `..` (what makes lexical
 *  collapse diverge) OR when the leaf itself is a symlink: a dangling or looping leaf has no
 *  realpath, so only readlink sees the file a later kernel open/create would touch (a
 *  missing leaf fails the kernel call regardless — the lexical candidate is what the kernel sees).
 *  Per component: realpath success advances; on failure lstat decides — a symlink expands via
 *  readlink (`SYMLINK_HOP_BUDGET`; exceeding marks the spelling unresolved), an existing non-link
 *  or a missing final component keeps the lexical candidate. A looping or unreadable link target
 *  is `unresolvable` — writes must fail closed there. Expands `~` as `expandTilde` does and caps length
 *  so a content-sized argument is not walked as a path. */
export function kernelWalk(rawPath: string, cwd: string): KernelWalk {
	if (!rawPath || rawPath.length > MAX_WALKED_PATH_LENGTH) return UNWALKED;
	const expanded = expandTilde(rawPath);
	if (!expanded.includes("..")) {
		try {
			if (!fs.lstatSync(path.resolve(cwd, expanded)).isSymbolicLink()) return UNWALKED;
		} catch {
			return UNWALKED;
		}
	}
	const absolute = path.isAbsolute(expanded);
	const root = absolute ? path.parse(expanded).root : path.resolve(cwd);
	const tail = absolute ? expanded.slice(root.length) : expanded;
	let resolved = root;
	const parts = tail.split(SPLIT_PATH_SEPS);
	let hops = 0;
	for (let part = parts.shift(); part !== undefined; part = parts.shift()) {
		if (part === "" || part === ".") continue;
		if (part === "..") {
			resolved = path.dirname(resolved);
			continue;
		}
		const candidate = path.join(resolved, part);
		try {
			resolved = fs.realpathSync(candidate);
			continue;
		} catch {
			/* Did not resolve — dangling link, loop, or missing component: lstat decides. */
		}
		let st: fs.Stats;
		try {
			st = fs.lstatSync(candidate);
		} catch {
			// Missing final component: the lexical candidate is what the kernel sees/creates.
			resolved = candidate;
			continue;
		}
		if (!st.isSymbolicLink()) {
			resolved = candidate;
			continue;
		}
		let target: string;
		try {
			target = fs.readlinkSync(candidate);
		} catch {
			return UNRESOLVABLE;
		}
		hops++;
		if (hops > SYMLINK_HOP_BUDGET) return UNRESOLVABLE;
		if (path.isAbsolute(target)) {
			resolved = path.parse(target).root;
			parts.unshift(...target.slice(path.parse(target).root.length).split(SPLIT_PATH_SEPS));
		} else {
			parts.unshift(...target.split(SPLIT_PATH_SEPS));
		}
	}
	return { kind: "resolved", path: resolved };
}

/** Kernel-faithful forms (floor + self-protection tier, #20): the walk result passed through the
 *  ancestor-rebuild tier — a resolvable spelling contributes its rebuilt forms, a skipped or
 *  unresolvable walk contributes nothing. The self-protection helpers share this derivation;
 *  classifyPath consumes the walk result directly so one walk feeds forms + the fail-closed flag. */
export function kernelForms(rawPath: string, cwd: string): string[] {
	const resolved = resolvedPath(kernelWalk(rawPath, cwd));
	return resolved === null ? [] : rebuiltForms(resolved);
}

/** Kernel-true spelling only — the base tier for `denyPathForms` and user-rule targets:
 *  no ancestor rebuild (ADR-0002's no-rebuild rule is unchanged), and gated on `..` so a plain
 *  path token pays no syscall walk. Null when the spelling has no `..` (those spellings stay
 *  base tier) or the walk is skipped/unresolvable. */
export function kernelPath(rawPath: string, cwd: string): string | null {
	if (!rawPath.includes("..")) return null;
	return resolvedPath(kernelWalk(rawPath, cwd));
}

/** Case-insensitive filesystems (default macOS APFS, Windows) compare path strings
 *  case-folded; realpath already normalizes case whenever it resolves, this covers
 *  the lexical-only forms of nonexistent targets (#21). Linux stays case-sensitive.
 * Folded comparison is used only by denyPaths (S-rule comparison discipline lives in regex /i
 * —each keeps its own and is not unified by this module; see the “dual-form matching” entry). */
export const CASE_INSENSITIVE_FS = process.platform === "darwin" || process.platform === "win32";

/** Lowercases `s` when the filesystem it names ignores case. The flag is a parameter so a test can run either
 *  platform's branch on any host. */
export const foldCase = (s: string, caseInsensitive: boolean): string => (caseInsensitive ? s.toLowerCase() : s);
export const fold = (s: string): string => foldCase(s, CASE_INSENSITIVE_FS);

/** True when `child` is `base` or lies beneath it, compared case-folded on case-insensitive filesystems.
 *  A base that already ends in a separator, such as the filesystem root, contains every path under it. */
export function isWithin(child: string, base: string, caseInsensitive: boolean = CASE_INSENSITIVE_FS): boolean {
	const c = foldCase(child, caseInsensitive);
	const b = foldCase(base, caseInsensitive);
	return c === b || c.startsWith(b.endsWith(path.sep) ? b : b + path.sep);
}

/** Returns the part of `child` below `base` in `child`'s own spelling, or null when `child` is `base`
 *  itself or lies outside it; compared as `isWithin` compares. */
export function relativeBeneath(child: string, base: string): string | null {
	if (fold(child) === fold(base) || !isWithin(child, base)) return null;
	return child.slice(base.endsWith(path.sep) ? base.length : base.length + 1);
}

/** Expands a leading tilde the way the host opens it, so every layer grades the file the host opens:
 *  `~` is the home directory, `~/x` and `~\x` append to it without normalizing (a `..` stays for the kernel
 *  walk to follow through a symlink), and `~name` is `$HOME/name`, not another user's home. Mirrors omp's
 *  `expandTilde` (19.2.1). */
export function expandTilde(p: string, home: string = os.homedir()): string {
	if (p === "~") return home;
	if (p.startsWith("~/") || p.startsWith("~\\")) return home + p.slice(1);
	if (p.startsWith("~")) return path.join(home, p.slice(1));
	return p;
}
