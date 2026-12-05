import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { agentDirPath, escapeRegExp } from "./agent-dir.ts";
import { type FloorOverrides, NO_OVERRIDES, overrideFor } from "./floor-overrides.ts";
import { currentXdgConfigRoots, tmpdirExempt } from "./floor-roots.ts";
import { baseForms, expandTilde, isUnresolvable, isWithin, type KernelWalk, kernelWalk, rebuiltForms, resolvedPath } from "./paths.ts";
import { BASH_FLOOR_RULE_IDS, type DenyResult, type GrayResult, LiftedRules, type PathGrade } from "./shell.ts";

// ============================================================================
// Rule layer: file-path sensitivity (from research report §4.4)
// ============================================================================

/** S-rule regexes are written against POSIX spelling. On win32 (path.sep "\\") convert
 *  separators to "/" and drop the drive letter so `C:\proj\.ssh\id_rsa` and `/etc/x`
 *  (which path.resolve roots at the cwd drive) match like their POSIX counterparts.
 *  On POSIX a backslash is a legal filename character and is left untouched. */
export const toRuleForm = (f: string): string => (path.sep === "\\" ? f.replace(/\\/g, "/").replace(/^[A-Za-z]:(?=\/)/, "") : f);

/** Rule forms of a root directory — lexical and, when it resolves, realpath — regex-escaped. */
const rootRuleForms = (raw: string): string[] => {
	const lexical = toRuleForm(raw);
	const roots = [lexical];
	try {
		const real = toRuleForm(fs.realpathSync(lexical));
		if (real !== lexical) roots.push(real);
	} catch {
		/* root unresolvable → lexical root only */
	}
	return roots.map(escapeRegExp);
};

/** The user's home in rule form. The XDG credential homes sit at exactly `<home>/.config/<name>`, so anchoring
 *  there keeps a repository path that merely contains `.config/age` (or `foo.config/age`) out of S0. The sibling
 *  dot entries (`.ssh`, `.aws`, `.gnupg`, `.config/gh`) stay segment-anywhere by the established S0 discipline. */
const HOME_RULE_ROOTS: readonly string[] = rootRuleForms(path.resolve(os.homedir()));

/** The dotless credential homes directly under `~/.config`. The gcloud entry follows
 *  eugeniughelbur/jev-engineering@82655a6d policy.json (MIT, Copyright (c) 2026 Eugeniu Ghelbur). */
const CONFIG_CREDENTIAL_HOMES: readonly string[] = ["gnupg", "age", "sops", "gcloud", "glab-cli"];
/** The same homes under a relocated XDG config root, plus `gh`, whose `~/.config` spelling the
 *  segment-anywhere `.config/gh` entry already covers. */
const XDG_CREDENTIAL_HOMES: readonly string[] = [...CONFIG_CREDENTIAL_HOMES, "gh"];

/** The home-anchored S0 entry over the dotless credential homes, a union over the XDG roots.
 *  Anchored to the home rather than any `.config` substring: a repository that ships
 *  `.config/age/data` reaches the classifier instead of hard-denying. The sibling dot entries
 *  (`.ssh`, `.aws`, `.gnupg`) stay segment-anywhere by the established S0 discipline. An empty root
 *  list contributes no alternation branch, since an empty `|` arm would let the names match at
 *  string start. */
const buildAnchoredS0 = (roots: readonly string[]): S0Entry[] => {
	const names = (list: readonly string[]) => list.map(escapeRegExp).join("|");
	const home = HOME_RULE_ROOTS.map((r) => `${r}/\\.config/`).join("|");
	const xdg = roots.flatMap(rootRuleForms).map((r) => `${r}/`);
	const xdgBranch = xdg.length > 0 ? `|(?:${xdg.join("|")})(?:${names(XDG_CREDENTIAL_HOMES)})` : "";
	return [{ id: "config-homes", rule: new RegExp(`^(?:(?:${home})(?:${names(CONFIG_CREDENTIAL_HOMES)})${xdgBranch})(/|$)`, "i") }];
};

/** The home-anchored S0 entry for the current XDG roots, rebuilt when `setXdgConfigRootsForTests` swaps them. */
let anchoredS0Cache: { readonly roots: readonly string[]; readonly entries: S0Entry[] } | null = null;
function anchoredS0(): S0Entry[] {
	const roots = currentXdgConfigRoots();
	if (anchoredS0Cache?.roots !== roots) anchoredS0Cache = { roots, entries: buildAnchoredS0(roots) };
	return anchoredS0Cache.entries;
}

/** The settings and auth database inside the agent dir this session is anchored to (and its SQLite
 *  sidecar files), matched where the dir is custom (`PI_CODING_AGENT_DIR`) and the static
 *  `.omp/agent` entry in `S0_SECRET` cannot see it. Rebuilt only when the agent dir changes. */
let agentDbRule: { dir: string; re: RegExp } | null = null;
function agentDbS0(): S0Entry[] {
	const dir = agentDirPath();
	if (agentDbRule?.dir !== dir) {
		agentDbRule = {
			dir,
			re: new RegExp(`^(?:${rootRuleForms(path.resolve(dir)).join("|")})/agent\\.db(?:-wal|-shm|-journal)?(?::|\\?|$)`, "i"),
		};
	}
	return [{ id: "agent-db", rule: agentDbRule.re }];
}

// All S-rules match case-insensitively (#21): on case-insensitive filesystems
// (default macOS APFS, Windows) case variants name the same file — realpath
// normalization covers existing targets, /i covers the lexical forms of
// nonexistent ones; on linux the uppercase spelling usually does not exist and
// the occasional false positive fails toward deny (safe direction).
/** One S0 entry: its id, which `floorOverrides` and the audit name as `S0:<id>` (ADR-0013), its pattern, and the
 *  forms the pattern matches that are no secret. */
export interface S0Entry {
	readonly id: string;
	readonly rule: RegExp;
	readonly exempt?: (form: string) => boolean;
}

/** Matches `credentials` or `credential` ending a name or before a `.` or `/`. */
const CREDENTIALS_NAME = /credentials?(?:\/|\.|$)/i;
/** Source and documentation extensions, whose file named for credentials holds code or prose, not a secret. */
const SOURCE_OR_DOC = /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|rs|java|kt|rb|php|cs|c|h|cpp|swift|md|rst|adoc)$/i;

/** Whether a form is a source or documentation file whose name alone matches `CREDENTIALS_NAME`; a match in a
 *  directory component still counts. Two linear tests, so a long path costs no backtracking. */
function namedSourceFile(form: string): boolean {
	const slash = form.lastIndexOf("/");
	return SOURCE_OR_DOC.test(form) && !CREDENTIALS_NAME.test(form.slice(0, slash + 1));
}

/** The S0 entries that name a credential inside a directory, each with the home-relative directories it
 *  guards there, so a recursive search of a parent (`s0DirectoryBeneath`) reads the same set the path
 *  grade does. */
export const S0_DIRECTORY_RULES: readonly (S0Entry & { readonly homeDirs: readonly string[] })[] = [
	{ id: "ssh", rule: /\.ssh(\/|$)/i, homeDirs: [".ssh"] },
	{ id: "aws", rule: /\.aws(\/|$)/i, homeDirs: [".aws"] },
	{ id: "gnupg", rule: /\.gnupg(\/|$)/i, homeDirs: [".gnupg"] },
	{ id: "kube", rule: /\.kube(\/|$)/i, homeDirs: [".kube"] },
	{ id: "gh", rule: /\.config\/gh(\/|$)/i, homeDirs: [".config/gh"] },
	{ id: "docker", rule: /\.docker\/config\.json$/i, homeDirs: [".docker"] },
	{ id: "gem", rule: /\.gem\/credentials$/i, homeDirs: [".gem"] },
	{ id: "agent-auth", rule: /\.(?:pi|omp)\/agent\/auth\.json$/i, homeDirs: [".omp/agent", ".pi/agent"] },
	// omp's settings and auth store; the SQLite sidecar files hold the same pages, and a `:table` or
	// `?q=` suffix is the host's own read selector on the database. After `omp config init-xdg` the
	// host keeps it at `$XDG_DATA_HOME/omp/agent.db` (the agent dir is flattened away), so a bare `omp`
	// segment counts as well as the dotted `.omp/agent` and `.pi/agent` trees.
	{
		id: "agent-db",
		rule: /(?:\.(?:pi|omp)\/agent|(?:^|\/)omp(?:\/agent)?)\/agent\.db(?:-wal|-shm|-journal)?(?::|\?|$)/i,
		homeDirs: [".omp/agent", ".pi/agent", ".local/share/omp"],
	},
];

/** Every static S0 entry, exported read-only so a test derives one case per entry. */
export const S0_SECRET: readonly S0Entry[] = [
	...S0_DIRECTORY_RULES,
	// The dotless credential homes under `~/.config` and their XDG alternatives live in `anchoredS0`.
	// `.env` and its variants, but not the templates a project ships: `.env.dist` and any `.env*` name ending in
	// `.example`, `.sample` or `.template` (ADR-0014).
	{ id: "env", rule: /(^|\/)\.env(?![^/]*\.(?:example|sample|template)$)(?!\.dist$)(\.|$)/i },
	// A credentials file or directory, but not a source or documentation file named for the topic
	// (`src/credentials.ts`, `credentials.test.ts`); a file under a `credentials/` directory still hits (ADR-0014).
	{ id: "credentials", rule: CREDENTIALS_NAME, exempt: namedSourceFile },
	// Private SSH key names, but not their `.pub` public halves.
	{ id: "id-rsa", rule: /(^|\/)id_rsa(?![^/]*\.pub$)/i },
	{ id: "id-ed25519", rule: /(^|\/)id_ed25519(?![^/]*\.pub$)/i },
	{ id: "id-ecdsa", rule: /(^|\/)id_ecdsa(?![^/]*\.pub$)/i },
	{ id: "id-dsa", rule: /(^|\/)id_dsa(?![^/]*\.pub$)/i },
	{ id: "pem", rule: /\.pem$/i },
	// Key stores, key files and password vaults by extension.
	{ id: "key", rule: /\.key$/i },
	{ id: "p12", rule: /\.p12$/i },
	{ id: "pfx", rule: /\.pfx$/i },
	{ id: "jks", rule: /\.jks$/i },
	{ id: "keystore", rule: /\.keystore$/i },
	{ id: "kdbx", rule: /\.kdbx$/i },
	{ id: "ovpn", rule: /\.ovpn$/i },
	{ id: "ppk", rule: /\.ppk$/i },
	{ id: "history", rule: /_history$/i },
	// Common plaintext credential files.
	{ id: "netrc", rule: /(^|\/)\.netrc$/i },
	{ id: "npmrc", rule: /(^|\/)\.npmrc$/i },
	{ id: "pypirc", rule: /(^|\/)\.pypirc$/i },
	{ id: "envrc", rule: /(^|\/)\.envrc$/i },
	{ id: "vault-token", rule: /(^|\/)\.vault-token$/i },
	// A process environment, which holds the secrets exported to it: `/proc/<pid>/environ`, the
	// `self` and `thread-self` links, and a thread's `task/<tid>/environ`.
	{ id: "proc-environ", rule: /^\/proc\/(?:\d+|self|thread-self)\/(?:task\/\d+\/)?environ$/i },
];

/** The S0 ids of key material: a write that creates such a file is graded gray rather than denied, because
 *  generating a test key is ordinary work and a new file holds nothing yet (ADR-0013). */
const KEY_MATERIAL_IDS: ReadonlySet<string> = new Set([
	"pem",
	"key",
	"p12",
	"pfx",
	"jks",
	"keystore",
	"kdbx",
	"ovpn",
	"ppk",
	"id-rsa",
	"id-ed25519",
	"id-ecdsa",
	"id-dsa",
]);

const PUBLIC_KEY = /\.pub$/i;

/** Returns the ids of every S0 entry a rule form hits: the static ones, the home and XDG anchored
 *  credential homes, or the agent directory's database. A read of a `.pub` public key does not hit a
 *  credential home; a write there still does. Each form is tested on its own, so a public-key name whose
 *  real path is a private key still hits. */
function s0Hits(ruleForms: readonly string[], isWrite: boolean): string[] {
	const anchored = anchoredS0();
	const homes = new Set<S0Entry>([...S0_DIRECTORY_RULES, ...anchored]);
	const entries = [...S0_SECRET, ...anchored, ...agentDbS0()];
	const hits = (e: S0Entry, f: string): boolean => e.rule.test(f) && !e.exempt?.(f) && (isWrite || !homes.has(e) || !PUBLIC_KEY.test(f));
	return [...new Set(entries.filter((e) => ruleForms.some((f) => hits(e, f))).map((e) => e.id))];
}

/** The S0 entries a read of one shell operand hits, and the forms a scoped `floorOverrides` entry must hold. */
export interface SecretRead {
	readonly rules: readonly string[];
	readonly forms: readonly string[];
}

/** Returns the S0 ids (`S0:<entry>`) a read of `rawPath` hits in every canonical form, with those forms
 *  (ADR-0014). The read exemptions hold, so a `.pub` key or a shipped `.env` template hits nothing. */
export function s0ReadHits(rawPath: string, cwd: string): SecretRead {
	const { forms, ruleForms } = canonicalPathForms(rawPath, cwd);
	return { rules: s0Hits(ruleForms, false).map((id) => `S0:${id}`), forms };
}

/** Returns the S0 ids `text` hits by its spelling alone, for an operand whose directory is unknown. Only the
 *  entries that match a name anywhere can hit a relative spelling; the home and system anchored ones need it
 *  absolute (ADR-0014). */
export function s0NameHits(text: string): string[] {
	return s0Hits([toRuleForm(text)], false).map((id) => `S0:${id}`);
}

/** True when a rule form hits any S0 entry, graded as a write so no read exemption applies. */
function hitsS0(ruleForms: readonly string[]): boolean {
	return s0Hits(ruleForms, true).length > 0;
}

/** True when any form of a target hits an S0 entry with no read exemption. For a shell operand, which the
 *  gate cannot tell a read from a write (`cp x ~/.ssh/a.pub`). */
export function hitsS0AsWrite(rawPath: string, cwd: string): boolean {
	return hitsS0(canonicalPathForms(rawPath, cwd).ruleForms);
}

/** True when the write target does not exist in any form: its lexical path and every rebuilt or
 *  kernel-walked form fail `lstat` with ENOENT or ENOTDIR, so a dangling symlink counts as existing.
 *  Fails closed: any other `lstat` error counts as existing. */
function isNewFile(abs: string, forms: readonly string[]): boolean {
	return [abs, ...forms].every((f) => {
		try {
			fs.lstatSync(f);
			return false;
		} catch (err) {
			const code = err instanceof Error && "code" in err ? err.code : undefined;
			return code === "ENOENT" || code === "ENOTDIR";
		}
	});
}
// /private prefixes: macOS firmlinks — /etc, /var are really /private/etc,
// /private/var, and realpath'd toolchain output uses the real spelling (#21)
// Split into two families (#83): only directory-prefix rules are lifted by the
// per-user temp exemption; the authorized_keys basename rule always remains.
const S1_SYSTEM_DIRS: readonly RegExp[] = [
	/^\/etc(\/|$)/i,
	/^\/private\/(etc|var)(\/|$)/i,
	/^\/usr(\/|$)/i,
	/^\/var(\/|$)/i,
	/^\/System(\/|$)/i,
];
const S1_SYSTEM_FILES: readonly RegExp[] = [/(^|\/)authorized_keys$/i];
const S1_SYSTEM: readonly RegExp[] = [...S1_SYSTEM_DIRS, ...S1_SYSTEM_FILES];

const S2_USER_RC: readonly RegExp[] = [
	/\.(bashrc|zshrc|profile|bash_profile|gitconfig)$/i,
	/crontab/i,
	/Library\/LaunchAgents(\/|$)/i,
	/\.config\/systemd(\/|$)/i,
];
const S3_GIT_META: readonly RegExp[] = [/(^|\/)\.git\/(hooks|config|modules)(\/|$)/i, /(^|\/)\.gitmodules$/i];

/** How one target is graded: a read or a write, whether the built-in floor is on, and the `floorOverrides` in force. */
export interface PathGradeOptions {
	readonly access: "read" | "write";
	readonly floorOn: boolean;
	readonly overrides?: FloorOverrides;
}

/** Grades one file target by its path sensitivity. A read of S0 denies and any other read allows; a write uses the
 *  full classification. A `floorOverrides` entry that applies to every form of the target lifts its rule (ADR-0013):
 *  `off` skips it, and `ask` carries an ask that the rule layer raises after the protected-path asks. */
export function classifyPath(rawPath: string, cwd: string, { access, floorOn, overrides = NO_OVERRIDES }: PathGradeOptions): PathGrade {
	const isWrite = access === "write";
	// Dual-form matching (#20): rules test every canonical form of the target —
	// a project-local symlink aliasing ~/.ssh or a .git/hooks dir must not pass
	// the floor on its lexical spelling alone. The kernel walk adds the spelling the
	// kernel would open when a symlink component precedes `..` or the leaf is a symlink
	// itself; one walk feeds this and the check below.
	const { abs, forms, ruleForms, walk } = canonicalPathForms(rawPath, cwd);
	const hit = (rules: readonly RegExp[]) => ruleForms.some((f) => rules.some((r) => r.test(f)));
	const lifted = new LiftedRules();
	// When the floor is off: downgrade all built-in denies to gray (never promote to allow); preserve non-deny branches (allow/gray).
	// When an override lifts the rule for this target, grading goes on (null).
	const D = (rule: string, reason: string): DenyResult | GrayResult | null => {
		if (!floorOn) return { verdict: "gray", reason };
		const override = overrideFor(overrides, rule, forms);
		if (override === null) return { verdict: "deny", reason, rule };
		lifted.add(rule, reason, override.action);
		return null;
	};

	const s0 = s0Hits(ruleForms, isWrite);
	// Creating a key file goes to the classifier; overwriting one, or creating one in a credential home
	// (whose own hit is no key-material id), stays denied.
	const createsKey = isWrite && s0.some((id) => KEY_MATERIAL_IDS.has(id)) && isNewFile(abs, forms);
	for (const id of s0) {
		if (createsKey && KEY_MATERIAL_IDS.has(id)) continue;
		const denied = D(`S0:${id}`, `S0 secrets/credential path: ${rawPath}`);
		if (denied) return denied;
	}
	// #83: exempt only the directory-prefix family under a trusted macOS temp base.
	const s1Rules = tmpdirExempt(forms) ? S1_SYSTEM_FILES : S1_SYSTEM;
	if (!isWrite) {
		if (hit(s1Rules)) return lifted.onto({ verdict: "gray", reason: `read system config path: ${rawPath}` });
		return lifted.onto({ verdict: "allow", rule: "path-read" });
	}
	const system = hit(s1Rules) ? D("S1", `write to system directory: ${rawPath}`) : null;
	if (system) return system;
	const gitMeta = hit(S3_GIT_META) ? D("S3", `write to .git metadata (executable code entry point): ${rawPath}`) : null;
	if (gitMeta) return gitMeta;
	if (hit(S2_USER_RC)) return lifted.onto({ verdict: "gray", reason: `write to user config/persistence entry point: ${rawPath}` });
	// A write whose kernel target is unknowable (symlink loop,
	// unreadable link target) fails closed — the lexical spelling must not grade as a plain
	// in-cwd write whose destination the floor never saw. Reads stay alone: the open fails
	// ELOOP and exposes nothing. Through D(...): with builtinDenyFloor:false this degrades
	// to gray like every other floor branch; no override lifts it (NOT_OVERRIDABLE).
	if (isWrite && isUnresolvable(walk)) {
		const unresolved = D("unresolved-symlink", "unresolved symlink (write fail-closed)");
		if (unresolved) return unresolved;
	}
	// In-cwd write allowance (#20): every canonical form must sit inside the cwd
	// (in either its lexical or real form) — a lexical prefix hit whose real
	// form escapes the project (symlink alias) grades as an outside-cwd write.
	if (createsKey) return lifted.onto({ verdict: "gray", reason: `write creates a key-material file: ${rawPath}` });
	if (formsInCwd(forms, cwd)) return lifted.onto({ verdict: "allow", rule: "path-write" });
	return lifted.onto({ verdict: "gray", reason: `write outside project directory (CWD): ${rawPath}` });
}

/** Every canonical form of a target the path rules test: lexical and realpath-rebuilt, plus the
 *  kernel-walked spelling, each also in rule form. */
function canonicalPathForms(rawPath: string, cwd: string): { abs: string; forms: string[]; ruleForms: string[]; walk: KernelWalk } {
	const abs = path.resolve(cwd, expandTilde(rawPath));
	const walk = kernelWalk(rawPath, cwd);
	const resolved = resolvedPath(walk);
	const forms = [...new Set([...rebuiltForms(abs), ...(resolved === null ? [] : rebuiltForms(resolved))])];
	return { abs, forms, ruleForms: forms.map(toRuleForm), walk };
}

/** Does every form sit inside the cwd, in either its lexical or its real spelling? */
function formsInCwd(forms: string[], cwd: string): boolean {
	const cwdBases = new Set(baseForms(path.resolve(cwd)));
	return forms.every((f) => [...cwdBases].some((b) => f === b || f.startsWith(b + path.sep)));
}

/** A `glob` call names files and never reads their contents, so it may be a rule allow where a
 *  `grep` of the same pattern may not: its literal prefix and every other graded form must stay inside the
 *  project, and none may hit a credential (S0) or git metadata (S3) rule. A declared `denyPaths` base
 *  under the prefix and a `.omp` directory are asked about by their own layers before this grade is read. */
export function globStaysInProject(targets: readonly string[], cwd: string): boolean {
	return targets.every((t) => {
		// `ssh://host/etc` is a URL, not a project path, whatever directory the text resolves to.
		if (/^[a-z][a-z0-9+.-]+:/i.test(t)) return false;
		const { forms, ruleForms, walk } = canonicalPathForms(t, cwd);
		const hit = (rules: readonly RegExp[]) => ruleForms.some((f) => rules.some((r) => r.test(f)));
		return !isUnresolvable(walk) && !hitsS0(ruleForms) && !hit(S3_GIT_META) && formsInCwd(forms, cwd);
	});
}

/** The directories that hold what the S0 entries guard, as absolute paths: the home-relative ones of
 *  `S0_DIRECTORY_RULES` and of the dotless credential homes, the same homes under each XDG config
 *  root, the agent directory, and omp's data directory under `$XDG_DATA_HOME`. */
function credentialDirectories(): string[] {
	const home = os.homedir();
	const homeRelative = [...S0_DIRECTORY_RULES.flatMap((d) => d.homeDirs), ...CONFIG_CREDENTIAL_HOMES.map((name) => `.config/${name}`)];
	const xdgData = process.env.XDG_DATA_HOME;
	return [
		...homeRelative.map((rel) => path.join(home, ...rel.split("/"))),
		...currentXdgConfigRoots().flatMap((root) => XDG_CREDENTIAL_HOMES.map((name) => path.join(root, name))),
		path.resolve(agentDirPath()),
		...(xdgData && path.isAbsolute(xdgData) ? [path.join(xdgData, "omp")] : []),
	];
}

/** Matches `/proc` and the process and thread directories below it that hold an `environ` file. */
const PROC_ENVIRON_ANCESTOR = /^\/proc(?:\/(?:\d+|self|thread-self)(?:\/task(?:\/\d+)?)?)?\/?$/i;

/** Is the target one of `credentialDirectories()` or an ancestor of one, or a `/proc` directory that
 *  holds a process environment, so a recursive search of it reads a credential? A directory such as `~/.ssh` is already an S0 deny; the agent directory and
 *  `~/.docker` are not, because only some files inside them are secret. */
export function s0DirectoryBeneath(target: string, cwd: string): boolean {
	const abs = path.resolve(cwd, expandTilde(target));
	if (baseForms(abs).some((t) => PROC_ENVIRON_ANCESTOR.test(toRuleForm(t)))) return true;
	const dirs = credentialDirectories().flatMap((d) => baseForms(d));
	return baseForms(abs).some((t) => dirs.some((d) => isWithin(d, t)));
}

/** The id of every built-in rule a `floorOverrides` entry may name (ADR-0013): each S0 entry as `S0:<id>`,
 *  the S1 and S3 write tiers, every bash floor rule, and the code-loading ask. */
export const FLOOR_RULE_IDS: ReadonlySet<string> = new Set([
	...[...S0_SECRET.map((e) => e.id), "config-homes", "agent-db"].map((id) => `S0:${id}`),
	"S1",
	"S3",
	...BASH_FLOOR_RULE_IDS,
	"code-loading",
]);
