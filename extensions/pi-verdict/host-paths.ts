import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { BASH_MAX_MATCH_LEN } from "./shell.ts";

// ============================================================================
// Host path spelling: the forms a path can take before the host opens it
//
// omp rewrites a path argument before it opens the file, so the spelling the model wrote is not
// always the path that is read. Every file or scope target is therefore graded in its raw form and
// in each form the host can resolve it to, and the worst grade wins. This is the one place that
// knows the host's rewrites; the floor, denyPaths, gateOmpDir, self-protection, user rules and the
// transcript redactor all read their targets through `hostPathForms` (ADR-0009 amendment).
// ============================================================================

/** URL schemes that omp's InternalUrlRouter registers (18.12.6). Only these are URLs to the host;
 *  any other `scheme://` text is an ordinary relative path. */
const HOST_INTERNAL_SCHEMES: ReadonlySet<string> = new Set([
	"skill",
	"rule",
	"memory",
	"agent",
	"history",
	"artifact",
	"local",
	"proc",
	"cfg",
	"ssh",
	"security",
	"vault",
	"issue",
	"pr",
	"mr",
	"mcp",
	"omp",
	"xd",
	"attachment",
	"conflict",
]);

export function isHostInternalUrl(target: string): boolean {
	const match = /^([a-z][a-z0-9+.-]*):\/\//i.exec(target);
	return match !== null && HOST_INTERNAL_SCHEMES.has(match[1].toLowerCase());
}

/** `@` is a shorthand only before the shapes the host recognizes; `@my-file.txt` stays literal. */
function stripHostAtPrefix(target: string): string {
	if (!target.startsWith("@")) return target;
	const rest = target.slice(1);
	const shorthand = rest.startsWith("/") || rest === "~" || rest.startsWith("~/") || path.win32.isAbsolute(rest) || isHostInternalUrl(rest);
	return shorthand ? rest : target;
}

const HOST_UNICODE_SPACES = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/g;

function hostFileUrlToPath(target: string): string {
	if (!target.toLowerCase().startsWith("file://")) return target;
	try {
		return fileURLToPath(target);
	} catch {
		return target;
	}
}

/** Strips the Win32 extended-length prefixes (`\\?\C:\x`, `\\?\UNC\server\share`) on every platform,
 *  because an extra form only widens what is graded. */
function stripExtendedLengthPrefix(target: string): string {
	const unc = /^\\\\[?][?]?\\UNC[\\/]([^\\/]+)[\\/](.+)$/i.exec(target);
	if (unc) return `\\\\${unc[1]}\\${unc[2]}`;
	const drive = /^\\\\[?][?]?\\([A-Za-z]:[\\/].*)$/.exec(target);
	return drive ? drive[1] : target;
}

function expandHostTilde(target: string, home: string): string {
	if (target === "~") return home;
	if (target.startsWith("~/") || target.startsWith("~\\")) return home + target.slice(1);
	// `~name` is `$HOME/name`: the host joins the remainder onto the home directory.
	if (target.startsWith("~")) return path.join(home, target.slice(1));
	return target;
}

/** The path the host opens for a model-written path argument; mirrors omp's expandPath (18.6.1).
 *  A stray leading `:` goes first, then the `@` shorthand, unicode spaces, a `file://` URL, a Win32
 *  extended-length prefix and the tilde. */
export function expandHostPath(target: string, home: string = os.homedir()): string {
	const colonless = /^:(?=[/\\~]|\.\.?[/\\]|[A-Za-z]:)/.test(target) ? target.slice(1) : target;
	const spaced = stripHostAtPrefix(colonless).replace(HOST_UNICODE_SPACES, " ");
	return expandHostTilde(stripExtendedLengthPrefix(hostFileUrlToPath(spaced)), home);
}

/** Longest target the host spellings are derived for: a longer one is an over-cap action that is
 *  asked about before any allow, so deriving forms for it would only cost time. */
const HOST_PATH_FORMS_MAX_CHARS = BASH_MAX_MATCH_LEN;

const SELECTOR_LINE_RANGE = String.raw`L?(\d+)(?:(\.\.|[-+])L?(\d+)?)?`;
const SELECTOR_RANGE_CHUNK = `${SELECTOR_LINE_RANGE}(?<=[\\d.-])`;
const SELECTOR_TAIL = String.raw`-\d+`;
// A comma list may mix ranges and tails (`1-12,-15`); a lone tail is a one-chunk list.
const SELECTOR_LIST_CHUNK = `(?:${SELECTOR_RANGE_CHUNK}|${SELECTOR_TAIL})`;
const SELECTOR_LIST = `${SELECTOR_LIST_CHUNK}(?:,${SELECTOR_LIST_CHUNK})*`;
const SELECTOR_RE = new RegExp(`^(?:${SELECTOR_LIST}|raw|conflicts|img)$`, "i");
const SELECTOR_RANGE_ONLY_RE = new RegExp(`^${SELECTOR_LIST}$`, "i");

/** Moves a list that repeats its selector colon after a comma (`a:1-30,:-30`) out of the base, so the
 *  base is the path in front of the whole list. */
function foldRepeatedListColons(base: string): string {
	let folded = base;
	while (folded.endsWith(",")) {
		const colon = folded.lastIndexOf(":");
		if (colon < 1 || !SELECTOR_RANGE_ONLY_RE.test(folded.slice(colon + 1, -1))) break;
		folded = folded.slice(0, colon);
	}
	return folded;
}

/** The path with a trailing read selector (a range and tail list such as `:1-12,-15`, `:raw`,
 *  `:conflicts`, `:img`, or one list plus `:raw`) removed, or null when the text carries none; mirrors
 *  omp's `splitPathAndSel` (18.12.6). `foldListColons: false` keeps a repeated list colon in the base
 *  (`a:1-30,:-30` peels only `:-30`), the split the host takes when that shorter path is a real file.
 *  The host opens the peeled path, so `.env:raw` reads `.env`. */
function peelHostSelector(target: string, foldListColons = true): string | null {
	const colon = target.lastIndexOf(":");
	if (colon <= 0) return null;
	const candidate = target.slice(colon + 1);
	if (!SELECTOR_RE.test(candidate)) return null;
	let base = target.slice(0, colon);
	let rawSuffix = false;
	if (/^raw$/i.test(candidate)) {
		const inner = base.lastIndexOf(":");
		if (inner > 0 && SELECTOR_RANGE_ONLY_RE.test(base.slice(inner + 1))) {
			base = base.slice(0, inner);
			rawSuffix = true;
		}
		if (!rawSuffix) return base;
	} else if (!SELECTOR_RANGE_ONLY_RE.test(candidate)) {
		return base;
	}
	if (foldListColons) base = foldRepeatedListColons(base);
	const inner = base.lastIndexOf(":");
	return !rawSuffix && inner > 0 && /^raw$/i.test(base.slice(inner + 1)) ? base.slice(0, inner) : base;
}

const normalizeHostPathEntry = (entry: string): string => {
	const trimmed = entry.trim();
	return trimmed.length > 1 && trimmed.startsWith('"') && trimmed.endsWith('"') ? trimmed.slice(1, -1) : trimmed;
};

/** Splits at every top-level separator; a backslash escapes the next character and a brace group is
 *  not split, as in omp's splitTopLevelDelimitedPath (18.6.1). */
function splitTopLevel(entry: string, isSeparator: (ch: string) => boolean): string[] {
	const parts: string[] = [];
	let braceDepth = 0;
	let start = 0;
	for (let i = 0; i < entry.length; i++) {
		const ch = entry[i];
		if (ch === "\\" && i + 1 < entry.length) {
			i++;
		} else if (ch === "{") {
			braceDepth++;
		} else if (ch === "}") {
			if (braceDepth > 0) braceDepth--;
		} else if (braceDepth === 0 && isSeparator(ch)) {
			parts.push(entry.slice(start, i));
			start = i + 1;
		}
	}
	parts.push(entry.slice(start));
	return parts;
}

const HOST_LIST_SEPARATORS: ReadonlyArray<(ch: string) => boolean> = [
	(ch) => ch === ";",
	(ch) => ch === ",",
	(ch) => /\s/.test(ch),
	(ch) => ch === ";" || ch === "," || /\s/.test(ch),
];

/** Every part omp's expandDelimitedPathEntries (18.6.1) can split one entry into. The host tries `;`,
 *  then `,`, then whitespace, then all three, and keeps the first split whose parts resolve; the gate
 *  cannot tell which one wins, so it grades the parts of every split. */
function hostPathListParts(entry: string): string[] {
	const parts = new Set<string>();
	for (const isSeparator of HOST_LIST_SEPARATORS) {
		const raw = splitTopLevel(entry, isSeparator);
		if (raw.length < 2) continue;
		for (const part of raw.map(normalizeHostPathEntry)) if (part.length > 0) parts.add(part);
	}
	return [...parts];
}

export interface HostPathFormOptions {
	/** Also grade the path with a trailing read selector removed. */
	peelSelector?: boolean;
	/** Also grade each part of a `;`, `,` or whitespace separated list. */
	splitList?: boolean;
	/** Also grade the path with a `?q=` or `?query=` selector removed, and an SQLite database path without
	 *  its table or query selector. */
	peelImageQuestion?: boolean;
	/** Also grade the path with shell escapes (`\ `, `\(`) removed. */
	unescapeShell?: boolean;
}

/** Every spelling of one target that the gate must grade: the raw text and the host's expansion of
 *  it, plus, as `how` asks, the parts of a delimited list and the paths without a trailing read
 *  selector. Deduplicated; an ordinary path yields itself alone. */
export function hostPathForms(target: string, how: HostPathFormOptions = {}): string[] {
	if (target.length > HOST_PATH_FORMS_MAX_CHARS) return [target];
	const whole = normalizeHostPathEntry(target);
	const entries = new Set([target, whole]);
	if (how.splitList) for (const part of hostPathListParts(whole)) entries.add(part);
	const forms = new Set<string>();
	for (const entry of entries) {
		const asked = how.peelImageQuestion ? peelImageQuestion(entry) : null;
		const databases = how.peelImageQuestion ? sqliteDatabasePaths(entry) : [];
		for (const variant of [entry, ...(asked === null ? [] : [asked]), ...databases]) {
			forms.add(variant);
			forms.add(expandHostPath(variant));
			if (!how.peelSelector) continue;
			for (const form of [variant, expandHostPath(variant)]) {
				for (const peeled of [peelHostSelector(form), peelHostSelector(form, false)]) {
					if (peeled === null) continue;
					forms.add(peeled);
					forms.add(expandHostPath(peeled));
				}
			}
		}
	}
	for (const form of [...forms]) {
		const alias = wslDriveAlias(form);
		if (alias !== null) forms.add(alias);
		if (how.unescapeShell) forms.add(unescapeShellPath(form));
	}
	return [...forms];
}

/** The path with a backslash before a space, quote, bracket or brace removed: omp's `read` retries a
 *  missing path in this form (tryShellEscapedPath, 18.6.1), so `~/Tax\ Returns/a.pdf` opens
 *  `~/Tax Returns/a.pdf`. */
function unescapeShellPath(target: string): string {
	return target.includes("\\") ? target.replace(/\\([ \t"'(){}[\]])/g, "$1") : target;
}

/** Under WSL omp opens a Windows drive path through the drive's mount (`C:\x` is `/mnt/c/x`), as
 *  its normalizeWindowsDriveAliasPath does (18.6.1); null elsewhere, where the text stays what it says. */
export function wslDriveAlias(target: string): string | null {
	const wsl = process.platform === "linux" && Boolean(process.env.WSL_DISTRO_NAME || process.env.WSL_INTEROP);
	const match = wsl ? /^([A-Za-z]):[\\/](.*)$/.exec(path.win32.normalize(target.trim())) : null;
	return match === null ? null : path.posix.join("/mnt", match[1].toLowerCase(), ...match[2].split("\\").filter(Boolean));
}

/** The path with an image question or JSON filter (`?q=<text>` or `?query=<text>`) removed, or null when
 *  the text carries none; mirrors omp's splitImageQuestionTarget and parseJsonSelector (18.12.6). The
 *  host opens the file before the question, so `~/.netrc?q=x` reads `~/.netrc`. URLs keep their query.
 *  Grading peels `query` for every file, since an extra form only widens it; `jsonOnlyQuery` peels it
 *  only in front of a `.json`, `.jsonl` or `.ndjson` name, the files the host treats it as a filter for. */
function peelImageQuestion(target: string, jsonOnlyQuery = false): string | null {
	if (target.includes("://")) return null;
	const queryIndex = target.indexOf("?");
	if (queryIndex === -1) return null;
	const params = new URLSearchParams(target.slice(queryIndex + 1));
	const file = target.slice(0, queryIndex);
	const filter = params.get("query") && (!jsonOnlyQuery || /\.(?:jsonl?|ndjson)$/i.test(file));
	return params.get("q") || filter ? file : null;
}

/** A database file name followed by the table or query selector of omp's SQLite reader. */
const SQLITE_SELECTOR = /\.(?:sqlite3?|db3?)(?=[:?])/gi;

/** The database files a path may open through omp's SQLite reader: `vault.db:users` and `vault.db?limit=5`
 *  both read `vault.db`. The host tries every database name in the path, so each one counts; mirrors omp's
 *  `parseSqlitePathCandidates` (18.13.0). URLs keep their query. */
function sqliteDatabasePaths(target: string): string[] {
	if (target.includes("://")) return [];
	return [...target.matchAll(SQLITE_SELECTOR)].map((match) => target.slice(0, match.index + match[0].length));
}

/** A text the host opens as a filesystem path that is relative to the project. */
function isRelativeFilesystemPath(p: string): boolean {
	return p.length > 0 && !path.isAbsolute(p) && !path.win32.isAbsolute(p) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(p);
}

/** Could omp's `read` open a different file than the one this entry names? When a relative path does
 *  not exist, the host looks for a unique workspace file that ends with the same path and reads that
 *  instead (a missing `id_ed25519` becomes `.ssh/id_ed25519` in a project that holds one), so the
 *  spelling says nothing about the file that is opened. Only the path the host would choose counts:
 *  a whole entry that exists, with or without a selector or an image question, is read as it is, and
 *  a `;`, `,` or whitespace list is read part by part only when the whole entry is missing. A project
 *  directory that does not exist holds nothing to relocate to. */
export function readMayRelocate(entry: string, cwd: string): boolean {
	if (!fs.existsSync(cwd)) return false;
	const missingRelative = (unit: string): boolean => {
		const chosen = hostReadPath(unit, cwd);
		return isRelativeFilesystemPath(chosen) && !fs.existsSync(path.resolve(cwd, chosen));
	};
	const whole = normalizeHostPathEntry(entry);
	if (fs.existsSync(path.resolve(cwd, hostReadPath(whole, cwd)))) return false;
	const parts = hostPathListParts(whole);
	return (parts.length > 0 ? parts : [whole]).some(missingRelative);
}

/** The path omp's `read` opens for one entry, in the host's order: the image question is cut, then a
 *  trailing selector is cut unless the whole text names an existing file (a list that repeats its colon
 *  keeps the shorter split when that one exists), then the path is expanded. */
export function hostReadPath(entry: string, cwd: string): string {
	const asked = peelImageQuestion(entry, true) ?? entry;
	const folded = peelHostSelector(asked);
	const unfolded = peelHostSelector(asked, false);
	const exists = (p: string): boolean => fs.existsSync(path.resolve(cwd, expandHostPath(p)));
	const peeled = folded !== null && folded !== unfolded && unfolded !== null && exists(unfolded) ? unfolded : folded;
	const literalExists = peeled !== null && exists(asked);
	const chosen = expandHostPath(peeled === null || literalExists ? asked : peeled);
	const unescaped = unescapeShellPath(chosen);
	return !fs.existsSync(path.resolve(cwd, chosen)) && fs.existsSync(path.resolve(cwd, unescaped)) ? unescaped : chosen;
}
