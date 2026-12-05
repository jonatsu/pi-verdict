import { XARGS_LONG, XARGS_SHORT } from "./shell-words.ts";

// ============================================================================
// Reading commands: which operands of each command are files it reads (ADR-0014)
// ============================================================================

/** How a reading command uses its positional words. */
type ReadKind =
	| "files" // every positional is a file it reads
	| "pattern" // the first positional is a pattern, script or filter unless an option supplied one
	| "copy" // every positional but the destination is a source
	| "load" // the first positional is loaded into the shell
	| "tar" // in create, append or update mode, the files after the options are sources
	| "zip" // every positional after the archive is a source
	| "7z" // in `a` or `u` mode, every positional after the archive is a source
	| "options"; // only the file-reading option values count

/** One reading command's arguments: the options that take a value, and which of those values are files it
 *  reads. A value-taking option the table lacks is read as a flag, which can only add a deny. */
export interface ReaderSpec {
	readonly kind: ReadKind;
	/** Short option letters that take a value, attached or as the next word. */
	readonly short?: string;
	/** Long options that take a value, as `--name=value` or the next word. */
	readonly long?: readonly string[];
	/** The short and long options among them whose value is a file the command reads. */
	readonly fileShort?: string;
	readonly fileLong?: readonly string[];
	/** The options that supply the pattern, so the first positional is a file again. */
	readonly patternShort?: string;
	readonly patternLong?: readonly string[];
	/** Long options that take two values; with `fileSecond`, the second one is a file the command reads. */
	readonly twoValues?: readonly string[];
	readonly fileSecond?: readonly string[];
	/** Options that name the destination, so every positional is a source. */
	readonly targetShort?: string;
	readonly targetLong?: readonly string[];
	/** Short options whose value is a list running to the next option word (zip's `-x`, `-i`). */
	readonly listShort?: string;
	/** Options end at the first positional, which is the command the program runs (xargs). */
	readonly optionsFirst?: boolean;
}

const FILES: ReaderSpec = { kind: "files" };
const HEAD_TAIL: ReaderSpec = {
	kind: "files",
	short: "nc",
	long: ["--lines", "--bytes", "--pid", "--sleep-interval", "--max-unchanged-stats"],
};
const BASE_ENCODE: ReaderSpec = { kind: "files", short: "w", long: ["--wrap"] };
const GREP: ReaderSpec = {
	kind: "pattern",
	short: "ABCDdefm",
	long: [
		"--after-context",
		"--before-context",
		"--context",
		"--devices",
		"--directories",
		"--regexp",
		"--file",
		"--max-count",
		"--label",
		"--group-separator",
		"--include",
		"--exclude",
		"--exclude-dir",
		"--exclude-from",
		"--binary-files",
	],
	fileShort: "f",
	fileLong: ["--file"],
	patternShort: "ef",
	patternLong: ["--regexp", "--file"],
};
const AWK: ReaderSpec = {
	kind: "pattern",
	short: "fFve",
	long: ["--file", "--field-separator", "--assign", "--source", "--include", "--load", "--exec"],
	fileShort: "f",
	fileLong: ["--file", "--exec"],
	patternShort: "fe",
	patternLong: ["--file", "--source", "--exec"],
};
const COPY: ReaderSpec = {
	kind: "copy",
	short: "tS",
	long: ["--target-directory", "--suffix"],
	targetShort: "t",
	targetLong: ["--target-directory"],
};

/** bat, installed as `batcat` on Debian and Ubuntu. */
const BAT: ReaderSpec = {
	kind: "files",
	short: "lHrm",
	long: [
		"--language",
		"--highlight-line",
		"--line-range",
		"--map-syntax",
		"--theme",
		"--style",
		"--tabs",
		"--terminal-width",
		"--wrap",
		"--file-name",
		"--diff-context",
		"--paging",
		"--pager",
		"--color",
		"--decorations",
		"--italic-text",
	],
};

/** The commands that print, transform, copy, load or archive the files they name. */
export const READERS: Readonly<Record<string, ReaderSpec>> = {
	cat: FILES,
	tac: { kind: "files", short: "s", long: ["--separator"] },
	nl: { kind: "files", short: "bdfhilnsvw" },
	head: HEAD_TAIL,
	tail: HEAD_TAIL,
	less: { kind: "files", short: "bhjkoOpPtTxyz#" },
	more: { kind: "files", short: "n" },
	bat: BAT,
	batcat: BAT,
	od: {
		kind: "files",
		short: "AjNStw",
		long: ["--address-radix", "--skip-bytes", "--read-bytes", "--strings", "--format", "--width", "--endian"],
	},
	xxd: { kind: "files", short: "cglosn" },
	hexdump: { kind: "files", short: "efns" },
	strings: { kind: "files", short: "ntTe", long: ["--bytes", "--radix", "--encoding", "--target"] },
	base64: BASE_ENCODE,
	base32: BASE_ENCODE,
	cut: { kind: "files", short: "bcdf", long: ["--bytes", "--characters", "--delimiter", "--fields", "--output-delimiter"] },
	sort: {
		kind: "files",
		short: "kotST",
		long: [
			"--key",
			"--output",
			"--field-separator",
			"--temporary-directory",
			"--buffer-size",
			"--parallel",
			"--batch-size",
			"--compress-program",
			"--random-source",
			"--files0-from",
			"--sort",
		],
	},
	uniq: { kind: "files", short: "fsw", long: ["--skip-fields", "--skip-chars", "--check-chars"] },
	diff: {
		kind: "files",
		short: "CUFILSWXx",
		long: [
			"--label",
			"--exclude",
			"--exclude-from",
			"--ignore-matching-lines",
			"--show-function-line",
			"--starting-file",
			"--width",
			"--tabsize",
			"--horizon-lines",
			"--line-format",
			"--from-file",
			"--to-file",
			"--palette",
		],
		fileLong: ["--from-file", "--to-file"],
	},
	cmp: { kind: "files", short: "in", long: ["--ignore-initial", "--bytes"] },
	comm: { kind: "files", long: ["--output-delimiter"] },
	paste: { kind: "files", short: "d", long: ["--delimiters"] },
	fold: { kind: "files", short: "w", long: ["--width"] },
	column: { kind: "files", short: "csoNRHlWEO" },
	grep: GREP,
	egrep: GREP,
	fgrep: GREP,
	rg: {
		...GREP,
		short: "ABCEMTdefgjmrt",
		long: [
			...(GREP.long ?? []),
			"--encoding",
			"--max-columns",
			"--type-not",
			"--glob",
			"--iglob",
			"--threads",
			"--replace",
			"--type",
			"--max-depth",
			"--pre",
			"--pre-glob",
			"--type-add",
			"--sort",
			"--sortr",
			"--color",
			"--colors",
			"--path-separator",
			"--max-filesize",
			"--context-separator",
			"--field-match-separator",
			"--ignore-file",
		],
	},
	ag: {
		kind: "pattern",
		short: "ABCGgmp",
		long: [
			"--ignore",
			"--ignore-dir",
			"--depth",
			"--pager",
			"--file-search-regex",
			"--max-count",
			"--after",
			"--before",
			"--context",
			"--path-to-ignore",
		],
	},
	sed: {
		kind: "pattern",
		short: "efl",
		long: ["--expression", "--file", "--line-length"],
		fileShort: "f",
		fileLong: ["--file"],
		patternShort: "ef",
		patternLong: ["--expression", "--file"],
	},
	awk: AWK,
	gawk: AWK,
	jq: {
		kind: "pattern",
		short: "fL",
		long: ["--from-file", "--indent"],
		fileShort: "f",
		fileLong: ["--from-file"],
		patternShort: "f",
		patternLong: ["--from-file"],
		twoValues: ["--arg", "--argjson", "--slurpfile", "--rawfile"],
		fileSecond: ["--slurpfile", "--rawfile"],
	},
	yq: {
		kind: "pattern",
		short: "Iop",
		long: ["--indent", "--output-format", "--input-format", "--expression", "--from-file"],
		fileLong: ["--from-file"],
		patternLong: ["--expression", "--from-file"],
	},
	cp: COPY,
	mv: COPY,
	scp: { kind: "copy", short: "cDFiJlLoPSX" },
	rsync: {
		kind: "copy",
		short: "eBfMT",
		long: [
			"--rsh",
			"--filter",
			"--exclude",
			"--include",
			"--exclude-from",
			"--include-from",
			"--files-from",
			"--temp-dir",
			"--rsync-path",
			"--password-file",
			"--chmod",
			"--chown",
			"--log-file",
			"--compare-dest",
			"--copy-dest",
			"--link-dest",
			"--partial-dir",
			"--backup-dir",
			"--suffix",
			"--block-size",
			"--max-size",
			"--min-size",
			"--bwlimit",
			"--timeout",
			"--port",
			"--remote-option",
			"--info",
			"--debug",
		],
	},
	tar: {
		kind: "tar",
		short: "fCTXbHVgKNIL",
		long: [
			"--file",
			"--directory",
			"--files-from",
			"--exclude-from",
			"--exclude",
			"--blocking-factor",
			"--format",
			"--label",
			"--listed-incremental",
			"--starting-file",
			"--newer",
			"--newer-mtime",
			"--use-compress-program",
			"--transform",
			"--xform",
			"--owner",
			"--group",
			"--mode",
			"--mtime",
			"--tape-length",
			"--to-command",
			"--exclude-tag",
			"--strip-components",
			"--suffix",
			"--sort",
			"--warning",
		],
	},
	zip: {
		kind: "zip",
		short: "bnOtZP",
		long: [
			"--temp-path",
			"--suffixes",
			"--output-file",
			"--from-date",
			"--before-date",
			"--compression-method",
			"--password",
			"--exclude",
			"--include",
		],
		listShort: "xi",
	},
	"7z": { kind: "7z" },
	"7za": { kind: "7z" },
	"7zz": { kind: "7z" },
	rev: FILES,
	fmt: { kind: "files", short: "pw", long: ["--prefix", "--width"] },
	pr: {
		kind: "files",
		short: "hlNoswW",
		long: ["--header", "--length", "--first-line-number", "--indent", "--separator", "--width", "--page-width"],
	},
	shuf: { kind: "files", short: "ino", long: ["--input-range", "--head-count", "--output", "--random-source"] },
	expand: { kind: "files", short: "t", long: ["--tabs"] },
	unexpand: { kind: "files", short: "t", long: ["--tabs"] },
	join: { kind: "files", short: "eot12j" },
	install: { ...COPY, short: "gmoSt", long: ["--group", "--mode", "--owner", "--suffix", "--target-directory"] },
	sqlite3: { kind: "options" },
	sqlite: { kind: "options" },
	openssl: { kind: "options" },
	source: { kind: "load" },
	".": { kind: "load" },
	dd: { kind: "options" },
	curl: { kind: "options" },
	wget: { kind: "options" },
	gh: { kind: "options" },
};

/** xargs's own options, read up to the command it runs; its `-a` value is a file it reads. */
export const XARGS: ReaderSpec = {
	kind: "options",
	short: XARGS_SHORT,
	long: XARGS_LONG,
	fileShort: "a",
	fileLong: ["--arg-file"],
	optionsFirst: true,
};
