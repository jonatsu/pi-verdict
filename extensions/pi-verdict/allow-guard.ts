import { RM_RECURSIVE_TRIPWIRE, tripwireHit } from "./shell.ts";
import { hasUnsoundWord, isShellOperator, MIN_LONG_PREFIX, runnerHasCommand, shellWords, wordBasename } from "./shell-words.ts";

// ============================================================================
// The user-allow guard: which bash commands a user `allow` regex may admit (ADR-0008)
// ============================================================================

/** git flags that turn a read-shaped invocation into a write: `--output`/`-o` write a
 *  file, `--exec`/`--ext-diff`/`--textconv` run a program, `--git-dir`/`--work-tree` retarget the
 *  repository. Matched as bare or attached (`--output=…`, `-o…`). The reads outside the work tree and
 *  the configuration that runs a program (`-c`, `--config-env`) are refused by `allowOperandsAdmit`. */
const GIT_WRITE_FLAGS: readonly string[] = ["--output", "-o", "--exec", "--ext-diff", "--textconv", "--git-dir", "--work-tree"];

/** The options with which a command runs another program or writes a file. A write option's value
 *  would be graded as a read, so the option itself refuses the allow. `words` match a whole word
 *  (find's actions); `long` names match bare, with `=value`, or abbreviated to a unique prefix as getopt
 *  allows; `short` letters match inside a short-option bundle, and for tar also in its old-style first
 *  word (`tar xIf`). */
interface SideEffectOptions {
	readonly words?: readonly string[];
	readonly long?: readonly string[];
	readonly short?: RegExp;
	readonly oldStyle?: boolean;
}

const FD_PROGRAM: SideEffectOptions = { long: ["--exec", "--exec-batch"], short: /[xX]/ };
const TAR_PROGRAM: SideEffectOptions = {
	long: [
		"--to-command",
		"--use-compress-program",
		"--checkpoint-action",
		"--info-script",
		"--new-volume-script",
		"--rsh-command",
		"--rmt-command",
	],
	short: /[IF]/,
	oldStyle: true,
};

const SIDE_EFFECT_OPTIONS: Readonly<Record<string, SideEffectOptions>> = {
	find: { words: ["-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"] },
	fd: FD_PROGRAM,
	fdfind: FD_PROGRAM,
	rg: { long: ["--pre"] },
	tar: TAR_PROGRAM,
	bsdtar: TAR_PROGRAM,
	gtar: TAR_PROGRAM,
	// zip's `-TT` is one two-letter option, so it matches only spelled out.
	zip: { long: ["--unzip-command"], short: /TT/ },
	rsync: { long: ["--rsh", "--rsync-path"], short: /e/ },
	sort: { long: ["--output", "--compress-program"], short: /o/ },
};

/** True when `word` is one of the command's side-effect options. Over-approximates: an option's value
 *  that looks like one also counts, which only sends the call to the classifier. */
function hasSideEffect(word: string, first: boolean, options: SideEffectOptions): boolean {
	if (options.words?.includes(word)) return true;
	if (word.startsWith("--")) {
		const name = word.split("=")[0];
		return name.length >= MIN_LONG_PREFIX && (options.long ?? []).some((full) => full.startsWith(name));
	}
	if (options.short === undefined) return false;
	if (word.startsWith("-")) return options.short.test(word.slice(1));
	return first && options.oldStyle === true && /^[A-Za-z]+$/.test(word) && options.short.test(word);
}

/**
 * Whether a user `allow` regex may admit this command (ADR-0008). The allow layer tests
 * raw command text, so a regex anchored on the first word (`^ls\b`) would otherwise admit a whole
 * compound command — `ls\nbash /tmp/evil.sh`, `ls & npm install …`, `ls $(…)` — with no model
 * judgment, and a read-shaped `git log --output=<path>` would admit a write. An allow is granted
 * only for ONE simple command: false (allow skipped → the call reaches the classifier) on an
 * operator or newline, an unsound parse, a redirection other than to `/dev/null`, a re-parser in
 * command position (`xargs`, `find … -exec`), a runner with a command to run (`env npx x`,
 * `timeout 5 sh`), an option that runs a program (`fd -x`, `rg --pre`, `tar -I`) or writes a file
 * (`find -fprint`, `sort -o`), or a `git` invocation carrying a write flag. It checks the shape only;
 * `allowOperandsAdmit` grades what the operands touch.
 *
 * The narrowing direction is the safe one: a rejected allow never denies, it only defers to the
 * classifier. Redirect targets are not graded here; the classifier judges them (ADR-0008).
 */
export function allowAdmits(command: string): boolean {
	if (!command.trim()) return false;
	// A redirection other than to /dev/null, checked on the raw text because the scanner drops `<`/`>`.
	const stripped = command.replace(/\d?&?>>?\s*\/dev\/null/g, "").replace(/<\s*\/dev\/null/g, "");
	if (/[<>]/.test(stripped)) return false;
	// POSIX sh reads `&>` as a background `&` and then a redirection, so a word after it may run as
	// a second command; only the shell-word view reads it as one redirection.
	if (command.includes("&>")) return false;
	// A recursive delete may drop uncommitted work that only the classifier, with the session's context, can
	// judge (ADR-0013). Checked on the raw text, so one inside an `sh -c` script counts too.
	if (tripwireHit(command, RM_RECURSIVE_TRIPWIRE)) return false;
	const words = shellWords(command);
	if (hasUnsoundWord(words)) return false;
	// An operator or newline means more than one simple command.
	for (const w of words) {
		if (isShellOperator(w) || w === "\n") return false;
	}
	// A re-parser, or an option that runs a program, runs words the scanner never paired; a write
	// option's target would be graded as a read.
	for (let i = 0; i < words.length; i++) {
		const base = wordBasename(words[i]);
		if (base === "xargs") return false;
		const effects = SIDE_EFFECT_OPTIONS[base];
		if (effects && words.slice(i + 1).some((w, k) => hasSideEffect(w, k === 0, effects))) return false;
	}
	// A runner (`env`, `timeout`, `nohup`) runs the command after its options, which the regex never judged.
	if (runnerHasCommand(words)) return false;
	if (words.length > 0 && wordBasename(words[0]) === "git") {
		for (const w of words) {
			for (const flag of GIT_WRITE_FLAGS) {
				if (w === flag || w.startsWith(`${flag}=`) || (flag === "-o" && w.startsWith("-o") && w.length > 2)) return false;
			}
		}
	}
	return true;
}
