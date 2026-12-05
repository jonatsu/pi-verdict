// ============================================================================
// Shell scanner: the single-pass tokenizer behind the shell-word view
// ============================================================================

/**
 * Sentinel word for a construct the scanner cannot resolve faithfully (a command substitution it
 * does not re-parse, a re-parser like `eval`, a here-document, …). It cannot occur in natural
 * output, so `anyCommandIn` treats its presence as a hit: the raw-text tripwire already decided
 * the deny, and an unsound parse may only clear when it is sound (ADR-0007).
 */
export const UNSOUND = "\u0000unsound\u0000";

/** Command operators: split words and end a command segment. */
export const SHELL_OPERATORS: ReadonlySet<string> = new Set([";", ";;", "&", "&&", "|", "||", "(", ")"]);

/** Length of a backslash-newline line continuation starting at `i` (`\` then LF, CR or CRLF), 0 when there is none. */
function continuationLength(command: string, i: number): number {
	if (command[i] !== "\\") return 0;
	const nx = command[i + 1];
	if (nx === "\r") return command[i + 2] === "\n" ? 3 : 2;
	return nx === "\n" ? 2 : 0;
}

/** Text the scanner sets aside beside the words, each with the index the next word would take when it was
 *  found, so a reader can tell whether it came before the first unsound word. */
export interface ScanSink {
	/** The target of each input redirection (`<`, `N<`, `<>`): a file the shell opens for reading. */
	readonly inputs: { readonly text: string; readonly at: number }[];
	/** The body of each balanced command substitution inside double quotes; the word holds a `$` in its place. */
	readonly substitutions: { readonly text: string; readonly at: number }[];
}

/** Returns, for each `(` in the command, the index of the `)` that closes it, counting parentheses only, and -1
 *  for any other position or an unclosed one. One stack pass, so every substitution's end is found in linear
 *  time. A `)` inside a nested quote miscounts; that only sets aside other text. */
function closingParens(command: string): Int32Array {
	const closers = new Int32Array(command.length).fill(-1);
	const open: number[] = [];
	for (let k = 0; k < command.length; k++) {
		if (command[k] === "(") open.push(k);
		else if (command[k] === ")") {
			const at = open.pop();
			if (at !== undefined) closers[at] = k;
		}
	}
	return closers;
}

/** One left-to-right pass over a command. Each character is read once: every method consumes input by advancing
 *  `i`, and none looks back, so the scan stays linear. */
class WordScanner {
	private readonly words: string[] = [];
	private i = 0;
	private cur = "";
	private inWord = false;
	// The next word is a redirection target: the shell opens it, it is not an argument.
	private redirectTarget = false;
	// That redirection reads its target.
	private inputTarget = false;
	// The current word holds a quoted or escaped character, so it cannot be a redirection's fd prefix.
	private curQuoted = false;
	// Set when an unsound construct ends the scan: the rest of the command is not a sound parse.
	private stopped = false;
	// Where each `(` closes, built on the first quoted substitution a sink sets aside.
	private closers: Int32Array | null | undefined;

	constructor(
		private readonly command: string,
		private readonly sink: ScanSink | undefined,
	) {}

	/** Scans to the end of the command, or to the first construct that stops the scan. */
	run(): ShellScan {
		while (!this.stopped && this.i < this.command.length) this.step();
		if (!this.stopped) this.flush();
		return { words: this.words, stopped: this.stopped };
	}

	private step(): void {
		const { command, i } = this;
		const ch = command[i];
		if (ch === "#" && !this.inWord) this.comment();
		else if (ch === "$" && command[i + 1] === "'") this.stopAtUnsound();
		else if (ch === "'") this.singleQuoted();
		else if (ch === "`") this.backtick();
		else if (ch === '"') this.doubleQuoted();
		else if (ch === "\\" && i + 1 < command.length) this.escape();
		else if (ch === "<" || ch === ">") this.angle(ch);
		else if (ch === "&" && command[i + 1] === ">") this.redirection(command[i + 2] === ">" ? 3 : 2, false);
		else if (ch === " " || ch === "\t" || ch === "\r") this.blank();
		else if (ch === "\n" || SHELL_OPERATORS.has(ch)) this.operator(ch);
		else this.plain(ch);
	}

	private flush(): void {
		if (this.inWord) {
			if (this.redirectTarget) {
				if (this.inputTarget) this.sink?.inputs.push({ text: this.cur, at: this.words.length });
				this.redirectTarget = false;
			} else {
				this.words.push(this.cur);
			}
			this.cur = "";
			this.inWord = false;
		}
		this.curQuoted = false;
	}

	private unsound(): void {
		this.flush();
		this.words.push(UNSOUND);
	}

	/** Marks the rest of the command unsound and ends the scan: an unterminated single quote, or `$'…'`, whose
	 *  backslash escapes this scanner does not model. */
	private stopAtUnsound(): void {
		this.unsound();
		this.stopped = true;
	}

	/** An unquoted `#` that starts a word starts a comment to the end of the line, as in bash (`a#b` is one
	 *  word), so a quote inside the comment opens nothing. */
	private comment(): void {
		const end = this.command.indexOf("\n", this.i);
		this.i = end === -1 ? this.command.length : end;
	}

	private singleQuoted(): void {
		const end = this.command.indexOf("'", this.i + 1);
		if (end === -1) {
			this.stopAtUnsound(); // unterminated single quote
			return;
		}
		this.cur += this.command.slice(this.i + 1, end);
		this.inWord = true;
		this.curQuoted = true;
		this.i = end + 1;
	}

	/** Backtick command substitution: not re-parsed, skipped to its closing backtick. */
	private backtick(): void {
		this.unsound();
		const end = this.command.indexOf("`", this.i + 1);
		this.i = end === -1 ? this.command.length : end + 1;
	}

	private doubleQuoted(): void {
		const { command } = this;
		this.i++;
		let closed = false;
		while (this.i < command.length) {
			if (command[this.i] === '"') {
				closed = true;
				this.i++;
				break;
			}
			this.insideDoubleQuotes();
		}
		if (!closed) this.unsound(); // unterminated double quote
		this.inWord = true;
		this.curQuoted = true;
	}

	/** Consumes one unit inside double quotes: a line continuation, an escaped `\`, `"`, `$` or backtick, a
	 *  `$(` substitution, or a plain character. */
	private insideDoubleQuotes(): void {
		const { command, i } = this;
		const c = command[i];
		const continuation = continuationLength(command, i);
		if (continuation > 0) {
			this.i += continuation; // a line continuation inside double quotes appends nothing
		} else if (c === "\\" && i + 1 < command.length && '\\"$`'.includes(command[i + 1])) {
			this.cur += command[i + 1];
			this.i += 2;
		} else if (c === "$" && command[i + 1] === "(") {
			this.quotedSubstitution();
		} else {
			this.cur += c;
			this.i++;
		}
	}

	/** With a sink, a balanced `$(…)` body is set aside for its own reading and the word holds an expansion in
	 *  its place, so the words after it stay sound (ADR-0014). Without one it is not re-parsed. */
	private quotedSubstitution(): void {
		this.closers ??= this.sink === undefined ? null : closingParens(this.command);
		const end = this.closers === null ? -1 : this.closers[this.i + 1];
		if (this.sink !== undefined && end !== -1) {
			this.sink.substitutions.push({ text: this.command.slice(this.i + 2, end), at: this.words.length });
			this.cur += "$";
			this.i = end + 1;
			return;
		}
		this.unsound();
		this.i += 2;
	}

	private escape(): void {
		const continuation = continuationLength(this.command, this.i);
		if (continuation > 0) {
			this.i += continuation; // an unquoted line continuation appends nothing and does not end the word
			return;
		}
		this.cur += this.command[this.i + 1];
		this.inWord = true;
		this.curQuoted = true;
		this.i += 2;
	}

	/** `<` or `>` at the cursor: a here-document, or a redirection operator. */
	private angle(ch: string): void {
		const next = this.command[this.i + 1];
		if (ch === "<" && next === "<") {
			this.flush();
			this.unsound(); // here-document: body not re-parsed
			this.i += 2;
			return;
		}
		// The `&` of `>&`/`<&` and the `|` of `>|` belong to the redirection, not a command operator.
		const twoChar = ch === ">" ? next === ">" || next === "&" || next === "|" : next === "&" || next === ">";
		// `<` and `<>` open their target for reading; `<&` only duplicates a descriptor.
		this.redirection(twoChar ? 2 : 1, true, ch === "<" && next !== "&");
	}

	/** Drops a redirection operator of `length` characters (`&>` and `&>>` take no fd, and are not a background `&`)
	 *  and its fd prefix, and sets the next word aside as its target. */
	private redirection(length: number, takesFd: boolean, reads = false): void {
		if (takesFd && this.inWord && !this.curQuoted && /^(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\})$/.test(this.cur)) {
			this.cur = ""; // `2>&1`, `{fd}>x`: an unquoted fd number or bash fd variable, not an argument
			this.inWord = false;
			this.curQuoted = false;
		} else {
			this.flush();
		}
		this.redirectTarget = true;
		this.inputTarget = reads;
		this.i += length;
	}

	private blank(): void {
		this.flush();
		this.i++;
	}

	/** A newline or command operator ends the word and the segment; `&&`, `||` and `;;` are one word. */
	private operator(ch: string): void {
		this.flush();
		this.redirectTarget = false;
		const two = ch + (this.command[this.i + 1] ?? "");
		if (two === "&&" || two === "||" || two === ";;") {
			this.words.push(two);
			this.i += 2;
		} else {
			this.words.push(ch);
			this.i++;
		}
	}

	private plain(ch: string): void {
		this.cur += ch;
		this.inWord = true;
		this.i++;
	}
}

/** The words of a scan. `stopped` is set when an unsound construct ended it early, so the words after that point
 *  were never read. */
export interface ShellScan {
	readonly words: string[];
	readonly stopped: boolean;
}

/** Splits `command` into words in one pass, setting aside into `sink` what it asks for. See `shellWords`. */
export function scanShell(command: string, sink: ScanSink | undefined): ShellScan {
	return new WordScanner(command, sink).run();
}
