// ============================================================================
// Python eval cells: the lines that run a shell command
// ============================================================================

/** Direct shell APIs in py cell text: omp injects `__omp_shell` into the cell
 *  namespace, and subprocess/os.system stay importable — a model can shell out without a `!`
 *  line. A tripwire, not a parser: the whole line is pushed and the danger rules (regexes over
 *  text) do the matching. */
const PY_SHELL_API = /(^|[^\w.])(__omp_shell\s*\(|subprocess\.(?:Popen|run|call|check_call|check_output)\s*\(|os\.system\s*\()/;

/** The `language` of an omp `eval` cell that holds Python, the only language whose shell lines the floor extracts. */
export const PY_EVAL_LANGUAGE = "py";

/** Returns the lines of a Python `eval` cell that run a shell command, so the bash floor can check them:
 *  a `!` line (also `name = !cmd`), every line after `%%bash`, and a direct shell call (`subprocess.*`,
 *  `os.system(`, `__omp_shell(`). A plain line scan, so a `!` inside a string also counts; that only adds
 *  scrutiny. Mirrors omp's py cell transform (18.6.1). JS cells get no extraction (ADR-0009). */
export function pyEvalShellLines(code: string): string[] {
	const lines = code.split("\n");
	const out: string[] = [];
	for (let i = 0; i < lines.length; i++) {
		const stripped = lines[i].replace(/^[ \t]*/, "");
		if (/^%%bash(?:\s|$)/.test(stripped)) {
			out.push(...lines.slice(i + 1));
			break;
		}
		if (stripped.startsWith("!")) {
			out.push(stripped.slice(1).trim());
			continue;
		}
		const assign = /^[ \t]*[A-Za-z_][A-Za-z_0-9.[\], ]*?\s*=\s*(.+)$/.exec(lines[i]);
		const rhs = assign?.[1].trim();
		if (rhs?.startsWith("!")) out.push(rhs.slice(1).trim());
		else if (PY_SHELL_API.test(stripped)) out.push(stripped);
	}
	return out;
}
