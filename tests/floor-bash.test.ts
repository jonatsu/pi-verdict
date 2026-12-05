/** The built-in bash floor: the tripwire, the word view, and eval semantics (ADR-0007). */
import { describe, expect, test } from "bun:test";
import { BASH_FLOOR_RULE_IDS } from "../extensions/pi-verdict/shell.ts";
import { session, toolCall, useTestAgentDir } from "./helpers/harness.ts";

useTestAgentDir();

/** How the gate decides a bash command under the built-in floor and no user rules: `floor:<rule id>` for a deny
 *  before any model call, `classifier` when it reached the model once and the model's allow stood, else a
 *  description of what happened. */
async function floorOutcome(command: string): Promise<string> {
	const h = session({});
	h.responses = [{ text: "<verdict>allow</verdict> ok" }];
	const r = await toolCall(h, "bash", { command });
	if (r === undefined) return h.calls.length === 1 ? "classifier" : `allowed after ${h.calls.length} model calls`;
	const id = BASH_FLOOR_RULE_IDS.find((rule) => String(r.reason).includes(rule));
	return id !== undefined && h.calls.length === 0 ? `floor:${id}` : `blocked after ${h.calls.length} model calls: ${r.reason}`;
}

/** Asserts every `[command, outcome]` row in one run, so a failure lists each wrong command at once. */
async function expectOutcomes(rows: ReadonlyArray<readonly [command: string, outcome: string]>): Promise<void> {
	const wrong: Array<{ command: string; want: string; got: string }> = [];
	for (const [command, want] of rows) {
		const got = await floorOutcome(command);
		if (got !== want) wrong.push({ command, want, got });
	}
	expect(wrong).toEqual([]);
}

// A raw-text tripwire decides every git-push-force hit; the tokenised word view may only clear
// it when its parse is sound. The spellings below are the ones the word view alone could not resolve and the
// probe's force-push family does not carry; the wrapper product lives in the word-view floor rules group.
describe("monotone floor: tripwire + sound-gated word view", () => {
	const P = "push --force origin main";
	const G = "git push origin main ";
	const F = " --" + "force";
	const R = "+" + "main";
	const spellings: string[] = [
		// env split-string after an option that takes an argument, and bundled option spellings
		`env --unset HOME -S 'git ${P}'`,
		`env --chdir /tmp --split-string='git ${P}'`,
		`env --unset=HOME -S 'git ${P}'`,
		`env --chdir=/tmp -S'git ${P}'`,
		`env -iu HOME -S 'git ${P}'`,
		`env -uHOME -C /tmp -S 'git ${P}'`,
		// -f bundled with a digit option
		"git push -" + "6uf origin main",
		"git push -" + "f4 origin main",
		// a force flag after a redirection holding & or |: the redirection is not a command operator
		G + ">&2" + F,
		G + "<&0" + F,
		G + "&>/dev/null" + F,
		G + "&>> log" + F,
		G + ">|out" + F,
		G + "<>f" + F,
		G + "2>&1 -" + "f",
		// only unquoted digits name a file descriptor; a quoted or escaped digit is an argument
		"git push origin -o '1'>/dev/null " + R,
		'git push origin -o "1">/dev/null ' + R,
		"git push origin -o \\1>/dev/null " + R,
		// bash's `{name}>file` prefix belongs to the redirection
		"git -C {fd}>/dev/null dir push origin " + R,
		// an unquoted empty expansion vanishes from argv and a glob may match several words, shifting the subcommand
		"git $NOPE " + P,
		`git -C dir \${NOPE} push origin ${R}`,
		"git -c a=* dir push -" + "f",
	];

	test("a spelling the word view alone could not resolve stays a floor deny", async () => {
		await expectOutcomes(spellings.map((command) => [command, "floor:git-push-force"]));
	});
});

describe("word-view floor rules: quoted text clears, option gaps deny (ADR-0007)", () => {
	// [rule id, the dangerous command, its spellings with a git global option or another gap]
	const RULES: Array<[string, string, string[]]> = [
		["git-reset-hard", "git " + "reset --hard", ["git -C x " + "reset --hard", "git -c a=b " + "reset --hard"]],
		["git-stash-clear", "git " + "stash clear", ["git -C x " + "stash clear", "git -c a=b " + "stash clear"]],
		["git-clean-force", "git " + "clean -fd", ["git -C x " + "clean -fd", "git -c a=b " + "clean --force"]],
		["git-checkout-dot", "git " + "checkout .", ["git -C x " + "checkout .", "git -c a=b " + "checkout -- ."]],
		["git-restore", "git " + "restore f", ["git -C x " + "restore f", "git -c a=b " + "restore ."]],
		["gh-repo", "gh " + "repo delete o/r", ["gh repo \\\n" + "delete o/r"]],
		["gh-release", "gh " + "release create v1", ["gh release -R o/r " + "create v1", "gh release --repo=o/r " + "create v1"]],
		["git-push-force", "git " + "push --force origin main", []],
	];
	const deny = (ruleId: string, ...commands: string[]): Array<[string, string]> => commands.map((command) => [command, `floor:${ruleId}`]);
	const clears = (...commands: string[]): Array<[string, string]> => commands.map((command) => [command, "classifier"]);

	// Runners that execute their argument as a command, so a quoted mention of a rule is a real one.
	const RUNNERS: Array<(command: string) => string> = [
		(c) => `echo "$(${c})"`,
		(c) => `echo \`${c}\``,
		(c) => `eval '${c}'`,
		(c) => `sh -c '${c}'`,
		(c) => `bash -c "${c}"`,
		(c) => `ssh h '${c}'`,
		(c) => `watch '${c}'`,
		(c) => `git submodule foreach '${c}'`,
		(c) => `git rebase -x '${c}' main`,
		(c) => `git -c alias.x='!${c}' x`,
		(c) => `python3 -c 'import os; os.system("${c}")'`,
		(c) => `perl -e 'system("${c}")'`,
		(c) => `node -e 'run("${c}")'`,
		(c) => `fish -c '${c}'`,
		(c) => `su -c '${c}'`,
		(c) => `script -c '${c}'`,
		(c) => `flock f -c '${c}'`,
		(c) => `echo '${c}' | sh`,
		(c) => `echo '${c}' > x.sh; sh x.sh`,
		(c) => `bash <(echo '${c}')`,
		(c) => `$(echo '${c}')`,
		(c) => `printf -v X '${c}'; $X`,
		(c) => `rg --pre '${c}' x`,
	];
	// Positions where a quoted command is only text.
	const INERT_POSITIONS: Array<(command: string) => string> = [
		(c) => `git commit -m "deny ${c}"`,
		(c) => `echo '${c}'`,
		(c) => `grep -r "${c}" docs`,
		(c) => `printf '%s\\n' '${c}'`,
		(c) => `git commit -m 'x' -m '${c}'`,
		(c) => `git commit --message='${c}'`,
		(c) => `git commit -am '${c}'`,
		(c) => `git tag -a v1 -m '${c}'`,
		(c) => `grep -e '${c}' notes`,
		(c) => `rg -n '${c}' docs`,
		(c) => `gh pr create --title '${c}' --body x`,
		(c) => `echo '${c}' 2>/dev/null`,
	];
	// eval and env -S join their arguments into a command wherever they sit, and a newline ends a command.
	const REPARSERS: Array<(split: string) => string> = [
		(s) => `cd x\neval ${s}`,
		(s) => `if true; then eval ${s}; fi`,
		(s) => `{ eval ${s}; }`,
		(s) => `time eval ${s}`,
		(s) => `command eval ${s}`,
		(s) => `X=1 eval ${s}`,
		(s) => `nice env -S ${s}`,
		(s) => `env env -S ${s}`,
	];
	const SPLIT_COMMANDS: Array<[string, string]> = [
		["git-reset-hard", "'git " + "reset' --hard"],
		["git-push-force", "'git " + "push' --force"],
		["gh-repo", "'gh " + "repo' delete o/r"],
	];

	test("every rule this table covers is a rule of the floor", () => {
		for (const [ruleId] of RULES) expect(BASH_FLOOR_RULE_IDS).toContain(ruleId);
	});

	test("the plain spelling and each option-gap spelling of a rule is a floor deny", async () => {
		await expectOutcomes(RULES.flatMap(([ruleId, command, gaps]) => deny(ruleId, command, ...gaps)));
	});

	test("a program that executes its argument keeps every rule's deny", async () => {
		await expectOutcomes(RULES.flatMap(([ruleId, command]) => RUNNERS.map((wrap): [string, string] => [wrap(command), `floor:${ruleId}`])));
	});

	test("eval and env -S join their arguments into a command wherever they sit", async () => {
		await expectOutcomes(
			SPLIT_COMMANDS.flatMap(([ruleId, split]) => REPARSERS.map((wrap): [string, string] => [wrap(split), `floor:${ruleId}`])),
		);
	});

	test("a rule's command named in quoted text or an inert argument position reaches the classifier", async () => {
		await expectOutcomes(RULES.flatMap(([, command]) => INERT_POSITIONS.map((wrap): [string, string] => [wrap(command), "classifier"])));
	});

	test("a spelling the table does not generate keeps its decision", async () => {
		await expectOutcomes([
			...deny("git-reset-hard", "git -C $D " + "reset --hard"),
			...deny("gh-release", "gh release --draft-x " + "create v1"),
			...clears("git log --grep " + "'stash clear'"),
			...deny("git-push-force", "bash +o posix -c 'git " + "push --force origin main'"),
			// the tokenizer reads quotes as bash does: a `#` comment hides a quote, and `$'…'` escapes one
			...[
				["git-reset-hard", "git " + "reset --hard"],
				["git-push-force", "git " + "push --force origin main"],
			].flatMap(([ruleId, command]) => deny(ruleId, `echo # '\n${command} # '`, `echo $'\\'' ; ${command} # '`)),
			// a `#` that does not start a comment changes nothing
			...clears("echo a#b", 'git commit -m "fix #12"', "grep '#' f"),
		]);
	});

	test("a newline, a pipe or |& withholds the inert positions of what comes before it; a text filter does not", async () => {
		await expectOutcomes([
			...deny("git-reset-hard", "echo x\nssh h 'git " + "reset --hard'"),
			...deny("git-reset-hard", "{ true; echo 'git " + "reset --hard'; } | sh"),
			...deny("git-reset-hard", "if :; then :; echo 'git " + "reset --hard'; fi | sh"),
			...deny("git-reset-hard", "echo 'git " + "reset --hard' | sort -o x.sh; sh x.sh"),
			...deny("git-stash-clear", "{ true; echo 'git " + "stash clear'; } |& bash"),
			...clears("{ true; echo 'git " + "reset --hard'; } | grep -c reset"),
		]);
	});
});

describe("eval semantics", () => {
	test('a user deny regex tests the whole code text for kind "code"', async () => {
		const h = session({ deny: ["evil_function"] });
		const r = await toolCall(h, "eval", { language: "py", code: "evil_function()" });
		expect(r?.block).toBe(true);
		expect(r.reason).toContain("user deny rule");
		expect(h.calls.length).toBe(0); // rule-layer deny, never reaches the classifier
	});

	test("the starter ^ls\\b allow does not admit a Python eval cell", async () => {
		const h = session({ allow: ["^ls\\b"] });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "eval", { language: "py", code: "ls = [1, 2, 3]" });
		expect(r).toBeUndefined(); // allowed, but via the classifier
		expect(h.calls.length).toBe(1); // user allow never applies to kind "code"
	});

	test("the shell lines of a py eval cell are graded on their raw text by the bash floor (ADR-0007)", async () => {
		const rows: Array<[spelling: string, code: string, ruleId: string]> = [
			["a !-line", "!" + "rm -rf /tmp/x", "rm-recursive"],
			["a %%bash body", "x = 1\n%%bash\n" + "rm -rf /tmp/x", "rm-recursive"],
			["subprocess.run", 'import subprocess\nsubprocess.run(["git", "' + 'reset", "--hard"])', "git-reset-hard"],
			["os.system", 'os.system("git ' + 'stash clear")', "git-stash-clear"],
			["__omp_shell", '__omp_shell("echo ok; gh ' + 'repo delete o/r")', "gh-repo"],
		];
		for (const [spelling, code, ruleId] of rows) {
			const h = session({});
			const r = await toolCall(h, "eval", { language: "py", code });
			expect(r?.block, spelling).toBe(true);
			expect(String(r?.reason), spelling).toContain(ruleId);
			expect(h.calls.length, spelling).toBe(0);
		}
	});

	test("the py shell floor does not fire for js eval (language-gated)", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "eval", { language: "js", code: "!" + "rm -rf /tmp/x" });
		expect(r).toBeUndefined(); // not Python — the ! line is never extracted; reaches the classifier
		expect(h.calls.length).toBe(1);
	});

	test("denyPaths extraction runs over eval code text", async () => {
		const h = session({ denyPaths: ["/tmp/secret-eval-test"] });
		h.ctx.hasUI = false; // headless: ask degrades to deny
		const r = await toolCall(h, "eval", { language: "py", code: 'open("/tmp/secret-eval-test/x")' });
		expect(r?.block).toBe(true);
		expect(h.calls.length).toBe(0);
	});

	test("gateOmpDir word check runs over eval code text", async () => {
		const h = session({ gateOmpDir: true });
		h.ctx.hasUI = false;
		const r = await toolCall(h, "eval", { language: "py", code: 'dest = ".omp"' });
		expect(r?.block).toBe(true);
		expect(h.calls.length).toBe(0);
	});

	test("eval leaves the tools exemption family (BREAKING)", async () => {
		const h = session({ tools: ["eval"] });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "eval", { language: "py", code: "print('hi')" });
		expect(r).toBeUndefined(); // allowed, but via the classifier, not the tools exemption
		expect(h.calls.length).toBe(1);
	});
});
