/** Grading of the operands a user allow admits (ADR-0008). */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { agentDirPath } from "../extensions/pi-verdict/agent-dir.ts";
import { ALWAYS_RECURSIVE, allowOperandsAdmit, MAX_GRADED_OPERANDS, RECURSIVE_OPTIONS } from "../extensions/pi-verdict/allow-operands.ts";
import { setXdgConfigRootsForTests } from "../extensions/pi-verdict/floor-roots.ts";
import { adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";
import { shellStateOf } from "../extensions/pi-verdict/shell-state.ts";
import { MIN_LONG_PREFIX } from "../extensions/pi-verdict/shell-words.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

useTestAgentDir();

// A user `allow` regex admits a command only when every operand is a path the floor lets a file tool read.
describe("allow operand grading (ADR-0008 amendment)", () => {
	const SSH_KEY = "~/.ssh/" + "id_rsa";
	/** The shell spelling `${HOME}`, built so it is not read as a template placeholder. */
	const BRACED_HOME = "$" + "{HOME}";
	const GIT_ALLOW = ["^git (status|log|diff)\\b"];
	const CAT_ALLOW = ["^cat\\b"];
	/** Operand grading for a bash command run in its project root, in a session whose shell state voids nothing. */
	const operandContext = (cwd: string) => ({
		commandCwd: cwd,
		sessionCwd: cwd,
		shellState: shellStateOf(""),
		shell: "bash" as const,
	});
	/** Whether a command text may assign `HOME`, read through the shell-state row that voids home-relative operands. */
	const assignsHome = (command: string) => shellStateOf(command).homeOperands;
	/** A command under an allow list must reach the classifier (one stub model call). */
	const reachesClassifier = async (allow: string[], command: string, cfg: { cwd?: string; builtinDenyFloor?: boolean } = {}) => {
		const h = session({ allow, builtinDenyFloor: cfg.builtinDenyFloor }, { cwd: cfg.cwd });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(1);
	};
	/** A command under an allow list is a rule allow with zero model calls. */
	const staysAllowed = async (allow: string[], command: string) => {
		const h = session({ allow });
		const r = await toolCall(h, "bash", { command });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0);
	};

	test("git diff of a key outside the repository reaches the classifier, with or without --no-index", async () => {
		await reachesClassifier(GIT_ALLOW, `git diff --no-index /dev/null ${SSH_KEY}`);
		await reachesClassifier(GIT_ALLOW, `git diff /dev/null ${SSH_KEY}`);
	});
	// With the floor on, a `cat` of a secret is the floor's deny (ADR-0014); with it off, the allow still refuses it.
	const FLOOR_OFF = { builtinDenyFloor: false };
	test("cat of a secret or a system path reaches the classifier", async () => {
		await reachesClassifier(CAT_ALLOW, `cat ${SSH_KEY}`, FLOOR_OFF);
		await reachesClassifier(CAT_ALLOW, "cat ~/.aws/" + "credentials", FLOOR_OFF);
		await reachesClassifier(CAT_ALLOW, "cat /etc/" + "shadow");
	});
	test("cat of a bare .env filename reaches the classifier", async () => {
		await withTempDir(
			"pv-operands-",
			async (dir) => {
				fs.writeFileSync(path.join(dir, ".env"), "K=v\n");
				await reachesClassifier(CAT_ALLOW, "cat .env", { cwd: dir, ...FLOOR_OFF });
			},
			os.homedir(),
		);
	});
	test("an operand the gate cannot expand exactly reaches the classifier", async () => {
		for (const command of [
			"cat $HOME/.config/age/" + "keys.txt",
			`cat ${BRACED_HOME}/.config/age/` + "keys.txt",
			'cat "$HOME"/.ssh/' + "id_rsa",
			"cat ~/.s*/" + "id_rsa",
			"cat ~/.{ssh,x}/" + "id_rsa",
			"cat $KEYFILE",
			"cat ~root/.bashrc",
		]) {
			await reachesClassifier(CAT_ALLOW, command, FLOOR_OFF);
		}
	});
	test("an option's attached value is graded as an operand", async () => {
		await reachesClassifier(CAT_ALLOW, `cat --file=${SSH_KEY}`);
		expect(allowOperandsAdmit(`tool --file=${SSH_KEY}`, operandContext("/proj"))).toBe(false);
		expect(allowOperandsAdmit("tool --file=notes.txt", operandContext("/proj"))).toBe(true);
	});
	test("a command with more operands than the cap is refused", () => {
		const words = (n: number) => Array.from({ length: n }, (_, i) => `f${i}`).join(" ");
		expect(allowOperandsAdmit(`cat ${words(MAX_GRADED_OPERANDS)}`, operandContext("/proj"))).toBe(true);
		expect(allowOperandsAdmit(`cat ${words(MAX_GRADED_OPERANDS + 1)}`, operandContext("/proj"))).toBe(false);
	});
	test("a HOME assignment earlier in the session refuses home-relative operands", async () => {
		const h = session({ allow: CAT_ALLOW });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "bash", arguments: { command: "export HOME=/tmp/x" } }] },
		});
		expect(await toolCall(h, "bash", { command: "cat ~/notes.txt" })).toBeUndefined();
		expect(h.calls.length).toBe(1);
		expect(await toolCall(h, "bash", { command: "cat README.md" })).toBeUndefined();
		expect(h.calls.length).toBe(1); // an operand that does not go through the home stays a rule allow
	});
	test("a home-relative operand stays allowed in a session that never assigns HOME", async () => {
		await staysAllowed(CAT_ALLOW, "cat ~/notes.txt");
	});
	test("the HOME scan recognises the declaring spellings and ignores reads of $HOME", () => {
		for (const command of [
			"HOME=/x cat a",
			"export HOME=/x",
			"declare -x HOME=/x",
			"typeset HOME",
			"readonly HOME",
			"local HOME=/x",
			"unset HOME",
			"read HOME",
			": $" + "{HOME:=/x}",
		]) {
			expect(assignsHome(command)).toBe(true);
		}
		for (const command of ["cat $HOME/a", `echo ${BRACED_HOME}/b`, "export PATH=$HOME/bin:$PATH", "ls ~"]) {
			expect(assignsHome(command)).toBe(false);
		}
	});
	test("an unreadable session branch refuses every user allow, home-relative or not (fails closed)", async () => {
		setConfig({ allow: CAT_ALLOW });
		// No model: the gray call fails closed before the classifier would read the branch itself.
		const env = {
			...adjudicateEnv({ hasUI: false, failModel: true }),
			host: {
				getBranch: () => {
					throw new Error("no branch");
				},
				getSessionId: () => "s1",
			},
		};
		const home = await adjudicate(new SessionState(), { toolName: "bash", input: { command: "cat ~/notes.txt" } }, env);
		expect(home).toMatchObject({ verdict: "deny", source: "fail-closed" });
		// An earlier call may have redefined `cat` itself, so a project operand no longer vouches for the call.
		const local = await adjudicate(new SessionState(), { toolName: "bash", input: { command: "cat README.md" } }, env);
		expect(local).toMatchObject({ verdict: "deny", source: "fail-closed" });
	});
	test("with builtinDenyFloor off, a secret operand still does not rule-allow", async () => {
		await reachesClassifier(CAT_ALLOW, `cat ${SSH_KEY}`, { builtinDenyFloor: false });
	});
	test("git diff and git grep that read outside the project reach the classifier", async () => {
		const GIT_ANY = ["^git\\b"];
		await reachesClassifier(GIT_ANY, "git diff /dev/null /etc/" + "hostname");
		await reachesClassifier(GIT_ANY, "git diff /dev/null /opt/notes.txt");
		await reachesClassifier(GIT_ANY, "git diff --no-index a b");
		await reachesClassifier(GIT_ANY, "git grep --no-index -e x /etc");
		await reachesClassifier(GIT_ANY, "git grep --no-ind -e x");
		await reachesClassifier(GIT_ANY, "git -C sub diff a ../../notes.txt");
	});
	test("git configuration injected through a global option reaches the classifier", async () => {
		const GIT_ANY = ["^git\\b"];
		await reachesClassifier(GIT_ANY, "git -c core.fsmonitor=x status");
		await reachesClassifier(GIT_ANY, "git -ccore.pager=x log");
		await reachesClassifier(GIT_ANY, "git --config-env=core.pager=EDITOR log");
		await reachesClassifier(GIT_ANY, "git --exec-path=/opt/x status");
		await reachesClassifier(GIT_ANY, "git -C / status");
	});
	test("a git global option the gate does not model reaches the classifier (fails closed)", async () => {
		await reachesClassifier(["^git\\b"], "git --frobnicate x diff /dev/null /opt/notes.txt");
		await reachesClassifier(["^git\\b"], "git -Csub status");
	});
	test("git calls that stay inside the project stay rule-allowed", async () => {
		const GIT_ANY = ["^git\\b"];
		await staysAllowed(GIT_ANY, "git status");
		await staysAllowed(GIT_ANY, "git diff HEAD~1");
		await staysAllowed(GIT_ANY, "git diff -- src/x.ts");
		await staysAllowed(GIT_ANY, "git -C . status");
		await staysAllowed(GIT_ANY, "git grep -e x -- src");
	});
	test("plain commands over project files stay rule-allowed", async () => {
		await staysAllowed(CAT_ALLOW, "cat README.md");
		await staysAllowed(GIT_ALLOW, "git status");
		await staysAllowed(GIT_ALLOW, "git log --oneline");
		await staysAllowed(["^ls\\b"], "ls -la");
	});
	test("a cwd glob is graded by the entries it matches", async () => {
		await withTempDir(
			"pv-glob-",
			async (dir) => {
				for (const name of ["a.ts", "b.ts", "server" + ".pem", "credentials" + ".json"]) fs.writeFileSync(path.join(dir, name), "x\n");
				fs.symlinkSync(path.join(os.homedir(), "." + "ssh"), path.join(dir, "keys"));
				const h = session({ allow: CAT_ALLOW, ...FLOOR_OFF }, { cwd: dir });
				h.responses = [{ text: "<verdict>allow</verdict> ok" }];
				expect(await toolCall(h, "bash", { command: "cat *.ts" })).toBeUndefined();
				expect(h.calls.length).toBe(0);
				for (const command of ["cat *.pem", "cat cred*", "cat k*", "cat [ck]*", "cat *.none", "cat [[:alpha:]]*"]) {
					expect(await toolCall(h, "bash", { command })).toBeUndefined();
				}
				expect(h.calls.length).toBe(6);
			},
			os.homedir(),
		);
	});
	test("a short option's attached path and an expansion inside any option word are not admitted", async () => {
		const PYPIRC = "/." + "pypirc";
		await reachesClassifier(["^git\\b"], `git config -f${os.homedir()}${PYPIRC} --list`);
		await reachesClassifier(["^git\\b"], `git config -f$HOME${PYPIRC} --list`);
		await reachesClassifier(["^git\\b"], `git config -f~${PYPIRC} --list`);
		await reachesClassifier(CAT_ALLOW, "cat --from=*.md");
	});
	test("the value after = in a non-option word is graded, tilde expanded", async () => {
		await reachesClassifier(["^dd\\b"], "dd if=~/.config/age/" + "keys.txt", FLOOR_OFF);
		await staysAllowed(["^dd\\b"], "dd if=README.md");
		await staysAllowed(CAT_ALLOW, "cat -n README.md");
	});
	test("mapfile and readarray into HOME count as a HOME assignment", () => {
		expect(assignsHome("mapfile HOME < f")).toBe(true);
		expect(assignsHome("readarray -t HOME < f")).toBe(true);
	});
	test("a PowerShell command with a backslash is not admitted", async () => {
		const h = session({ allow: ["^Get-Content\\b"] });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		expect(await toolCall(h, "powershell", { command: "Get-Content C:\\Users\\u\\.ss" + "h\\id_rsa" })).toBeUndefined();
		expect(h.calls.length).toBe(1);
		expect(await toolCall(h, "powershell", { command: "Get-Content README.md" })).toBeUndefined();
		expect(h.calls.length).toBe(1);
	});
	test("a cwd glob also grades hidden entries, which dotglob would match", async () => {
		await withTempDir(
			"pv-glob-",
			async (dir) => {
				fs.writeFileSync(path.join(dir, "README.md"), "x\n");
				fs.writeFileSync(path.join(dir, "." + "env"), "K=v\n");
				const h = session({ allow: CAT_ALLOW }, { cwd: dir });
				h.responses = [{ text: "<verdict>allow</verdict> ok" }];
				expect(await toolCall(h, "bash", { command: "cat *" })).toBeUndefined();
				expect(h.calls.length).toBe(1);
			},
			os.homedir(),
		);
	});
	const recursiveRows: [string, string][] = [
		["^grep\\b", "grep -r x ~"],
		["^grep\\b", "grep -R x ~"],
		["^grep\\b", "grep -rn x ~"],
		["^grep\\b", "grep --recursive x ~"],
		["^grep\\b", "grep --recur x ~"],
		["^grep\\b", "grep -r x $HOME"],
		["^grep\\b", "grep -r x ~/.config"],
		["^rg\\b", "rg x ~"],
		["^find\\b", "find ~ -name x"],
		["^du\\b", "du -sh ~"],
		["^ls\\b", "ls -R ~"],
		["^tar\\b", "tar czf out.tgz ~"],
		["^zip\\b", "zip -r out.zip ~"],
		["^cp\\b", "cp -r ~ backup"],
		["^cp\\b", "cp -a ~ backup"],
		["^rsync\\b", "rsync -a ~ backup"],
		["^grep\\b", "grep -d recurse x ~"],
		["^grep\\b", "grep --directories=recurse x ~"],
		["^grep\\b", "grep --directories recurse x ~"],
		["^7z\\b", "7z a out.7z ~"],
		["^7za\\b", "7za a out.7z ~"],
		["^7zz\\b", "7zz a out.7z ~"],
		["^bsdtar\\b", "bsdtar -cf out.tar ~"],
		["^gtar\\b", "gtar czf out.tgz ~"],
		["^fd\\b", "fd x ~"],
		["^fdfind\\b", "fdfind x ~"],
	];
	for (const [allow, command] of recursiveRows) {
		test(`a recursive command over a directory holding a credential directory reaches the classifier: ${command}`, async () => {
			await reachesClassifier([allow], command);
		});
	}
	// One case per entry of the exported tables, so a new entry is tested without an edit here. The operand `~` holds
	// a credential directory, so a command graded as recursive is refused over it.
	describe("every recursive-command table entry is graded as recursive", () => {
		const admits = (command: string) => allowOperandsAdmit(command, operandContext("/proj"));
		const LETTERS = [..."abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"];
		for (const name of ALWAYS_RECURSIVE) {
			test(`${name} walks its directory operands whatever its options`, () => {
				expect(admits(`${name} x ~`)).toBe(false);
			});
		}
		for (const [name, options] of Object.entries(RECURSIVE_OPTIONS)) {
			const short = LETTERS.filter((letter) => options.short.test(letter));
			const long = options.long.flatMap((full) => [full, full.slice(0, MIN_LONG_PREFIX)]);
			test(`${name} walks its directory operands with each recursive option`, () => {
				expect(short.length + long.length).toBeGreaterThan(0);
				for (const option of [...short.map((letter) => `-${letter}`), ...long]) {
					expect([option, admits(`${name} ${option} x ~`)]).toEqual([option, false]);
				}
			});
			test(`${name} without a recursive option leaves a home operand to the plain read grading`, () => {
				expect(admits(`${name} x ~`)).toBe(true);
			});
		}
	});
	describe("credential trees the S0 grading reads", () => {
		const home = os.homedir();
		const refused = (dir: string) => expect(allowOperandsAdmit(`grep -r x ${dir}`, operandContext("/proj"))).toBe(false);
		for (const rel of [".omp", ".omp/agent", ".pi", ".pi/agent", ".docker", ".gem", ".local/share/omp", ".local/share"]) {
			test(`a recursive grep of ~/${rel} is refused`, () => refused(path.join(home, rel)));
		}
		test("a recursive grep of the agent directory is refused", () => refused(agentDirPath()));
		test("a recursive grep of a relocated XDG config home is refused", () => {
			const xdg = path.join(os.tmpdir(), "pv-xdg-relocated");
			setXdgConfigRootsForTests([xdg]);
			try {
				refused(xdg);
				refused(path.join(xdg, "gh"));
			} finally {
				setXdgConfigRootsForTests(null);
			}
		});
		test("a recursive grep of the XDG data home's omp directory is refused", () => {
			const saved = process.env.XDG_DATA_HOME;
			const data = path.join(os.tmpdir(), "pv-xdg-data");
			process.env.XDG_DATA_HOME = data;
			try {
				refused(path.join(data, "omp"));
			} finally {
				if (saved === undefined) delete process.env.XDG_DATA_HOME;
				else process.env.XDG_DATA_HOME = saved;
			}
		});
		test("a grep tool search of ~/.omp reaches the classifier", async () => {
			const h = session({});
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(h, "grep", { pattern: "apiKey", path: "~/.omp" })).toBeUndefined();
			expect(h.calls.length).toBe(1);
		});
		for (const dir of ["/proc", "/proc/", "/proc/self", "/proc/thread-self", "/proc/1", "/proc/1/task", "/proc/1/task/1/"]) {
			test(`a recursive grep of ${dir}, which holds a process environment, is refused`, () => refused(dir));
		}
		test("a grep tool search of /proc/self reaches the classifier", async () => {
			const h = session({});
			h.responses = [{ text: "<verdict>allow</verdict> ok" }];
			expect(await toolCall(h, "grep", { pattern: "AWS_", path: "/proc/self" })).toBeUndefined();
			expect(h.calls.length).toBe(1);
		});
		test("a recursive grep of a /proc subtree with no environment stays admitted", () => {
			expect(allowOperandsAdmit("grep -r x /proc/sys/kernel", operandContext("/proj"))).toBe(true);
			expect(allowOperandsAdmit("grep -r x /proc/self/net", operandContext("/proj"))).toBe(true);
		});
		test("a recursive grep of a project or of an unrelated home directory stays admitted", () => {
			expect(allowOperandsAdmit("grep -r x src", operandContext("/proj"))).toBe(true);
			expect(allowOperandsAdmit(`grep -r x ${path.join(home, "notes")}`, operandContext("/proj"))).toBe(true);
		});
	});
	test("a recursive command with no directory operand is graded over the directory it runs in", () => {
		expect(allowOperandsAdmit("grep -r x", operandContext(os.homedir()))).toBe(false);
		expect(allowOperandsAdmit("grep -r x", operandContext("/proj"))).toBe(true);
	});
	test("a recursive search inside the project and a plain read through the home stay rule-allowed", async () => {
		await staysAllowed(["^grep\\b"], "grep -rn foo src");
		await staysAllowed(["^grep\\b"], "grep x ~/notes.txt");
		await staysAllowed(["^grep\\b"], "grep -r x ~/notes.txt");
		await staysAllowed(["^ls\\b"], "ls -la ~");
	});
	test("a cwd glob whose matches pass the cap is refused", async () => {
		await withTempDir("pv-glob-", (dir) => {
			for (let i = 0; i <= MAX_GRADED_OPERANDS; i++) fs.writeFileSync(path.join(dir, `f${i}.txt`), "");
			expect(allowOperandsAdmit("cat *.txt", operandContext(dir))).toBe(false);
			expect(allowOperandsAdmit("cat f1.txt", operandContext(dir))).toBe(true);
		});
	});
	test("a glob with many stars is matched without backtracking", async () => {
		await withTempDir("pv-glob-", (dir) => {
			fs.writeFileSync(path.join(dir, "a".repeat(60)), "");
			const started = performance.now();
			expect(allowOperandsAdmit(`cat ${"*a".repeat(12)}*b`, operandContext(dir))).toBe(false);
			expect(performance.now() - started).toBeLessThan(500);
		});
	});
});
