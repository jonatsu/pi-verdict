/** The shell-word view: git push force detection and bash path-token extraction. */
import { describe, expect, test } from "bun:test";
import * as path from "node:path";
import { callPathCandidates, type WorkCounter } from "../extensions/pi-verdict/deny-paths.ts";
import { adjudicate, BASH_PATH_TOKENS, bashPathTokens, gitPushForce, SessionState, shellWords } from "../extensions/pi-verdict/index.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { setConfig, useTestAgentDir } from "./helpers/harness.ts";
import { seededRandom } from "./helpers/seeded-random.ts";

const TMP_AGENT = useTestAgentDir();

describe("gitPushForce shell-word view", () => {
	// Quoting functions written from the POSIX rules, so the expected words come from the generator and not from the
	// scanner under test.
	const singleQuote = (w: string): string => `'${w.replace(/'/g, `'\\''`)}'`;
	const doubleQuote = (w: string): string => `"${w.replace(/["$`\\]/g, "\\$&")}"`;
	// A backslash before a newline is a line continuation, and an empty word has nothing to escape.
	const backslashQuote = (w: string): string => w.replace(/[^A-Za-z0-9_./-]/g, "\\$&");
	const CHARS = [..."ab1 \t'\"$#&;|()<>\\`*?~={}!\n"];
	const SEPARATORS = [";", "&&", "||", "|", "&"];

	const randomWord = (random: () => number): string => {
		let word = "";
		for (let i = Math.floor(random() * 7); i > 0; i--) word += CHARS[Math.floor(random() * CHARS.length)];
		return word;
	};
	/** Spells `word` as one shell word: cut at random points, each piece quoted in a random style, pieces joined. */
	const quotedSpelling = (random: () => number, word: string): string => {
		const cuts = [0, ...Array.from({ length: Math.floor(random() * 3) }, () => Math.floor(random() * (word.length + 1))), word.length];
		cuts.sort((a, b) => a - b);
		let spelled = "";
		for (let i = 1; i < cuts.length; i++) {
			const piece = word.slice(cuts[i - 1], cuts[i]);
			if (piece === "" && word !== "") continue;
			const styles = [singleQuote, doubleQuote];
			if (piece !== "" && !piece.includes("\n")) styles.push(backslashQuote);
			spelled += styles[Math.floor(random() * styles.length)](piece);
		}
		return spelled;
	};
	const blank = (random: () => number): string => [" ", "  ", "\t"][Math.floor(random() * 3)];

	test("quoting any list of words and joining it with blanks gives the words back", () => {
		const random = seededRandom(0x51a1);
		for (let trial = 0; trial < 500; trial++) {
			const words = Array.from({ length: 1 + Math.floor(random() * 5) }, () => randomWord(random));
			const command = words.map((w) => quotedSpelling(random, w)).join(blank(random));
			expect(shellWords(command), command).toEqual(words);
		}
	});

	test("an unquoted separator between quoted words comes back as its own operator word", () => {
		const random = seededRandom(0x51a2);
		for (let trial = 0; trial < 500; trial++) {
			const words = Array.from({ length: 2 + Math.floor(random() * 4) }, () => randomWord(random));
			const expected: string[] = [words[0]];
			let command = quotedSpelling(random, words[0]);
			for (const word of words.slice(1)) {
				const separator = SEPARATORS[Math.floor(random() * SEPARATORS.length)];
				const gap = random() < 0.5 ? "" : " ";
				command += gap + separator + gap + quotedSpelling(random, word);
				expected.push(separator, word);
			}
			expect(shellWords(command), command).toEqual(expected);
		}
	});

	test("shellWords drops a redirection with its descriptor, and splits |& and a background & into operators", () => {
		expect(shellWords("a {fd}>x b")).toEqual(["a", "b"]);
		expect(shellWords("a '{fd}'>x b")).toEqual(["a", "{fd}", "b"]);
		expect(shellWords("a 2>&1 b && c & d |& e")).toEqual(["a", "b", "&&", "c", "&", "d", "|", "&", "e"]);
	});

	test("gitPushForce reads the force flag only inside the push command", () => {
		const F = " --" + "force";
		expect(gitPushForce("git " + "push origin a&b" + F)).toBe(false);
		expect(gitPushForce("git " + "push origin main & echo" + F)).toBe(false);
		expect(gitPushForce("git " + "push origin main |& echo" + F)).toBe(false);
		expect(gitPushForce("env -u -S git " + "push origin main && echo" + F)).toBe(false);
		expect(gitPushForce("docker " + "push" + F + " thing")).toBe(false);
		expect(gitPushForce('sh -c "sh -c ' + "'git " + "push --force origin main'\"")).toBe(true);
	});
});

describe("bash path-token extraction (#32: linear tokenizer, regex as oracle)", () => {
	const oracle = (s: string) => [...s.matchAll(BASH_PATH_TOKENS)].map((m) => m[0]);

	/** The operation count of one extraction, read through the counter seam instead of a clock. */
	const opsOf = (command: string): number => {
		const work: WorkCounter = { ops: 0 };
		bashPathTokens(command, work);
		return work.ops;
	};
	/** Linear work: doubling the input at most doubles the count, plus a constant for the loop edges. */
	const expectLinear = (name: string, half: number, full: number) => expect([name, full <= 2 * half + 16]).toEqual([name, true]);

	// The operation count pins linear work, because an elapsed-time threshold flakes on a loaded machine; a quadratic
	// scan of a 200k-character command takes minutes, so the test timeout stays as the backstop.
	test("200k-character adversarial shapes extract to the expected tokens", () => {
		const shapes: Array<[name: string, command: (n: number) => string, tokens: number]> = [
			["pure word run, no slash", (n) => "a".repeat(n), 0],
			["word run + single trailing slash", (n) => "a".repeat(n - 1) + "/", 1],
			["absolute, no closing segment", (n) => "/" + "a".repeat(n - 1), 1],
			["slash-terminated segment flood", (n) => ("ab" + "/").repeat(Math.floor(n / 3)), 2],
			["alt1 prefix flood, no slash", (n) => "~".repeat(n), 200_000],
		];
		for (const [name, command, tokens] of shapes) {
			expect(bashPathTokens(command(200_000)).length, name).toBe(tokens);
			expectLinear(name, opsOf(command(100_000)), opsOf(command(200_000)));
		}
	}, 2_000);

	test("denyPaths-configured adjudication of a 200k flood ends in the over-cap ask", async () => {
		setConfig({ denyPaths: [path.join(TMP_AGENT, "sensitive")] });
		const state = new SessionState();
		const command = ("ab" + "/").repeat(66_666);
		const verdict = await adjudicate(state, { toolName: "bash", input: { command } }, adjudicateEnv({ failModel: true }));
		// A 200k-character command is far over the action cap, so the over-cap ask fires before the model is reached;
		// the denyPaths candidate extraction runs first and must stay linear for this call to return (the timeout).
		expect(verdict).toMatchObject({ verdict: "ask", source: "rule" });
		expect(verdict.reason).toContain("too long");
		// The extraction the adjudication ran does linear work: twice the flood costs at most twice the operations.
		const candidateOps = (segments: number): number => {
			const work: WorkCounter = { ops: 0 };
			callPathCandidates("bash", { command: ("ab" + "/").repeat(segments) }, TMP_AGENT, "touched", work);
			return work.ops;
		};
		expectLinear("candidate extraction", candidateOps(33_333), candidateOps(66_666));
	}, 2_000);

	test("tokenization matches the regex oracle across edge cases and deterministic fuzz input", () => {
		const random = seededRandom(0x2f6e2b1);
		const alphabet = [..."ab/.-~$HOMEx_ *@\t"];
		const corpus: string[] = [
			"",
			"~",
			"$HOME",
			"~/",
			"$HOME/",
			"~/.ssh/id_ed25519",
			"/a//b",
			"a//b",
			"//",
			"///x",
			"..",
			"...",
			".",
			"./",
			"../x",
			"a/./b",
			"-/-",
			"a-",
			"a.b/c.d",
			"*/*",
			"@/",
			"$HOME$HOME",
			"~~/a",
			"cat ~/.ssh/key && /etc/passwd",
			"echo a/b c//d ./x ../y",
			"$HOME/x",
			"$HOME//x",
			"$HOMEx/y",
			"a $HOME/b c",
			"~$HOME/x",
			"$HOME$HOME/x",
			"./",
			"../",
			".//x",
			"..//x",
			"a/",
			"a//",
			"ab/.",
			"ab/..",
			"x/.hidden/y",
			"--/a",
		];
		for (let i = 0; i < 3000; i++) {
			const length = Math.floor(random() * 40);
			let command = "";
			for (let j = 0; j < length; j++) command += alphabet[Math.floor(random() * alphabet.length)];
			corpus.push(command);
		}
		for (const command of corpus) expect(bashPathTokens(command)).toEqual(oracle(command));
	});
});
