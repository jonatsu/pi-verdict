/** The ask dialog: its helpers, its routing, and the EXPLAIN-GATE and mouse-click tests that wait for the rebuilt dialog. */
import { describe, expect, test } from "bun:test";
import * as os from "node:os";
import * as path from "node:path";
import { approveCodeMarkdown, declineDetail, displaySafe, EXPLAIN_GATE_DEFAULT_PROMPT } from "../extensions/pi-verdict/index.ts";
import { type Harness, session, toolCall, useTestAgentDir } from "./helpers/harness.ts";

useTestAgentDir();

describe("approve dialog helpers", () => {
	const count = (s: string, ch: string) => s.split(ch).length - 1;

	test("approveCodeMarkdown: fence outgrows body backticks, language from path, edit cap, line cap", () => {
		const lang = (p: string) => (p.endsWith(".ts") ? "typescript" : undefined);
		const bash = approveCodeMarkdown("bash", { command: "echo ```x```" }, lang)!;
		expect(bash.markdown).toBe("````bash\necho ```x```\n````");
		expect(approveCodeMarkdown("write", { path: "a.ts", content: "x" }, lang)!.markdown).toBe("```typescript\nx\n```");
		expect(approveCodeMarkdown("write", { path: "a.bin", content: "x" }, lang)!.markdown).toBe("```\nx\n```");
		const edits = Array.from({ length: 5 }, (_, i) => ({ oldText: "o", newText: `n${i}` }));
		const e = approveCodeMarkdown("edit", { path: "a.ts", edits }, lang)!;
		expect(e.header).toBe("edit: a.ts (5 edits)");
		expect(count(e.markdown, "```typescript")).toBe(3);
		expect(e.markdown).toContain("… 2 more edits not shown");
		expect(approveCodeMarkdown("edit", { path: "a.ts", edits: [{ oldText: "o" }] }, lang)).toBeNull();
		expect(approveCodeMarkdown("read", { path: "a.ts" }, lang)).toBeNull();
		const long = approveCodeMarkdown("bash", { command: Array.from({ length: 100 }, (_, i) => `l${i}`).join("\n") }, lang)!;
		expect(long.markdown).toContain("[60 lines omitted]");
		expect(long.markdown).toContain("l0\n");
		expect(long.markdown).toContain("l99\n");
		const wide = approveCodeMarkdown("bash", { command: "x".repeat(10_000) }, lang)!;
		expect(wide.markdown).toContain("[6000 chars truncated]");
	});

	test("displaySafe: control / bidi characters become visible escapes; tab and newline survive", () => {
		expect(displaySafe("a\x1b[31mb")).toBe("a\\u001b[31mb");
		expect(displaySafe("a\u202eb\r\nc\td")).toBe("a\\u202eb\nc\td");
	});
});

describe("approve dialog routing", () => {
	const ANSI = /\x1b\[[0-9;]*m/g;

	test("ui.custom returning undefined (RPC mode) falls back to confirm", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>ask</verdict> needs a human" }];
		h.ctx.ui.custom = async () => undefined;
		h.confirmAnswer = true;
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r).toBeUndefined();
		expect(h.confirms).toBe(1);
	});

	/** Drives the real dialog component: renders, sends the given keys, resolves like the TUI host would. */
	function driveDialog(h: Harness, keys: string[], rendered: string[]): void {
		h.ctx.ui.custom = async (factory: any) => {
			const { initTheme } = await import("@earendil-works/pi-coding-agent");
			initTheme("dark", false);
			const fakeTheme = { fg: (_c: string, t: string) => t, bold: (t: string) => t };
			return new Promise((resolve) => {
				const component = factory({ requestRender() {} }, fakeTheme, undefined, resolve);
				rendered.push(component.render(80).join("\n").replace(ANSI, ""));
				for (const k of keys) component.handleInput(k);
			});
		};
	}

	test("declineDetail: single line, trimmed, absent when blank", () => {
		expect(declineDetail("user declined", "a\r\nb")).toBe('user declined, saying: "a b"');
		expect(declineDetail("user declined", undefined)).toBe("user declined");
		expect(declineDetail("user declined", "   ")).toBe("user declined");
	});

	test("every model payload of one ask, first layer and fallback, carries the redacted transcript (ADR-0002)", async () => {
		const base = "/tmp/pv-every-payload-confirm";
		const h = session({ denyPaths: [base], classifierFallbackModel: "mock/fb" });
		h.findMap = { "mock/fb": { id: "fb-model" } };
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "read", arguments: { path: `${base}/secret.txt` } }] },
		});
		// Both first-layer attempts fail and the fallback asks; the human answers through confirm.
		h.responses = [new Error("first layer down"), new Error("first layer down"), { text: "<verdict>ask</verdict> needs a human" }];
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls.map((c) => c.model)).toEqual(["mock/glm", "mock/glm", "fb-model"]);
		expect(h.confirms).toBe(1);
		for (const call of h.calls) {
			const msg = String(call.messages[0].content);
			expect(msg).not.toContain(base);
			expect(msg).toContain("<protected-path>");
		}
	});

	// TODO(TODO.md: Restore the rich ask dialog on omp 19): step 2 rebuilds the rich dialog; the skipped tests below are its acceptance tests.
	test.skip("rich dialog: Down + Enter declines without calling confirm; renders command and options", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>ask</verdict> needs a human" }];
		const rendered: string[] = [];
		driveDialog(h, ["\x1b[B", "\r"], rendered);
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r.reason).toContain("user-declined");
		expect(h.confirms).toBe(0);
		for (const s of ["cargo build", "Yes", "No", "Classifier opinion: needs a human"]) expect(rendered[0]).toContain(s);
	});

	test.skip("rich dialog: Enter on the default allows", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>ask</verdict> needs a human" }];
		driveDialog(h, ["\r"], []);
		expect(await toolCall(h, "bash", { command: "cargo build" })).toBeUndefined();
		expect(h.confirms).toBe(0);
	});

	test.skip("rich dialog: a jev ask reason renders the bar legend and the concern", async () => {
		const h = session({});
		h.responses = [{ text: "<verdict>ask</verdict> jev: ask 63% (confidence 45%; allow 35%, deny 2%) — concern: network operation" }];
		const rendered: string[] = [];
		driveDialog(h, ["\x1b"], rendered);
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r.reason).toContain("user-declined"); // Escape cancels
		expect(rendered[0]).toContain("concern: network operation");
		expect(rendered[0]).toContain("allow 35%");
		expect(rendered[0]).toContain("█");
		expect(rendered[0]).toContain("━");
	});

	test.skip("rich dialog: the confidence floor shows as a tick and in the legend", async () => {
		const h = session({ classifierMinConfidence: 40 });
		h.responses = [{ text: "<verdict>ask</verdict> jev: ask 63% (confidence 45%; allow 35%, deny 2%)" }];
		const rendered: string[] = [];
		driveDialog(h, ["\x1b"], rendered);
		await toolCall(h, "bash", { command: "cargo build" });
		expect(rendered[0]).toContain("┃");
		expect(rendered[0]).toContain("confidence 45% · min 40%");
	});
});

// TODO(TODO.md: Restore the rich ask dialog on omp 19): step 2 rebuilds the rich dialog; these tests are its acceptance tests.
describe.skip("EXPLAIN-GATE role and decline explanation", () => {
	const ANSI = /\x1b\[[0-9;]*m/g;
	const DOWN = "\x1b[B";
	const ASK = { text: "<verdict>ask</verdict> needs a human" };

	type DialogComponent = { render(width: number): string[]; handleInput(data: string): void };
	type DialogFactory = (
		tui: { requestRender(): void },
		theme: { fg(c: string, t: string): string; bold(t: string): string },
		kb: undefined,
		done: (r: unknown) => void,
	) => DialogComponent;

	/** Each ui.custom call replays the next key script against the real dialog component and records its render; an exhausted script list presses Escape. */
	function driveDialogs(h: Harness, scripts: string[][], rendered: string[]): void {
		h.ctx.ui.custom = async (factory: DialogFactory) => {
			const { initTheme } = await import("@earendil-works/pi-coding-agent");
			initTheme("dark", false);
			const fakeTheme = { fg: (_c: string, t: string) => t, bold: (t: string) => t };
			const keys = scripts.shift() ?? ["\x1b"];
			return new Promise((resolve) => {
				const component = factory({ requestRender() {} }, fakeTheme, undefined, resolve);
				rendered.push(component.render(80).join("\n").replace(ANSI, ""));
				for (const k of keys) component.handleInput(k);
			});
		};
	}

	test("the dialog offers the explanation-decline option; Explain only for asks whose content may reach a model", async () => {
		const h = session({});
		h.responses = [ASK];
		const rendered: string[] = [];
		driveDialogs(h, [], rendered);
		await toolCall(h, "bash", { command: "cargo build" });
		expect(rendered[0]).toContain("No, with explanation…");
		expect(rendered[0]).toContain("Explain…");

		const p = session({ gateOmpDir: true });
		const protectedRender: string[] = [];
		driveDialogs(p, [], protectedRender);
		await toolCall(p, "read", { path: "/proj/.omp/notes.md" });
		expect(protectedRender[0]).toContain("No, with explanation…");
		expect(protectedRender[0]).not.toContain("Explain");
	});

	test("Explain with a question: one EXPLAIN-GATE call, answer shown in the re-opened dialog, never sent to the agent", async () => {
		const h = session({});
		h.responses = [ASK, { text: "Compiles the project; builds run arbitrary scripts." }];
		h.inputs = ["does it touch the network?"];
		const rendered: string[] = [];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], rendered);
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r).toBeUndefined(); // second dialog: Yes
		expect(h.calls).toHaveLength(2);
		expect(String(h.calls[1].systemPrompt)).toContain("EXPLAIN-GATE");
		const msg = String(h.calls[1].messages[0].content);
		expect(msg).toContain("cargo build");
		expect(msg).toContain("Classifier opinion: needs a human");
		expect(msg).toContain("does it touch the network?");
		expect(msg).not.toContain(EXPLAIN_GATE_DEFAULT_PROMPT);
		expect(rendered).toHaveLength(2);
		expect(rendered[0]).not.toContain("Compiles the project");
		expect(rendered[1]).toContain("EXPLAIN-GATE");
		expect(rendered[1]).toContain("Compiles the project");
		expect(h.statusSets.at(-1)).toEqual(["explain-gate", undefined]);
	});

	test("Explain with an empty question uses the default prompt on the session model; the declined verdict carries no explanation text", async () => {
		const h = session({});
		h.responses = [ASK, { text: "Compiles the project." }];
		h.inputs = [""];
		driveDialogs(
			h,
			[
				[DOWN, DOWN, DOWN, "\r"],
				[DOWN, "\r"],
			],
			[],
		);
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(String(h.calls[1].messages[0].content)).toContain(`Task: ${EXPLAIN_GATE_DEFAULT_PROMPT}`);
		expect(h.calls[1].model).toBe("mock/glm");
		expect(r.block).toBe(true);
		expect(r.reason).toContain("user-declined");
		expect(r.reason).not.toContain("Compiles the project");
	});

	test("explainGateModel and explainGatePrompt configure the role", async () => {
		const h = session({ explainGateModel: "mock/explain:low", explainGatePrompt: "Explain in one sentence." });
		h.findMap = { "mock/explain": { id: "explain-model" } };
		h.responses = [ASK, { text: "ok" }];
		h.inputs = [""];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], []);
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls[1].model).toBe("explain-model");
		expect(h.calls[1].effort).toBe("low");
		expect(String(h.calls[1].messages[0].content)).toContain("Task: Explain in one sentence.");
	});

	test("Explain failure: warning notification, dialog re-opens without an explanation", async () => {
		const h = session({});
		h.responses = [ASK, new Error("boom")];
		h.inputs = [""];
		const rendered: string[] = [];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"]], rendered); // second dialog: Escape
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(h.notifies.some(([m, l]) => l === "warning" && m.includes("EXPLAIN-GATE failed") && m.includes("boom"))).toBe(true);
		expect(rendered).toHaveLength(2);
		expect(rendered[1]).not.toContain("model-generated");
		expect(r.block).toBe(true);
		expect(h.statusSets.at(-1)).toEqual(["explain-gate", undefined]);
	});

	test("Escape on the Explain question returns to the dialog without a model call", async () => {
		const h = session({});
		h.responses = [ASK];
		h.inputs = [undefined];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], []);
		expect(await toolCall(h, "bash", { command: "cargo build" })).toBeUndefined();
		expect(h.calls).toHaveLength(1);
	});

	test("No, with explanation: the user's text reaches the agent in the block reason", async () => {
		const h = session({});
		h.responses = [ASK];
		h.inputs = ["use npm ci instead\nthanks"];
		driveDialogs(h, [[DOWN, DOWN, "\r"]], []);
		const r = await toolCall(h, "bash", { command: "cargo build" });
		expect(r.block).toBe(true);
		expect(r.reason).toContain("user-declined");
		expect(r.reason).toContain('saying: "use npm ci instead thanks"');
	});

	test("No, with explanation: Escape on the text prompt returns to the dialog; empty text declines like plain No", async () => {
		const back = session({});
		back.responses = [ASK];
		back.inputs = [undefined];
		driveDialogs(back, [[DOWN, DOWN, "\r"], ["\r"]], []);
		expect(await toolCall(back, "bash", { command: "cargo build" })).toBeUndefined();

		const empty = session({});
		empty.responses = [ASK];
		empty.inputs = ["  "];
		driveDialogs(empty, [[DOWN, DOWN, "\r"]], []);
		const r = await toolCall(empty, "bash", { command: "cargo build" });
		expect(r.block).toBe(true);
		expect(r.reason).not.toContain("saying");
	});

	test("protected-path ask: declining with an explanation works, and no model call is made", async () => {
		const h = session({ gateOmpDir: true });
		h.inputs = ["not that file"];
		driveDialogs(h, [[DOWN, DOWN, "\r"]], []);
		const r = await toolCall(h, "read", { path: "/proj/.omp/notes.md" });
		expect(r.block).toBe(true);
		expect(r.reason).toContain('saying: "not that file"');
		expect(h.calls).toHaveLength(0);
	});

	test("the EXPLAIN-GATE prompt's transcript is redacted exactly like the classifier's", async () => {
		const base = "/tmp/pv-explain-redact";
		const h = session({ denyPaths: [base] });
		// a past tool call naming the protected path, recorded on the branch exactly as the
		// host would (see the forged-User test — the harness never populates this itself)
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "read", arguments: { path: `${base}/secret.txt` } }] },
		});

		// Now an interactive classifier ask whose transcript carries the earlier protected call
		h.responses = [ASK, { text: "it runs your build script" }];
		h.inputs = [""]; // empty question → default prompt, one EXPLAIN-GATE call
		const rendered: string[] = [];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], rendered);
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls).toHaveLength(2); // classifier ask + EXPLAIN-GATE
		expect(String(h.calls[1].systemPrompt)).toContain("EXPLAIN-GATE");
		const msg = String(h.calls[1].messages[0].content);
		expect(msg).not.toContain(`${base}/secret.txt`); // the EXPLAIN-GATE transcript is scrubbed too
		expect(msg).toContain("<protected-path>");
	});

	test("every model payload of one ask, first layer, fallback and EXPLAIN-GATE, carries the redacted transcript (ADR-0002)", async () => {
		const base = "/tmp/pv-every-payload";
		const h = session({ denyPaths: [base], classifierFallbackModel: "mock/fb" });
		h.findMap = { "mock/fb": { id: "fb-model" } };
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "read", arguments: { path: `${base}/secret.txt` } }] },
		});
		// Both first-layer attempts fail, the fallback asks, and the human opens Explain.
		h.responses = [new Error("first layer down"), new Error("first layer down"), ASK, { text: "it runs your build script" }];
		h.inputs = [""];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], []);
		await toolCall(h, "bash", { command: "cargo build" });
		expect(h.calls.map((c) => c.model)).toEqual(["mock/glm", "mock/glm", "fb-model", "mock/glm"]);
		expect(String(h.calls[3].systemPrompt)).toContain("EXPLAIN-GATE");
		for (const call of h.calls) {
			const msg = String(call.messages[0].content);
			expect(msg).not.toContain(base);
			expect(msg).toContain("<protected-path>");
		}
	});

	test("the EXPLAIN-GATE prompt does not carry a floor reason that names a protected path", async () => {
		const target = path.join(os.homedir(), ".ssh", "id_rsa");
		const h = session({ denyPaths: ["~/.ssh/"], autoDeny: false }); // a floor deny becomes an ask
		h.responses = [{ text: "it reads a private key" }];
		h.inputs = [""];
		const rendered: string[] = [];
		driveDialogs(h, [[DOWN, DOWN, DOWN, "\r"], ["\r"]], rendered);
		await toolCall(h, "read", { path: target });
		expect(h.calls).toHaveLength(1); // the EXPLAIN-GATE call; the rule ask made no classifier call
		expect(String(h.calls[0].systemPrompt)).toContain("EXPLAIN-GATE");
		const msg = String(h.calls[0].messages[0].content);
		expect(msg).not.toContain(".ssh");
		expect(msg).toContain("<protected-path>");
	});
});

// TODO(TODO.md: Restore the rich ask dialog on omp 19): step 2 rebuilds the rich dialog; these tests are its acceptance tests.
describe.skip("ask dialog mouse clicks", () => {
	const ANSI = /\x1b\[[0-9;]*m/g;
	const DOWN = "\x1b[B";
	const UP = "\x1b[A";
	const ASK = { text: "<verdict>ask</verdict> needs a human" };

	type DialogComponent = { render(width: number): string[]; handleInput(data: string): void };
	type FakeTui = { requestRender(): void; terminal?: { rows: number; columns: number }; children?: unknown[] };
	type DialogFactory = (
		tui: FakeTui,
		theme: { fg(c: string, t: string): string; bold(t: string): string },
		kb: undefined,
		done: (r: unknown) => void,
	) => DialogComponent;

	/** Replays `keys` against the real dialog. A key given as a function receives the current render and returns the input (used to click a labelled row).
	 *  `layout` hosts the dialog under a 3-line filler with terminal metrics, as a mouse-forwarding host would. */
	function driveMouseDialog(h: Harness, keys: Array<string | ((lines: string[]) => string)>, opts: { layout: boolean }): void {
		h.ctx.ui.custom = async (factory: DialogFactory) => {
			const { initTheme } = await import("@earendil-works/pi-coding-agent");
			initTheme("dark", false);
			const fakeTheme = { fg: (_c: string, t: string) => t, bold: (t: string) => t };
			const filler = { render: () => ["x", "x", "x"], invalidate() {} };
			const tui: FakeTui = opts.layout
				? { requestRender() {}, terminal: { rows: 200, columns: 80 }, children: [filler] }
				: { requestRender() {} };
			return new Promise((resolve) => {
				const component = factory(tui, fakeTheme, undefined, resolve);
				tui.children?.push(component);
				for (const k of keys) {
					const lines = component.render(80).map((l) => l.replace(ANSI, ""));
					component.handleInput(typeof k === "function" ? k(lines) : k);
				}
			});
		};
	}

	/** SGR click (button `b`, press `M` or release `m`) on the option labelled `label`, below the 3-line filler. */
	const click =
		(label: string, b = 0, kind: "M" | "m" = "M") =>
		(lines: string[]): string => {
			const i = lines.findIndex((l) => l.trim() === `→ ${label}` || l.trim() === label);
			if (i < 0) throw new Error(`option ${label} not rendered`);
			return `\x1b[<${b};5;${3 + i + 1}${kind}`;
		};

	const run = async (keys: Array<string | ((lines: string[]) => string)>, layout = true) => {
		const h = session({});
		h.responses = [ASK];
		driveMouseDialog(h, keys, { layout });
		return toolCall(h, "bash", { command: "cargo build" });
	};

	test("click No, click No again → declined", async () => {
		const r = await run([click("No"), click("No")]);
		expect(r.block).toBe(true);
		expect(r.reason).toContain("user-declined");
	});

	test("a single click never allows (initial Yes highlight does not arm a confirm)", async () => {
		const r = await run([click("Yes"), "\x1b"]);
		expect(r.block).toBe(true);
	});

	test("click Yes twice → allowed", async () => {
		expect(await run([click("Yes"), click("Yes")])).toBeUndefined();
	});

	test("keyboard moves disarm the confirm click", async () => {
		const r = await run([click("Yes"), DOWN, UP, click("Yes"), "\x1b"]);
		expect(r.block).toBe(true);
	});

	test("a click on another row re-arms instead of confirming the first", async () => {
		const r = await run([click("No"), click("Yes"), click("No"), "\x1b"]);
		expect(r.block).toBe(true);
	});

	test("releases and wheel events are ignored", async () => {
		const r = await run([click("Yes", 0, "m"), click("Yes", 0, "m"), click("Yes", 64), click("Yes", 64), "\x1b"]);
		expect(r.block).toBe(true);
	});

	test("host without layout metrics: clicks are ignored without throwing", async () => {
		const r = await run(["\x1b[<0;5;7M", "\x1b[<0;5;7M", "\x1b"], false);
		expect(r.block).toBe(true);
	});
});
