/** The ask dialog's pure parts (wrapping, rows, keys, mouse) and its life on a host: abort, the root UI and omp's key shapes. */
import { describe, expect, test } from "bun:test";
import { visibleWidth } from "@earendil-works/pi-tui";
import type { JevReason } from "../extensions/jev-adapter.ts";
import { confirmAsk } from "../extensions/pi-verdict/ui/dialog.ts";
import { buildApproveDialog } from "../extensions/pi-verdict/ui/dialog-component.ts";
import { actionOf, keyHintText } from "../extensions/pi-verdict/ui/dialog-keys.ts";
import { dialogLineAtRow, isLeftPress, parseMouse } from "../extensions/pi-verdict/ui/dialog-mouse.ts";
import type { ApproveDialogSpec } from "../extensions/pi-verdict/ui/dialog-types.ts";
import { renderJevBar } from "../extensions/pi-verdict/ui/jev-bar.ts";
import { textWidth, wrapPlain } from "../extensions/pi-verdict/ui/text-wrap.ts";
import { withBridge } from "./helpers/bridge.ts";
import { DOWN, driveDialogs, ENTER } from "./helpers/dialog-host.ts";
import { session, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { seededRandom } from "./helpers/seeded-random.ts";

useTestAgentDir();

const ANSI = /\x1b\[[0-9;]*m/g;
const plainTheme = { fg: (_c: string, t: string) => t, bold: (t: string) => t };

function spec(over: Partial<ApproveDialogSpec> = {}): ApproveDialogSpec {
	return {
		title: "Confirm",
		toolName: "bash",
		input: { command: "cargo build" },
		action: "bash: cargo build",
		reasonLine: "Classifier opinion: needs a human",
		question: "Allow execution?",
		jev: null,
		minConfidence: null,
		fallbackMessage: "plain",
		...over,
	};
}

describe("wrapPlain", () => {
	test("joins back to the text with tabs expanded, and no chunk is wider than the width", () => {
		const random = seededRandom(0xd1a1);
		const alphabet = ["a", "b", " ", " ", "\t", "\n", "日", "本", "é", "x", "😀"];
		for (let n = 0; n < 300; n++) {
			const text = Array.from({ length: Math.floor(random() * 80) }, () => alphabet[Math.floor(random() * alphabet.length)]).join("");
			const width = 1 + Math.floor(random() * 30);
			const lines = wrapPlain(text, width);
			expect(lines.join("\n").replaceAll("\n", "")).toBe(text.replaceAll("\t", "    ").replaceAll("\n", ""));
			for (const line of lines) {
				// A single character wider than the width still takes its own row.
				if (Array.from(line).length > 1) expect(textWidth(line), JSON.stringify({ text, width })).toBeLessThanOrEqual(width);
			}
		}
	});

	test("breaks after the last space of a full row, and inside a word only when the word is wider than the row", () => {
		expect(wrapPlain("aaa bbb ccc", 8)).toEqual(["aaa bbb ", "ccc"]);
		expect(wrapPlain("abcdefghij", 4)).toEqual(["abcd", "efgh", "ij"]);
		expect(wrapPlain("    abcdefghij", 8)).toEqual(["    abcd", "efghij"]);
		expect(wrapPlain("", 10)).toEqual([""]);
		expect(wrapPlain("a\n\nb", 10)).toEqual(["a", "", "b"]);
	});
});

describe("textWidth against pi-tui (a row wider than the terminal stops pi's TUI)", () => {
	test("no code point counts narrower than pi-tui's visibleWidth", () => {
		const narrower: string[] = [];
		for (let cp = 0x20; cp <= 0x10ffff; cp++) {
			if ((cp >= 0xd800 && cp <= 0xdfff) || (cp >= 0x7f && cp <= 0x9f)) continue;
			const ch = String.fromCodePoint(cp);
			if (textWidth(ch) < visibleWidth(ch)) narrower.push(`U+${cp.toString(16).toUpperCase()}`);
		}
		expect(narrower).toEqual([]);
	});

	test("no sequence of marks, joiners, jamo, halfwidth forms and emoji counts narrower than pi-tui", () => {
		const pool = [
			"a",
			"é",
			"日",
			"ｱ",
			"ﾞ",
			"Ａ",
			"\u0301",
			"\u200d",
			"\ufe0f",
			"\u20e3",
			"1",
			"👨",
			"👩",
			"🇫",
			"🇮",
			"🏽",
			"\u1100",
			"\u1161",
			"\u11a8",
			"\u0915",
			"\u094d",
			"\u0e33",
			"\u0e01",
			"\u2764",
			"⚠",
			"✅",
			"한",
			"\u3099",
		];
		const random = seededRandom(0x71d7);
		for (let n = 0; n < 3000; n++) {
			const text = Array.from({ length: 1 + Math.floor(random() * 12) }, () => pool[Math.floor(random() * pool.length)]).join("");
			expect(textWidth(text), JSON.stringify(text)).toBeGreaterThanOrEqual(visibleWidth(text));
		}
	});
});

describe("renderJevBar", () => {
	const themed = { fg: (c: string, t: string) => `<${c}>${t}</${c}>`, bold: (t: string) => `*${t}*` };
	const count = (s: string, ch: string) => s.split(ch).length - 1;
	const j: JevReason = { choice: "ask", probabilities: { allow: 35, ask: 63, deny: 2 }, confidence: 45, concern: null, rest: "" };

	test("largest-remainder cells, bold chosen label, confidence fill and floor tick", () => {
		const [bar, conf, ...legendRows] = renderJevBar(j, 50, 40, themed);
		const legend = legendRows.join(" ");
		expect(bar).toBe(`<success>${"█".repeat(14)}</success><warning>${"█".repeat(25)}</warning><error>█</error>`);
		expect(conf).toBe(`<border>${"━".repeat(18)}</border><dim>──</dim><text>┃</text><dim>${"─".repeat(19)}</dim>`);
		expect(legend).toContain("*<warning>ask 63%</warning>*");
		expect(legend).not.toContain("*<success>");
		expect(legend).toContain("<muted>confidence 45% · min 50%</muted>");
		const [, confOff, ...legendOff] = renderJevBar(j, null, 40, themed);
		expect(confOff).toBe(`<border>${"━".repeat(18)}</border><dim>${"─".repeat(22)}</dim>`);
		expect(legendOff.join(" ")).toContain("<muted>confidence 45%</muted>");
		expect(legendOff.join(" ")).not.toContain("min");
		const [, confIn] = renderJevBar({ ...j, confidence: 80 }, 50, 40, themed);
		expect(confIn).toBe(`<border>${"━".repeat(20)}</border><text>┃</text><border>${"━".repeat(11)}</border><dim>${"─".repeat(8)}</dim>`);
		const [, confMax] = renderJevBar({ ...j, confidence: 100 }, 100, 40, themed);
		expect(confMax?.endsWith("<text>┃</text>")).toBe(true);
		expect(count(confMax ?? "", "━")).toBe(39);
	});

	test("an all-zero split is one muted bar, and the bar is capped at 48 cells", () => {
		const zero = { ...j, probabilities: { allow: 0, ask: 0, deny: 0 }, confidence: 0 };
		expect(renderJevBar(zero, null, 40, themed)[0]).toBe(`<muted>${"░".repeat(40)}</muted>`);
		const all = { ...j, choice: "allow" as const, probabilities: { allow: 100, ask: 0, deny: 0 }, confidence: 100 };
		expect(count(renderJevBar(all, null, 200, themed)[0] ?? "", "█")).toBe(48);
	});

	test("a terminal narrower than 10 cells gets a bar that fits it, not a 10-cell bar", () => {
		expect(Array.from(renderJevBar(j, null, 6, plainTheme)[0] ?? "")).toHaveLength(6);
		expect(Array.from(renderJevBar(j, null, 1, plainTheme)[0] ?? "")).toHaveLength(1);
	});
});

describe("ask dialog rows", () => {
	const jev: JevReason = { choice: "ask", probabilities: { allow: 35, ask: 63, deny: 2 }, confidence: 45, concern: null, rest: "" };

	function renderAt(width: number, s: ApproveDialogSpec = spec()): string[] {
		let closed = false;
		const dialog = buildApproveDialog({
			tui: { requestRender() {} },
			theme: plainTheme,
			keybindings: undefined,
			spec: s,
			done: () => {
				closed = true;
			},
			onError: () => {},
		});
		const lines = dialog.render(width);
		expect(closed).toBe(false);
		return lines.map((l) => l.replace(ANSI, ""));
	}

	test("no row is wider than the terminal, at any width, with wide text and a long jev legend", () => {
		const s = spec({
			title: `🛡️ ${"長いタイトル ".repeat(10)}`,
			input: { command: `echo ${"日本語のコマンド ".repeat(30)}${"x".repeat(200)}` },
			jev: { ...jev, concern: "network operation ".repeat(10), rest: "demoted by confidence floor ".repeat(5) },
			minConfidence: 40,
			explain: true,
			explanation: "It compiles the project. ".repeat(20),
			detail: "/very/long/path/".repeat(10),
		});
		for (const width of [12, 20, 30, 40, 60, 80, 120]) {
			for (const line of renderAt(width, s)) {
				if (Array.from(line).length > 1) expect(textWidth(line), `width ${width}: ${line}`).toBeLessThanOrEqual(width);
			}
		}
	});

	test("the jev legend flows onto more rows when the terminal is narrow, and stays on one row when it fits", () => {
		const wide = renderJevBar(jev, 40, 70, plainTheme);
		expect(wide).toHaveLength(3);
		expect(wide[2]).toBe("allow 35%  ask 63%  deny 2%  confidence 45% · min 40%");
		const narrow = renderJevBar(jev, 40, 30, plainTheme);
		expect(narrow.length).toBeGreaterThan(3);
		expect(narrow.slice(2).join(" ")).toContain("confidence 45% · min 40%");
	});

	test("the probability bar always has exactly the cells asked for", () => {
		const random = seededRandom(0xb42);
		for (let n = 0; n < 100; n++) {
			const probabilities = { allow: Math.floor(random() * 100), ask: Math.floor(random() * 100), deny: Math.floor(random() * 100) };
			const cells = 10 + Math.floor(random() * 38);
			const bar = renderJevBar({ ...jev, probabilities }, null, cells, plainTheme)[0] ?? "";
			expect(Array.from(bar).length).toBe(cells);
		}
	});
});

describe("ask dialog keys", () => {
	const piRebound = { matches: (data: string, id: string) => id === "tui.select.confirm" && data === "y", getKeys: () => ["y"] };
	const ompRebound = {
		matches: (event: { id?: string }, id: string) => id === "tui.select.confirm" && event.id === "y",
		matchesId: (keyId: string, id: string) => id === "tui.select.confirm" && keyId === "y",
		keysFor: (id: string) => (id === "tui.select.confirm" ? ["ctrl+y"] : []),
	};

	test("fixed keys work without a keybindings manager, in the forms both hosts send", () => {
		const cases: Array<[string, string | undefined]> = [
			["\r", "confirm"],
			["\n", "confirm"],
			["\x1b[13u", "confirm"],
			["\x1b", "cancel"],
			["\x1b[27u", "cancel"],
			["\x03", "cancel"],
			["\x1b[A", "up"],
			["\x1bOB", "down"],
			["k", "up"],
			["j", "down"],
			["x", undefined],
			["\x1b[<0;5;5M", undefined],
		];
		for (const [data, action] of cases) expect(actionOf(data, {}), JSON.stringify(data)).toBe(action);
	});

	test("pi's manager matches raw input; omp's matches key ids, and its event-shaped `matches` never sees raw input", () => {
		expect(actionOf("y", piRebound)).toBe("confirm");
		expect(actionOf("y", ompRebound)).toBe("confirm");
		expect(actionOf("z", ompRebound)).toBeUndefined();
	});

	test("a manager that throws leaves the fixed keys working", () => {
		const broken = {
			matches: () => {
				throw new Error("boom");
			},
		};
		expect(actionOf("\r", broken)).toBe("confirm");
		expect(actionOf("y", broken)).toBeUndefined();
	});

	test("the hint line names the host's keys, falling back to the defaults", () => {
		expect(keyHintText({})).toBe("↑↓ navigate  ⏎ select  esc cancel");
		expect(keyHintText(ompRebound)).toBe("↑↓ navigate  ctrl+y select  esc cancel");
		expect(keyHintText({ getKeys: () => [] })).toBe("↑↓ navigate  ⏎ select  esc cancel");
	});
});

describe("ask dialog mouse", () => {
	test("only a left press counts, with or without modifiers", () => {
		const press = (data: string) => {
			const report = parseMouse(data);
			return report !== undefined && isLeftPress(report);
		};
		expect(press("\x1b[<0;5;7M")).toBe(true);
		expect(press("\x1b[<4;5;7M")).toBe(true);
		expect(press("\x1b[<0;5;7m")).toBe(false);
		expect(press("\x1b[<64;5;7M")).toBe(false);
		expect(press("\x1b[<35;5;7M")).toBe(false);
		expect(parseMouse("x")).toBeUndefined();
	});

	test("a host without children or terminal metrics maps no row (omp)", () => {
		const root = { render: () => ["a", "b"] };
		expect(dialogLineAtRow({ requestRender() {} }, root, 80, 0)).toBeNull();
		expect(dialogLineAtRow({ children: [root] }, root, 80, 0)).toBeNull();
		expect(dialogLineAtRow({ children: [root], terminal: { rows: 24 } }, root, 80, 1)).toBe(1);
		expect(dialogLineAtRow({ children: [root], terminal: { rows: 24 } }, root, 80, 2)).toBeNull();
	});
});

describe("ask dialog on the host", () => {
	const ASK = { text: "<verdict>ask</verdict> needs a human" };

	test("an abort closes a shown dialog and the ask reports aborted", async () => {
		let done: ((r: unknown) => void) | undefined;
		let opened = 0;
		const ui = {
			custom: (factory: (...a: unknown[]) => unknown) =>
				new Promise((resolve) => {
					opened++;
					done = resolve;
					factory({ requestRender() {} }, plainTheme, undefined, resolve);
				}),
			confirm: async () => true,
			notify() {},
		};
		const ctrl = new AbortController();
		const pending = confirmAsk(ui as any, spec(), { signal: ctrl.signal });
		for (let i = 0; i < 20 && opened === 0; i++) await Promise.resolve();
		expect(opened).toBe(1);
		ctrl.abort();
		expect(await pending).toBe("aborted");
		expect(done).toBeDefined();
	});

	test("a signal that is already aborted opens no dialog", async () => {
		let opened = 0;
		const ui = {
			custom: async () => {
				opened++;
				return undefined;
			},
			confirm: async () => true,
			notify() {},
		};
		const ctrl = new AbortController();
		ctrl.abort();
		expect(await confirmAsk(ui as any, spec(), { signal: ctrl.signal })).toBe("aborted");
		expect(opened).toBe(0);
	});

	describe("the component guards its own errors (a host does not reject on a throw)", () => {
		function build(over: { theme?: typeof plainTheme; tui?: unknown } = {}) {
			const calls = { done: [] as unknown[], errors: [] as unknown[] };
			const dialog = buildApproveDialog({
				tui: over.tui ?? { requestRender() {} },
				theme: over.theme ?? plainTheme,
				keybindings: undefined,
				spec: spec(),
				done: (r) => calls.done.push(r),
				onError: (e) => calls.errors.push(e),
			});
			return { dialog, calls };
		}

		test("a theme that throws: render returns rows, done(undefined) and onError run once, later input is ignored", () => {
			const theme = {
				fg: (c: string): string => {
					throw new Error(`Unknown theme color: ${c}`);
				},
				bold: (t: string) => t,
			};
			const { dialog, calls } = build({ theme });
			const rows = dialog.render(40);
			expect(rows.length).toBeGreaterThan(0);
			expect(rows.every((row) => textWidth(row) <= 40)).toBe(true);
			dialog.render(40);
			dialog.handleInput(ENTER);
			dialog.handleInput(DOWN);
			expect(calls.done).toEqual([undefined]);
			expect(calls.errors).toHaveLength(1);
		});

		test("a requestRender that throws: the key press closes with undefined once, later input is ignored", () => {
			const tui = {
				requestRender() {
					throw new Error("render loop gone");
				},
			};
			const { dialog, calls } = build({ tui });
			dialog.render(80);
			dialog.handleInput(DOWN);
			dialog.handleInput(ENTER);
			dialog.handleInput(DOWN);
			expect(calls.done).toEqual([undefined]);
			expect(calls.errors).toHaveLength(1);
		});

		test("the failure row fits a narrow terminal", () => {
			const theme = {
				fg: (): string => {
					throw new Error("boom");
				},
				bold: (t: string) => t,
			};
			for (const width of [1, 5, 12, 40]) {
				const { dialog } = build({ theme });
				for (const row of dialog.render(width)) expect(textWidth(row)).toBeLessThanOrEqual(Math.max(1, width));
			}
		});
	});

	test("omp's handler signal already aborted: a rejecting custom never ends in an allow", async () => {
		const abort = new DOMException("The operation was aborted.", "AbortError");
		const aborted = (h: ReturnType<typeof session>) => {
			h.ctx.ui.custom = async () => {
				throw abort;
			};
		};
		const declined = session({});
		declined.responses = [ASK];
		aborted(declined);
		declined.confirmAnswer = false; // omp's confirm resolves false for a dialog its aborted handler signal closed
		expect((await toolCall(declined, "bash", { command: "cargo build" })).block).toBe(true);

		const rejected = session({});
		rejected.responses = [ASK];
		aborted(rejected);
		rejected.confirmError = abort; // or it rejects with the abort reason
		await expect(toolCall(rejected, "bash", { command: "cargo build" })).rejects.toBe(abort);
	});

	test("a subagent's rich dialog on the root UI closes when its ask window ends", async () => {
		await withBridge({ subagentAskTimeoutMs: 30, classifierFallbackModel: "mock/fb" }, async (root, sub, clock) => {
			sub.responses = [ASK, { text: "<verdict>allow</verdict> fine" }];
			let shown = 0;
			let closedByHost = false;
			root.ctx.ui.custom = (factory: unknown) =>
				new Promise((resolve) => {
					shown++;
					(factory as (...a: unknown[]) => unknown)({ requestRender() {} }, plainTheme, undefined, (r: unknown) => {
						closedByHost = true;
						resolve(r);
					});
				});
			const pending = toolCall(sub, "bash", { command: "cargo build" });
			for (let i = 0; i < 1_000 && shown === 0; i++) await Bun.sleep(0);
			expect(shown).toBe(1);
			expect(closedByHost).toBe(false);
			clock.advance(30);
			// The window ended: the dialog closed itself, and the second model (allow) decided, as for a confirm.
			expect(await pending).toBeUndefined();
			expect(closedByHost).toBe(true);
			expect(root.confirms).toBe(0);
		});
	});

	test("a protected-path ask never offers Explain, and the dialog shows the path only in its own rows", async () => {
		const h = session({ gateOmpDir: true });
		const rendered: string[] = [];
		driveDialogs(h, [], rendered);
		await toolCall(h, "read", { path: "/proj/.omp/notes.md" });
		expect(rendered[0]).not.toContain("Explain");
		expect(h.notifies.map(([m]) => m).join("\n")).not.toContain("notes.md");
	});
});
