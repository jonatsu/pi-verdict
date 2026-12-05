/** The opt-in audit log: verdict records and the user's answers (#54). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { type Harness, session, toolCall, useTestAgentDir } from "./helpers/harness.ts";

const TMP_AGENT = useTestAgentDir();

describe("audit verdict records (#54)", () => {
	const VERDICTS = () => path.join(TMP_AGENT, "verdicts");
	const AUDIT_FILE = (sessionId = "s1") => path.join(VERDICTS(), `${sessionId}.jsonl`);
	const readAudit = (sessionId = "s1") =>
		fs
			.readFileSync(AUDIT_FILE(sessionId), "utf8")
			.trim()
			.split("\n")
			.map((l) => JSON.parse(l));
	const clearAudit = () => fs.rmSync(VERDICTS(), { recursive: true, force: true });

	beforeAll(clearAudit);
	afterAll(clearAudit);

	test("off by default: no verdicts dir, no writes", async () => {
		clearAudit();
		const h = session({});
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		expect(fs.existsSync(VERDICTS())).toBe(false);
	});

	test("gray allow appends one full-fidelity record", async () => {
		clearAudit();
		const h = session({ audit: true });
		h.responses = [{ text: "<verdict>allow</verdict> ok" }];
		const r = await toolCall(h, "bash", { command: "ls -la /tmp" });
		expect(r).toBeUndefined();
		const recs = readAudit();
		expect(recs.length).toBe(1);
		const rec = recs[0];
		expect(rec.verdict).toBe("allow");
		expect(rec.source).toBe("model");
		expect(rec.reason).toBe("ok");
		expect(rec.sessionId).toBe("s1");
		expect(rec.cwd).toBe("/proj");
		expect(rec.model).toBe("mock/glm");
		expect(rec.tool).toBe("bash");
		expect(rec.input).toEqual({ command: "ls -la /tmp" });
		expect(rec.actionLine).toContain("ls -la /tmp");
		expect(rec.thinking).toBe("off");
		expect(rec.transcript).toContain("ls -la /tmp");
		expect(rec.rawResponse).toBe("<verdict>allow</verdict> ok");
		expect(rec.degraded).toBe(false);
		expect("userAnswer" in rec).toBe(false); // only an ask carries an answer
		expect(typeof rec.ts).toBe("string");
		expect(new Date(rec.ts).toString()).not.toBe("Invalid Date");
	});

	test("an ask, the user's answer and a fail-closed outcome are recorded as they happened", async () => {
		type Row = {
			name: string;
			setup: (h: Harness) => void;
			blocked: boolean;
			record: Record<string, unknown>;
			absent?: string[];
		};
		const ask = { text: "<verdict>ask</verdict> needs a human" };
		const rows: Row[] = [
			{
				name: "ask the user allows",
				setup: (h) => {
					h.responses = [ask];
					h.confirmAnswer = true;
				},
				blocked: false,
				record: { verdict: "ask", source: "model", degraded: false, userAnswer: "allowed" },
			},
			{
				name: "ask the user declines",
				setup: (h) => {
					h.responses = [ask];
					h.confirmAnswer = false;
				},
				blocked: true,
				record: { verdict: "ask", source: "model", degraded: false, userAnswer: "declined" },
			},
			{
				name: "headless ask degrades to a deny with no answer",
				setup: (h) => {
					h.responses = [ask];
					h.ctx.hasUI = false;
				},
				blocked: true,
				record: { verdict: "deny", source: "model", degraded: true },
				absent: ["userAnswer", "answeredAt"],
			},
			{
				name: "both classifier attempts fail",
				setup: (h) => (h.responses = [{ text: "", stopReason: "length" }, new Error("gateway boom")]),
				blocked: true,
				record: { source: "fail-closed" },
			},
			{
				name: "no classifier model",
				setup: (h) => (h.ctx.model = null),
				blocked: true,
				record: { source: "fail-closed", model: null, transcript: null, rawResponse: null },
			},
		];
		for (const { name, setup, blocked, record, absent } of rows) {
			clearAudit();
			const h = session({ audit: true });
			setup(h);
			const r = await toolCall(h, "bash", { command: "cargo build" });
			expect(r?.block === true, name).toBe(blocked);
			const recs = readAudit();
			expect(recs.length, name).toBe(1);
			expect(recs[0], name).toMatchObject(record);
			for (const key of absent ?? []) expect(key in recs[0], `${name}: ${key}`).toBe(false);
			if (record.userAnswer !== undefined) {
				expect(new Date(recs[0].answeredAt).getTime(), name).toBeGreaterThanOrEqual(new Date(recs[0].ts).getTime());
			}
			if (record.source === "fail-closed" && record.model !== null) {
				expect(recs[0].reason).toContain("attempt 2 (1024t)");
				expect(recs[0].transcript).toContain("cargo build");
			}
		}
	});

	test("a confirm that throws still lands its record, without an answer, and the error propagates", async () => {
		clearAudit();
		const h = session({ audit: true });
		h.responses = [{ text: "<verdict>ask</verdict> needs a human" }];
		h.confirmError = new Error("ui exploded");
		await expect(toolCall(h, "bash", { command: "cargo build" })).rejects.toThrow("ui exploded");
		const recs = readAudit();
		expect(recs.length).toBe(1);
		expect(recs[0].verdict).toBe("ask");
		expect("userAnswer" in recs[0]).toBe(false);
	});

	test("a protected-path ask records the user's decline with its detail; headless appends the degraded deny at once", async () => {
		clearAudit();
		const h1 = session({ audit: true, denyPaths: [path.join(TMP_AGENT, "sensitive-62")] });
		h1.confirmAnswer = false;
		const r1 = await toolCall(h1, "read", { path: path.join(TMP_AGENT, "sensitive-62", "s.md") });
		expect(r1?.block).toBe(true);
		expect(r1.reason).toContain("user-declined");
		expect(readAudit()[0]).toMatchObject({ verdict: "ask", source: "protected-path", userAnswer: "declined" });
		expect(readAudit()[0].detail).toContain("sensitive-62");
		const h2 = session({ audit: true, denyPaths: [path.join(TMP_AGENT, "sensitive-62")] });
		h2.ctx.hasUI = false;
		const r2 = await toolCall(h2, "read", { path: path.join(TMP_AGENT, "sensitive-62", "s.md") });
		expect(r2?.block).toBe(true);
		const recs = readAudit();
		expect(recs.length).toBe(2);
		expect(recs[1]).toMatchObject({ verdict: "deny", source: "protected-path", degraded: true });
		expect("userAnswer" in recs[1]).toBe(false);
	});

	test("rule-layer allows and denies get a compact record; protected-path asks a full one (#62)", async () => {
		clearAudit();
		expect(fs.existsSync(VERDICTS())).toBe(false);
		const h1 = session({ audit: true, deny: ["push"], allow: ["^ls\\b"] });
		const r1 = await toolCall(h1, "bash", { command: "git push origin main" });
		expect(r1?.block).toBe(true);
		expect(await toolCall(h1, "bash", { command: "ls" })).toBeUndefined();
		const h2 = session({ audit: true, denyPaths: [path.join(TMP_AGENT, "sensitive-53")] });
		const r2 = await toolCall(h2, "read", { path: path.join(TMP_AGENT, "sensitive-53", "secret.md") });
		expect(r2).toBeUndefined(); // confirm defaults to allow
		const all = readAudit();
		const compact = all.filter((r: any) => r.kind === "rule");
		expect(compact.map((r: any) => [r.tool, r.verdict, r.rule])).toEqual([
			["bash", "deny", "user-deny"],
			["bash", "allow", "user-allow"],
		]);
		// No input, path or reason reaches a compact record.
		expect(Object.keys(compact[0]).sort()).toEqual(["kind", "rule", "sessionId", "tool", "ts", "verdict"]);
		expect(JSON.stringify(compact)).not.toContain("push");
		const recs = all.filter((r: any) => r.kind === undefined);
		expect(recs.length).toBe(1);
		expect(recs[0]).toMatchObject({
			verdict: "ask",
			source: "protected-path",
			degraded: false,
			userAnswer: "allowed",
			model: null,
			rule: "deny-paths",
		});
		expect(recs[0].detail).toContain("sensitive-53");
		expect(typeof recs[0].answeredAt).toBe("string");
	});

	test("every rule-layer allow and deny names the rule that decided it", async () => {
		clearAudit();
		const h = session({ audit: true, tools: ["todo_write"] });
		const calls: Array<[string, Record<string, unknown>]> = [
			["bash", { command: "rm " + "-rf /opt/x" }],
			["bash", { command: " " }],
			["write", { path: path.join(TMP_AGENT, "config", "pi-verdict.json"), content: "x" }],
			["read", { path: "~/.ssh/" + "id_rsa" }],
			["write", { path: "/etc/hosts", content: "x" }],
			["write", { path: "/proj/.git/hooks/pre-commit", content: "x" }],
			["read", { path: "/proj/src/a.ts" }],
			["write", { path: "/proj/src/a.ts", content: "x" }],
			["todo_write", { todos: [] }],
		];
		for (const [tool, input] of calls) await toolCall(h, tool, input);
		await toolCall(session({ audit: true }, { omp: true }), "write", { path: "xd://bash", content: '{"command":"ls"}' });
		const rules = readAudit()
			.filter((r: any) => r.kind === "rule")
			.map((r: any) => `${r.verdict}:${r.rule}`);
		expect(rules).toEqual([
			"deny:rm-outside-project",
			"allow:empty-command",
			"deny:self-protection",
			"deny:S0:ssh",
			"deny:S1",
			"deny:S3",
			"allow:path-read",
			"allow:path-write",
			"allow:user-tools",
			"allow:device",
		]);
	});

	test("audit write failure never alters the verdict; warns exactly once", async () => {
		clearAudit();
		fs.writeFileSync(VERDICTS(), "not a directory"); // occupy the path with a file
		try {
			const h = session({ audit: true });
			h.responses = [{ text: "<verdict>allow</verdict> ok" }, { text: "<verdict>allow</verdict> ok" }];
			const r1 = await toolCall(h, "bash", { command: "ls -la /tmp" });
			const r2 = await toolCall(h, "bash", { command: "cat /etc/hosts" });
			expect(r1).toBeUndefined();
			expect(r2).toBeUndefined();
			const warnings = h.notifies.filter(([m, l]) => l === "warning" && m.includes("audit")).map(([m]) => m);
			expect(warnings.length).toBe(1);
			expect(warnings[0]).toContain("verdicts");
		} finally {
			fs.rmSync(VERDICTS(), { force: true });
		}
	});

	test("session_start prunes to the 20 most recent session files", async () => {
		clearAudit();
		fs.mkdirSync(VERDICTS(), { recursive: true });
		const names = Array.from({ length: 21 }, (_, i) => `${String(i).padStart(2, "0")}.jsonl`);
		for (let i = 0; i < names.length; i++) {
			fs.writeFileSync(path.join(VERDICTS(), names[i]), "{}\n");
			fs.utimesSync(path.join(VERDICTS(), names[i]), new Date(2026, 0, 1 + i), new Date(2026, 0, 1 + i));
		}
		const h = session({ audit: true });
		await h.handlers.session_start({}, h.ctx);
		expect(fs.readdirSync(VERDICTS()).sort()).toEqual(names.slice(1));
	});
});
