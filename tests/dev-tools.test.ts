/** The dev tools: the audit replay and the release notes. */
import { describe, expect, test } from "bun:test";
import * as path from "node:path";
import { changelogSection } from "../dev-tools/release-notes.ts";
import { renderReport, replayAudit } from "../dev-tools/replay.ts";
import { AuditLog, adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";
import { setConfig, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

useTestAgentDir();

describe("audit replay tool", () => {
	const record = (cwd: string, command: string, extra: Record<string, unknown> = {}) =>
		JSON.stringify({
			ts: "2026-11-02T00:00:00.000Z",
			sessionId: "s1",
			cwd,
			model: "m",
			tool: "bash",
			input: { command },
			actionLine: `$ ${command}`,
			verdict: "allow",
			reason: "r",
			source: "model",
			degraded: false,
			...extra,
		});
	const gate = { adjudicate, SessionState, AuditLog };

	test("counts how the current build decides each recorded gray-zone call", async () => {
		await withTempDir("pv-replay-", async (proj) => {
			setConfig({ allow: ["^ls\\b"] });
			const lines = [
				JSON.stringify({ kind: "rule", ts: "t", sessionId: "s1", tool: "read", verdict: "allow", rule: "path-read" }),
				record(proj, "ls"),
				record(proj, "rm " + "-rf /opt/x"),
				record(proj, "make build"),
				record(proj, "make test", { verdict: "ask", userAnswer: "declined" }),
				record(path.join(proj, "gone"), "ls"),
				JSON.stringify({
					sessionId: "s1",
					cwd: proj,
					tool: "read",
					input: {},
					verdict: "ask",
					source: "protected-path",
					degraded: false,
					userAnswer: "allowed",
				}),
				"not json",
			];
			const report = await replayAudit(gate, [{ name: "s1.jsonl", text: lines.join("\n") }], { show: true });
			expect(report).toMatchObject({
				files: 1,
				unreadable: 1,
				gray: 5,
				cwdMissing: 1,
				stillGray: 2,
				nowAllowed: { "user-allow": 1 },
				nowDeniedOrAsked: { "deny:rm-outside-project": 1 },
				recordedRuleVerdicts: { "allow:path-read": 1 },
				recordedAsks: { "protected-path": 1 },
				answers: { "ask->declined": 1 },
			});
			expect(report.answers).toEqual({ "ask->declined": 1 }); // a protected-path ask's answer is not the classifier's
			expect(report.changes.map((c) => c.to)).toEqual(["allow:user-allow", "deny:rm-outside-project"]);
			expect(renderReport(report)).toContain("  user-allow: 1");
		});
	});

	test("the report holds no recorded command unless the changes are asked for", async () => {
		await withTempDir("pv-replay-", async (proj) => {
			setConfig({ allow: ["^ls\\b"] });
			const report = await replayAudit(gate, [{ name: "s1.jsonl", text: record(proj, "ls secret-name") }]);
			expect(report.nowAllowed).toEqual({ "user-allow": 1 });
			expect(renderReport(report)).not.toContain("secret-name");
		});
	});

	test("a rule deny shown as an ask under autoDeny false still counts as the rule's deny", async () => {
		await withTempDir("pv-replay-", async (proj) => {
			setConfig({ autoDeny: false });
			const report = await replayAudit(gate, [{ name: "s1.jsonl", text: record(proj, "rm " + "-rf /opt/x") }]);
			expect(report.nowDeniedOrAsked).toEqual({ "deny:rm-outside-project": 1 });
		});
	});
});

describe("release notes from CHANGELOG.md", () => {
	const changelog = `## [Unreleased]

## [0.29.0] - 2026-12-05

### Fixed

- a fix

## [0.2.0] - 2026-01-01

- old
`;

	test("the body is the version's own section, up to the next heading", () => {
		expect(changelogSection(changelog, "0.29.0")).toBe("### Fixed\n\n- a fix");
		expect(changelogSection(changelog, "0.2.0")).toBe("- old");
	});
});
