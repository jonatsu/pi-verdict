/** The path-sensitivity floor: XDG roots, case folding, and the macOS temp-directory exemption. */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { computeTmpdirBases, setTmpdirBasesForTests, setXdgConfigRootsForTests } from "../extensions/pi-verdict/floor-roots.ts";
import { type AdjudicateEnv, adjudicate, SessionState } from "../extensions/pi-verdict/index.ts";
import { session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { makeTempDir, plannedTempDir, withTempDir } from "./helpers/temp.ts";

const TMP_AGENT = useTestAgentDir();

describe("XDG config root", () => {
	// The production roots come from `XDG_CONFIG_HOME` at module load, which the probe sets to its fixture
	// tree and so covers the set-root cases. The seam below rebuilds the anchored S0 entries for the two
	// cases the probe cannot reach: no root, and a relative root. The root is a plain directory: S0
	// matches the spelling, no fixture files are needed.
	const xdg = plannedTempDir(os.tmpdir(), ".pv-xdg-");
	beforeAll(() => fs.mkdirSync(xdg, { recursive: true }));
	afterAll(() => fs.rmSync(xdg, { recursive: true, force: true }));
	afterEach(() => setXdgConfigRootsForTests(null));

	test("no roots (XDG unset): the $XDG_CONFIG_HOME spellings do not hit S0", async () => {
		setXdgConfigRootsForTests([]);
		const h = session({});
		const r = await toolCall(h, "read", { path: path.join(xdg, "age", "key.txt") });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0);
	});

	test("a relative XDG value contributes no alternative (XDG spec: absolute only)", async () => {
		setXdgConfigRootsForTests(["relative/xdg"]);
		const h = session({});
		const r = await toolCall(h, "read", { path: path.join(xdg, "age", "key.txt") });
		expect(r).toBeUndefined();
		expect(h.calls.length).toBe(0);
	});
});

describe("S-rule case folding + firmlink prefixes (#21)", () => {
	// The probe covers the S-rule spellings; only the platform-conditional denyPaths fold stays here.
	test.skipIf(process.platform !== "darwin" && process.platform !== "win32")(
		"denyPaths comparison folds case on darwin/win32 (nonexistent lexical target)",
		async () => {
			// linux keeps case-sensitive comparison — skipped there
			await withTempDir(
				".pv-t21-base-",
				async (base) => {
					const h = session({ denyPaths: [base] });
					// case-variant spelling of a declared base, target does not exist
					// (realpath unavailable → pure lexical form is what gets compared)
					await toolCall(h, "read", { path: path.join(base.toUpperCase(), "F.MD") });
					expect(h.confirms).toBe(1);
				},
				os.homedir(),
			);
		},
	);
});

describe("macOS tmpdir S1 exemption (#83)", () => {
	const fixtureDirs: string[] = [];
	const mkBase = (prefix: string): string => {
		const dir = makeTempDir(TMP_AGENT, prefix);
		fixtureDirs.push(dir);
		return dir;
	};
	const mkEnv = (hasUI = false): AdjudicateEnv => ({
		cwd: "/proj",
		hasUI,
		getModel: () => null,
		complete: async () => {
			throw new Error("unreachable");
		},
		host: { getBranch: () => [], getSessionId: () => "s1" },
	});
	const realpathMap = (p: string): string | null => (p.includes("GONE") ? null : p.replace(/^\/var\//, "/private/var/"));

	test("computeTmpdirBases accepts only the macOS confstr family at its required depth", () => {
		expect(computeTmpdirBases("darwin", "/var/folders/ab/cd/T/", realpathMap)).toEqual([
			"/var/folders/ab/cd/T",
			"/private/var/folders/ab/cd/T",
		]);
		expect(computeTmpdirBases("darwin", "/var/folders/ab/GONE/T/", realpathMap)).toEqual(["/var/folders/ab/GONE/T"]);
		expect(computeTmpdirBases("linux", "/var/folders/ab/cd/T/", realpathMap)).toEqual([]);
		expect(computeTmpdirBases("win32", "C:\\Temp", realpathMap)).toEqual([]);
		for (const tmp of ["/etc", "/var", "/var/tmp", "/var/folders", "/var/folders/ab", ""]) {
			expect(computeTmpdirBases("darwin", tmp, realpathMap)).toEqual([]);
		}
	});

	test("test seam lifts only directory S1 rules; writes still follow ordinary gray grading", async () => {
		setConfig({});
		const base = "/var/folders/ab/cd/T";
		setTmpdirBasesForTests([base, `/private${base}`]);
		const state = new SessionState();
		const env = mkEnv();
		const read = await adjudicate(state, { toolName: "read", input: { path: path.join(base, "x.log") } }, env);
		expect(read).toMatchObject({ verdict: "allow", source: "rule" });
		const write = await adjudicate(state, { toolName: "write", input: { path: path.join(base, "x.txt"), content: "x" } }, env);
		expect(write).toMatchObject({ verdict: "deny", source: "fail-closed" });
		expect(write.reason).not.toContain("system directory");
	});

	test("temp-lexical symlink escaping to a system path is not exempt", async () => {
		setConfig({});
		const base = mkBase("s1-escape");
		setTmpdirBasesForTests([base, fs.realpathSync(base)]);
		const link = path.join(base, "evil");
		fs.symlinkSync("/etc/passwd", link);
		const verdict = await adjudicate(new SessionState(), { toolName: "write", input: { path: link, content: "x" } }, mkEnv());
		expect(verdict).toMatchObject({ verdict: "deny", source: "rule" });
		expect(verdict.reason).toContain("system directory");
	});

	test("authorized_keys remains denied inside an exempt tree", async () => {
		setConfig({});
		const base = mkBase("s1-authorized-keys");
		setTmpdirBasesForTests([base, fs.realpathSync(base)]);
		const verdict = await adjudicate(
			new SessionState(),
			{ toolName: "write", input: { path: path.join(base, "authorized_keys"), content: "key" } },
			mkEnv(),
		);
		expect(verdict).toMatchObject({ verdict: "deny", source: "rule" });
		expect(verdict.reason).toContain("system directory");
	});

	test("denyPaths still asks before the exempt-tree read allow", async () => {
		const base = "/var/folders/ab/cd/T";
		setConfig({ denyPaths: [base] });
		setTmpdirBasesForTests([base]);
		const verdict = await adjudicate(new SessionState(), { toolName: "read", input: { path: path.join(base, "secret.txt") } }, mkEnv(true));
		expect(verdict).toMatchObject({ verdict: "ask", source: "protected-path" });
	});

	test("control: system paths remain denied and project reads remain allowed", async () => {
		setConfig({});
		const env = mkEnv();
		const systemWrite = await adjudicate(new SessionState(), { toolName: "write", input: { path: "/etc/hosts", content: "x" } }, env);
		expect(systemWrite).toMatchObject({ verdict: "deny", source: "rule" });
		expect(systemWrite.reason).toContain("system directory");
		const projectRead = await adjudicate(new SessionState(), { toolName: "read", input: { path: "/proj/file.txt" } }, env);
		expect(projectRead).toMatchObject({ verdict: "allow", source: "rule" });
	});

	afterEach(() => setTmpdirBasesForTests(null));
	afterAll(() => {
		for (const dir of fixtureDirs) fs.rmSync(dir, { recursive: true, force: true });
	});
});
