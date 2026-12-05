/** Repository-wide checks: temporary directories, loadability on omp, and comment references. */
import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";

// omp logs a failed extension load and keeps running without the gate, so a load failure is silent.
describe("loadable on omp (docs/host-contract.md)", () => {
	const repoRoot = path.join(import.meta.dir, "..");

	test("no shipped file names pi's TUI package, which omp refuses to load", () => {
		const tuiPackage = "@earendil-works/" + "pi-tui";
		const shipped = [...new Bun.Glob("extensions/**/*.ts").scanSync(repoRoot)];
		expect(shipped).toContain("extensions/pi-verdict/index.ts");
		expect(shipped.filter((f) => fs.readFileSync(path.join(repoRoot, f), "utf8").includes(tuiPackage))).toEqual([]);
	});

	test("the package root holds no directory omp loads from an installed extension package", () => {
		const discovered = ["tools", "skills", "hooks", "commands", "rules", "prompts", ".mcp.json", "mcp.json"];
		expect(discovered.filter((name) => fs.existsSync(path.join(repoRoot, name)))).toEqual([]);
	});
});

// A plan or review id in a comment points at nothing once the plan is renumbered; cite an ADR, an issue or a test.
describe("comments cite resolvable references", () => {
	const repoRoot = path.join(import.meta.dir, "..");
	const PLAN_ID = /\bitem \d|\bF\d+\b|\barch-F\d+|\bR\d-\d|\bPhase \d|local patch/;

	test("no source file carries a plan item, review finding or local-patch marker", () => {
		const hits: string[] = [];
		for (const dir of ["extensions", "probe", "dev-tools"]) {
			for (const file of new Bun.Glob(`${dir}/**/*.ts`).scanSync(repoRoot)) {
				fs.readFileSync(path.join(repoRoot, file), "utf8")
					.split("\n")
					.forEach((line, i) => {
						if (PLAN_ID.test(line)) hits.push(`${file}:${i + 1}: ${line.trim()}`);
					});
			}
		}
		expect(hits).toEqual([]);
	});
});

// A notification that skips the helper goes out without the shield, and nothing else would notice.
test("every notification goes through the notify helper", () => {
	const repoRoot = path.join(import.meta.dir, "..");
	const direct = [...new Bun.Glob("extensions/**/*.ts").scanSync(repoRoot)].filter(
		(f) => f !== "extensions/pi-verdict/ui/notify.ts" && /\bui\.notify\(/.test(fs.readFileSync(path.join(repoRoot, f), "utf8")),
	);
	expect(direct).toEqual([]);
});

test("tests make temporary directories only through makeTempDir and plannedTempDir, and every file that uses them runs the leak check", () => {
	const testsDir = import.meta.dir;
	const read = (file: string): string => fs.readFileSync(path.join(testsDir, file), "utf8");
	const files = [...new Bun.Glob("**/*.ts").scanSync(testsDir)].sort();
	const call = `${"mkdtemp"}Sync(`;
	const direct = files.filter((f) => read(f).includes(call));
	// the one call inside makeTempDir, and the preload's home, which must lie outside the temp directory
	expect(direct).toEqual(["helpers/preload-home.ts", "helpers/temp.ts"]);
	expect(read("helpers/temp.ts").split(call).length - 1).toBe(1);

	const usesTempDirs = /\b(makeTempDir|plannedTempDir|withTempDir|session|setConfig|makeHarness)\(/;
	const runsLeakCheck = /\b(useTestAgentDir|failOnLeakedTempDirs)\(\)/;
	const unguarded = files.filter((f) => f.endsWith(".test.ts") && usesTempDirs.test(read(f)) && !runsLeakCheck.test(read(f)));
	expect(unguarded).toEqual([]);
});
