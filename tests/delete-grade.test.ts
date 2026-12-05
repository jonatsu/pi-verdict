/** Recursive deletes graded by target (ADR-0013). */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { session, type setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { plannedTempDir } from "./helpers/temp.ts";

useTestAgentDir();

describe("graded recursive delete (ADR-0013)", () => {
	const BASE = plannedTempDir(os.tmpdir(), "pv-graded-rm-");
	const PROJ = path.join(BASE, "proj");
	beforeAll(() => {
		fs.mkdirSync(path.join(PROJ, ".git"), { recursive: true });
		fs.mkdirSync(path.join(PROJ, "build"), { recursive: true });
		fs.symlinkSync("/usr", path.join(PROJ, "vendor"));
		fs.symlinkSync("/usr/share", path.join(PROJ, "link"));
	});
	afterAll(() => fs.rmSync(BASE, { recursive: true, force: true }));

	const RM = "rm " + "-rf";
	/** A headless session in the fixture project whose classifier allows, so a gray delete passes and a floor deny blocks. */
	const run = async (
		command: string,
		opts: { cwd?: string; cfg?: Parameters<typeof setConfig>[0]; input?: Record<string, unknown>; omp?: boolean } = {},
	) => {
		const h = session(opts.cfg ?? {}, { cwd: opts.cwd ?? PROJ, omp: opts.omp });
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		const r = await toolCall(h, "bash", { command, ...(opts.input ?? {}) });
		return { r, calls: h.calls.length, reason: String(r?.reason ?? "") };
	};
	const denies = async (command: string, rule: string, opts: Parameters<typeof run>[1] = {}) => {
		const { reason, calls } = await run(command, opts);
		expect([command, reason.includes(`rule ${rule}`), calls]).toEqual([command, true, 0]);
	};
	const reachesClassifier = async (command: string, opts: Parameters<typeof run>[1] = {}) => {
		const { r, calls } = await run(command, opts);
		expect([command, r, calls]).toEqual([command, undefined, 1]);
	};

	test("a delete strictly inside the project or a temp directory reaches the classifier", async () => {
		await reachesClassifier(`${RM} build`);
		await reachesClassifier(`${RM} ./build/`);
		await reachesClassifier(`${RM} ${os.tmpdir()}/pv-scratch-x`);
		await reachesClassifier(`rm '-rf' build`);
		await reachesClassifier("rm --rec build");
	});

	test("the root, a top-level or system directory and the home directory are rm-root", async () => {
		for (const target of [
			"/",
			"//",
			"/.",
			"~",
			"~/",
			"$HOME",
			"$" + "{HOME}",
			'"$HOME"',
			"/usr",
			"/etc",
			"/*",
			"~/*",
			"~/.*",
			"/System",
			"/private/var",
		]) {
			await denies(`${RM} ${target}`, "rm-root");
		}
	});

	test("git metadata and the project that holds it are rm-git", async () => {
		await denies(`${RM} .git`, "rm-git");
		await denies(`${RM} .git/hooks`, "rm-git");
		await denies(`${RM} ../proj`, "rm-git");
		await denies(`${RM} ${PROJ}`, "rm-git");
	});

	test("an operand the gate cannot read is rm-unreadable-target; a delete it cannot place keeps rm-recursive", async () => {
		await denies(`${RM} $DIR`, "rm-unreadable-target");
		await denies(`${RM} build/{a,b}`, "rm-unreadable-target");
		await denies(`ls | xargs ${RM}`, "rm-recursive");
		await denies(`find . -name x -exec ${RM} {} +`, "rm-recursive");
		await denies(`cd sub; ${RM} build`, "rm-unreadable-target");
	});

	test("a target outside the project and the temp directories is rm-outside-project", async () => {
		await denies(`${RM} /opt/x`, "rm-outside-project");
		await denies(`${RM} ~/Documents`, "rm-outside-project");
		await denies(`${RM} vendor/lib`, "rm-outside-project");
		await denies(`${RM} link/`, "rm-outside-project");
	});

	test("deleting a symlink itself, without a trailing slash, stays inside the project", async () => {
		await reachesClassifier(`${RM} link`);
	});

	test("a leading cd moves the working directory, as omp does", async () => {
		await reachesClassifier(`cd build && ${RM} sub`);
		await denies(`cd /opt && ${RM} x`, "rm-outside-project");
	});

	test("a session cwd at home has no inside", async () => {
		await denies(`${RM} build-pv-test`, "rm-outside-project", { cwd: os.homedir() });
	});

	test("a cwd argument at home grades relative operands there", async () => {
		await denies(`${RM} build`, "rm-outside-project", { input: { cwd: os.homedir() }, omp: true });
	});

	test("git rm is no file-system delete", async () => {
		await reachesClassifier("git rm -r --cached build");
	});

	test("a user allow rule never admits a recursive delete", async () => {
		const { calls } = await run(`${RM} build`, { cfg: { allow: ["^rm\\b"] } });
		expect(calls).toBe(1);
	});

	test("a delete the word view cannot place keeps the non-overridable deny, whatever overrides say", async () => {
		const cfg = { floorOverrides: { "rm-unreadable-target": "off" } };
		for (const command of [`time ${RM} ~/`, `command ${RM} /*`, `${RM} ~/ \`true\``]) {
			const { reason } = await run(command, { cfg });
			expect([command, reason.includes("rule rm-recursive")]).toEqual([command, true]);
		}
	});

	test("a user allow rule never admits a recursive delete inside an sh -c script", async () => {
		const { calls } = await run(`bash -c '${RM} build'`, { cfg: { allow: ["^bash\\b"] } });
		expect(calls).toBe(1);
	});

	test("a symlink the command itself creates makes its target unreadable", async () => {
		await denies(`ln -s ~ made && ${RM} made/`, "rm-unreadable-target");
	});

	test("cd - is no readable working directory", async () => {
		await denies(`cd - && ${RM} build`, "rm-unreadable-target");
	});

	test("a home-relative target is unreadable once the session may have reassigned HOME", async () => {
		const h = session({}, { cwd: PROJ });
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "bash", arguments: { command: "export HOME=/tmp/elsewhere" } }] },
		});
		const r = await toolCall(h, "bash", { command: `${RM} ~/scratch` });
		expect(String(r?.reason)).toContain("rule rm-unreadable-target");
	});

	test("a command with more graded targets than the cap is unreadable", async () => {
		await denies(`${RM} ${Array.from({ length: 70 }, (_, i) => `build/x${i}`).join(" ")}`, "rm-unreadable-target");
	});

	test("an rm-outside-project override applies only to targets inside its scope", async () => {
		const cfg = { floorOverrides: { "rm-outside-project": { action: "ask", paths: ["/opt/scratch"] } } };
		expect((await run(`${RM} /opt/scratch/x`, { cfg })).reason).toContain("softened to an ask");
		expect((await run(`${RM} /opt/other`, { cfg })).reason).toContain("rule rm-outside-project");
	});

	/** A headless session whose shell ran `earlier` in a past call. */
	const afterEarlier = async (earlier: string, command: string, input: Record<string, unknown> = {}) => {
		const h = session({}, { cwd: PROJ });
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		h.branch.push({
			type: "message",
			message: { role: "assistant", content: [{ type: "toolCall", name: "bash", arguments: { command: earlier } }] },
		});
		return String((await toolCall(h, "bash", { command, ...input }))?.reason);
	};

	test("a relative target is unreadable once the session may have moved where a cd lands", async () => {
		expect(await afterEarlier("proj() { cd ~; }", `proj; ${RM} .ssh`)).toContain("rule rm-unreadable-target");
		expect(await afterEarlier("export CDPATH=$HOME", `cd .config && ${RM} nvim`)).toContain("rule rm-unreadable-target");
		expect(await afterEarlier("shopt -s cdable_vars", `cd HOME && ${RM} x`)).toContain("rule rm-unreadable-target");
	});

	test("a leading cd that bash would look up in a set CDPATH is unreadable", async () => {
		const saved = process.env.CDPATH;
		process.env.CDPATH = os.homedir();
		try {
			await denies(`cd .config && ${RM} nvim`, "rm-unreadable-target");
			await reachesClassifier(`cd ./build && ${RM} x`);
		} finally {
			if (saved === undefined) delete process.env.CDPATH;
			else process.env.CDPATH = saved;
		}
	});

	test("a quoted or escaped cd still makes relative targets unreadable", async () => {
		await denies(`c''d ~; ${RM} .ssh`, "rm-unreadable-target");
		await denies(`true && c\\d ~ && ${RM} .ssh`, "rm-unreadable-target");
		await denies(`bash -c 'c\\d ~ && ${RM} .ssh'`, "rm-unreadable-target");
		await denies(`bash -c "c''d ~ && ${RM} .ssh"`, "rm-unreadable-target");
	});

	test("a missing followed path is unreadable when another command runs first", async () => {
		await denies(`l''n -s ~ ${os.tmpdir()}/pv-made && ${RM} ${os.tmpdir()}/pv-made/`, "rm-unreadable-target");
		await denies(`cp -s ~ ${os.tmpdir()}/pv-made2; ${RM} ${os.tmpdir()}/pv-made2/x`, "rm-unreadable-target");
		await reachesClassifier(`${RM} ${os.tmpdir()}/pv-missing-dir/`);
		await reachesClassifier(`${RM} ${os.tmpdir()}/pv-missing-dir/ && true`);
	});

	test("rm --r and --re are recursive", async () => {
		await denies("rm " + "--r /opt/x", "rm-outside-project");
		await denies("rm " + "--re ~/Documents", "rm-outside-project");
	});

	test("a directory the delete follows is unreadable when another command may swap it first", async () => {
		await denies(`${RM} build && ln -s ~ build && ${RM} build/`, "rm-unreadable-target");
		await denies(`mv build x && ln -s ~ build && ${RM} build/sub`, "rm-unreadable-target");
		await denies(`${RM} big build/ & ln -s ~ build`, "rm-unreadable-target");
		await denies(`${RM} a; ln -s ~ m && r''m -rf m/`, "rm-unreadable-target");
		await reachesClassifier(`npm run build && ${RM} build`);
		await reachesClassifier(`${RM} build/sub && npm run build`);
		await denies(`ls && ${RM} ~/`, "rm-root");
	});

	test("a command name built from an expansion counts as a directory change", async () => {
		await denies(`D=c; $` + `{D}d /etc; ${RM} x`, "rm-unreadable-target");
	});

	test("a .. after a named component is unreadable, since that component may be a symlink", async () => {
		await denies(`ln -s ~/src build && ${RM} build/../Documents`, "rm-unreadable-target");
		await denies(`ln -s ~/src build && ${RM} ${PROJ}/build/../Documents`, "rm-unreadable-target");
		await denies(`${RM} vendor/../x`, "rm-unreadable-target");
		await denies(`${RM} ~/src/../Documents`, "rm-unreadable-target");
		await denies(`ln -s ~/src build && ${RM} build//../Documents`, "rm-unreadable-target");
		await denies(`ln -s ~/src build && ${RM} build/.//../x`, "rm-unreadable-target");
		await denies(`${RM} ~/x/..`, "rm-root");
		await denies(`${RM} build/../.git`, "rm-git");
		await reachesClassifier(`${RM} ./build`);
	});

	test("a relative .. climbs from the real working directory", async () => {
		// vendor links to /usr, so ../x from inside it is /x, not <project>/x.
		await denies(`${RM} ../x`, "rm-root", { input: { cwd: path.join(PROJ, "vendor") }, omp: true });
	});

	test("a long here-document that writes code keeps relative deletes readable", async () => {
		const longFile = `cat > src/x.ts <<'EOF'\n${"export function f() { return source(); }\n".repeat(300)}EOF`;
		expect(await afterEarlier(longFile, `${RM} build`)).toBe("undefined");
	});

	test("a long option that is no rm --recursive prefix does not trip a Python cell", async () => {
		const h = session({}, { cwd: PROJ });
		h.ctx.hasUI = false;
		h.responses = [{ text: "<verdict>allow</verdict> fine" }];
		const r = await toolCall(h, "eval", { language: "py", code: "!rm -f out.o && cargo build --release" });
		expect(String(r?.reason)).not.toContain("rm-recursive");
	});
});
