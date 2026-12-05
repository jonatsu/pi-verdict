/**
 * Runs before every test module (bunfig.toml `[test] preload`). The gate reads the home directory through
 * `os.homedir()` in many modules, so a suite that used the developer's real home would write fixtures there and
 * decide differently on each machine. This gives the run an empty home of its own and removes it at exit.
 *
 * The home sits in the git-ignored `.scratch/` of the repository, because it must lie outside three places:
 * - `os.tmpdir()`: the graded delete drops a temp base that contains the home, so a home under /tmp changes verdicts.
 * - an agent tree (`.omp`, `.pi`): the gate treats a home inside one as no container of a credential directory.
 * - any project the tests use as a cwd: they use synthetic paths and temp directories, never the repository.
 *
 * Bun reads `os.homedir()` from the environment it started with, so assigning `process.env.HOME` alone does not
 * change it. The preload also replaces `os.homedir` on the builtin module object, through `require` so that the
 * replacement is in place before any module takes its `node:os` import.
 */
import { afterAll } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";

const os = require("node:os") as typeof import("node:os");

const scratch = path.join(import.meta.dir, "..", "..", ".scratch");
fs.mkdirSync(scratch, { recursive: true });
const home = fs.mkdtempSync(path.join(scratch, "test-home-"));
const remove = () => {
	fs.rmSync(home, { recursive: true, force: true });
	// `.scratch/` is ephemeral, so the run takes the folder with it unless something else lives there.
	if (fs.readdirSync(scratch).length === 0) fs.rmdirSync(scratch);
};

const tmp = fs.realpathSync(os.tmpdir());
if (fs.realpathSync(home).startsWith(tmp + path.sep)) {
	remove();
	throw new Error(`the test home ${home} lies under the temp directory ${tmp}; check out the repository elsewhere`);
}

process.env.HOME = home;
process.env.USERPROFILE = home;
os.homedir = () => home;
afterAll(remove);

// A namespace import must see the replacement too, or the suite would silently use the real home.
const seen = await import("node:os");
if (seen.homedir() !== home) {
	remove();
	throw new Error("os.homedir() ignores the test home; tests/helpers/preload-home.ts must change for this Bun version");
}
