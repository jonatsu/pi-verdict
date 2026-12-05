import { afterAll, expect } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

/** Every temporary directory the run makes, across all test files. */
const TEMP_DIRS = new Set<string>();

/** Creates a temporary directory under `parent` and registers it for the leak check. A fixture that needs a real
 *  home path passes `os.homedir()`: a tmp dir under `/var` collides with the S1 system-path floor on macOS. */
export function makeTempDir(parent: string, prefix: string): string {
	const dir = fs.mkdtempSync(path.join(parent, prefix));
	TEMP_DIRS.add(dir);
	return dir;
}

/** Names a directory that a `beforeAll` creates later, and registers it for the leak check. A `describe` body runs
 *  even when a filter skips the group, so a directory it created directly would leak. */
export function plannedTempDir(parent: string, prefix: string): string {
	const dir = path.join(parent, `${prefix}${process.pid}-${Math.random().toString(36).slice(2, 8)}`);
	TEMP_DIRS.add(dir);
	return dir;
}

/** Temporary-directory fixture: create → fn(dir) → unconditional cleanup; base defaults to os.tmpdir(), and home-directory fixtures pass os.homedir().
 *  fn may be async: cleanup runs after it completes. */
export async function withTempDir(prefix: string, fn: (dir: string) => void | Promise<void>, base: string = os.tmpdir()): Promise<void> {
	const dir = makeTempDir(base, prefix);
	try {
		await fn(dir);
	} finally {
		fs.rmSync(dir, { recursive: true, force: true });
	}
}

/** Registers the leak check in the calling test file: its `afterAll` removes every registered directory still on
 *  disk and fails the run if there was one, so a fixture that leaks (in a run filtered by `-t`, too) cannot go
 *  unnoticed. Call it from the file's top level, after any hook that removes a directory, so it runs last. The
 *  registry is shared by the run and each file collects and runs in turn, so it holds only the directories of the
 *  files that have run and the file running now. */
export function failOnLeakedTempDirs(): void {
	afterAll(() => {
		const leaked = [...TEMP_DIRS].filter((dir) => fs.existsSync(dir));
		for (const dir of leaked) fs.rmSync(dir, { recursive: true, force: true });
		expect(leaked).toEqual([]);
	});
}
