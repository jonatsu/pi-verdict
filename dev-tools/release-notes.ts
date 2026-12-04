// Prints the CHANGELOG.md section of one version, the body of its GitHub release.
// Usage: bun run release-notes [version]; the version defaults to package.json's.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The trimmed body under `## [<version>]`, up to the next `## ` heading; null when the heading is missing or the body is empty. */
export function changelogSection(changelog: string, version: string): string | null {
	const lines = changelog.split("\n");
	const start = lines.findIndex((l) => l.startsWith(`## [${version}]`));
	if (start === -1) return null;
	const rest = lines.slice(start + 1);
	const end = rest.findIndex((l) => l.startsWith("## "));
	const body = (end === -1 ? rest : rest.slice(0, end)).join("\n").trim();
	return body === "" ? null : body;
}

/** Reads the repository's package version and CHANGELOG.md. */
export function readRelease(root: string): { version: string; changelog: string } {
	const pkg = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")) as { version: string };
	return { version: pkg.version, changelog: fs.readFileSync(path.join(root, "CHANGELOG.md"), "utf8") };
}

function main(): void {
	const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
	const release = readRelease(root);
	const version = (process.argv[2] ?? release.version).replace(/^v/, "");
	const notes = changelogSection(release.changelog, version);
	if (notes === null) {
		console.error(`release-notes: CHANGELOG.md has no non-empty section "## [${version}]"`);
		process.exit(1);
	}
	console.log(notes);
}

if (import.meta.main) main();
