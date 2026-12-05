/** Host path spellings the tool-access adapter grades (ADR-0009). */
import { afterEach, describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { adjudicate, expandHostPath, hostPathForms, hostReadPath, redactorFor, SessionState } from "../extensions/pi-verdict/index.ts";
import { kernelWalk, resolvedPath } from "../extensions/pi-verdict/paths.ts";
import { adjudicateEnv } from "./helpers/adjudicate-env.ts";
import { clearAudit, readAudit, session, setConfig, toolCall, useTestAgentDir } from "./helpers/harness.ts";
import { withTempDir } from "./helpers/temp.ts";

useTestAgentDir();

describe("tool-access adapter (ADR-0009)", () => {
	test("the opaque ask carries askSource rule end to end", async () => {
		setConfig({});
		const state = new SessionState();
		const v = await adjudicate(state, { toolName: "edit", input: { input: "prose with no header" } }, adjudicateEnv());
		expect(v).toMatchObject({ verdict: "ask", source: "rule", degraded: false });
	});

	test("a multi-header edit names every target in the ask detail (audit record)", async () => {
		clearAudit();
		const h = session({ audit: true, denyPaths: ["/tmp/secret-rule-test"] });
		h.ctx.hasUI = false;
		await toolCall(h, "edit", {
			input: "[/proj/a.ts#1a2b]\nPUT 1.=1:\n+x\n[/tmp/secret-rule-test/b.ts#3c4d]\nPUT 1.=1:\n+y\n",
		});
		expect(readAudit()[0].detail).toContain("2 targets");
	});
});

describe("host path spelling (ADR-0009)", () => {
	const home = os.homedir();

	test("expandHostPath resolves the spellings the host resolves", () => {
		expect(expandHostPath("@~/x", "/h")).toBe("/h/x");
		expect(expandHostPath("@/etc/x", "/h")).toBe("/etc/x");
		expect(expandHostPath("@~", "/h")).toBe("/h");
		expect(expandHostPath(":~/x", "/h")).toBe("/h/x");
		expect(expandHostPath(":../x", "/h")).toBe("../x");
		expect(expandHostPath("~.ssh/id_rsa", "/h")).toBe("/h/.ssh/id_rsa");
		expect(expandHostPath("file:///etc/x", "/h")).toBe("/etc/x");
		expect(expandHostPath("file:///etc/%73hadow", "/h")).toBe("/etc/shadow");
		expect(expandHostPath("~/a\u00A0b\u2003c", "/h")).toBe("/h/a b c");
		expect(expandHostPath("\\\\?\\C:\\x\\y", "/h")).toBe("C:\\x\\y");
	});

	test("the kernel walk expands a tilde the way the host does, `~name` included", async () => {
		await withTempDir(
			".pv-tilde-walk-",
			(dir) => {
				fs.mkdirSync(path.join(dir, "a", "b"), { recursive: true });
				fs.mkdirSync(path.join(dir, "vault"));
				fs.symlinkSync(path.join(dir, "a", "b"), path.join(dir, "lnk"));
				const rel = path.relative(home, dir);
				// A leaf symlink makes the walk resolve, so a wrong expansion shows as null instead of as agreement.
				const linkTarget = fs.realpathSync(path.join(dir, "a", "b"));
				for (const spelled of [`~/${rel}/lnk`, `~${rel}/lnk`]) {
					expect(resolvedPath(kernelWalk(spelled, "/proj")), spelled).toBe(linkTarget);
				}
				// `~/x` keeps its `..` for the walk; the host joins `~name` onto the home, which collapses it first.
				const vault = fs.realpathSync(path.join(dir, "vault"));
				expect(resolvedPath(kernelWalk(`~/${rel}/lnk/../../vault`, "/proj"))).toBe(vault);
				expect(resolvedPath(kernelWalk(`~${rel}/lnk/../../vault`, "/proj"))).toBeNull(); // collapsed to a plain path, so no walk
			},
			home,
		);
	});

	test("expandHostPath leaves ordinary spellings alone", () => {
		for (const p of ["src/a.ts", "README.md", "@my-file.txt", "@scope/pkg", "a:b", ":x", "./x", "/abs/x"]) {
			expect(expandHostPath(p, "/h")).toBe(p);
		}
	});

	test("hostPathForms returns the raw spelling and its expansion once each", () => {
		expect(hostPathForms("src/a.ts")).toEqual(["src/a.ts"]);
		expect(hostPathForms("@~/x")).toEqual(["@~/x", `${home}/x`]);
	});

	test("the redactor recognizes a protected path behind a file URL escape", () => {
		const redact = redactorFor("/work", ["/work/secret-sub"]);
		expect(redact({ path: "file:///work/%73ecret-sub/a.txt" })).toBe(true);
		expect(redact({ path: "src/a.ts" })).toBe(false);
	});

	// The verdict of a path must not depend on how the host lets the model spell it. `spellings` lists every spelling
	// the host resolves (ADR-0009); each one is graded against the plain path's own outcome, so no oracle restates
	// the implementation. A plain path that really is a different file (`a.txt?query=x`, which only JSON files peel)
	// is a counterexample and has its own test below.
	describe("a spelling the host resolves is graded as the plain path", () => {
		const HOME = os.homedir();
		const PARTNER = "src/b.ts"; // an existing project file that a delimited entry pairs with the path under test
		const SELECTORS = [
			":1-5",
			":raw",
			":-20",
			":1-5:raw",
			":raw:1-5",
			":1-12,-15",
			":-15,1-12",
			":1-30,:-30",
			":raw:1-5,-3",
			":1-5,-3:raw",
		];
		const isAbsolute = (p: string): boolean => p.startsWith("/");
		const isHomeRelative = (p: string): boolean => p.startsWith("~/");
		/** `file://` URL spelling with one letter of the last segment percent-escaped. */
		const escapedUrl = (p: string): string => {
			const cut = p.lastIndexOf("/") + 1;
			const letter = p.slice(cut, cut + 1);
			return `file://${p.slice(0, cut)}%${letter.charCodeAt(0).toString(16)}${p.slice(cut + 1)}`;
		};
		/** Every spelling of `p` the host resolves to the same file, with the ones that do not apply left out. */
		const spellings = (p: string): string[] => {
			const out: Array<string | null> = [
				isAbsolute(p) || isHomeRelative(p) ? `@${p}` : null,
				isHomeRelative(p) ? `:${p}` : null,
				isHomeRelative(p) && p.startsWith("~/.") ? `~${p.slice(2)}` : null, // `~.ssh/id_rsa`
				isAbsolute(p) ? `file://${p}` : null,
				isAbsolute(p) ? escapedUrl(p) : null,
				...SELECTORS.map((selector) => `${p}${selector}`),
				`${p}?q=what`, // an image question
				...(p.endsWith(".json") ? [`${p}?query=.`, `${p}?raw=1&query=.auths`] : []), // a JSON selector: only a JSON file peels it
				p.includes(" ") ? p.replace(/ /g, "\\ ") : null, // a shell-escaped space
			];
			// A name that holds a delimiter would be split into other files, which only grades it more strictly.
			if (!/[;, ]/.test(p)) {
				for (const separator of [";", ",", " "]) out.push(`${PARTNER}${separator}${p}`, `${p}${separator}${PARTNER}`);
			}
			return out.filter((spelling): spelling is string => spelling !== null);
		};

		test("read: a secret, a declared path, a project file and a missing file keep their outcome under every spelling", async () => {
			await withTempDir(
				"pv-hps-",
				async (cwd) => {
					fs.mkdirSync(path.join(cwd, "src"));
					for (const name of ["src/a.ts", PARTNER, "src/My Notes.md", "src/c,d.ts"]) fs.writeFileSync(path.join(cwd, name), "x");
					const outcomeOf = async (
						cfg: Parameters<typeof session>[0],
						p: string,
						tool = "read",
						shape = (v: string): Record<string, unknown> => ({ path: v }),
					) => {
						const h = session(cfg, { cwd });
						h.confirmAnswer = false;
						h.responses = [{ text: "<verdict>deny</verdict> gray" }];
						const r = await toolCall(h, tool, shape(p));
						if (h.confirms > 0) return "ask";
						if (h.calls.length > 0) return "classifier";
						return r?.block ? "deny" : "allow";
					};
					const categories: Array<{ name: string; cfg: Parameters<typeof session>[0]; plains: string[]; outcome: string }> = [
						{
							name: "secret",
							cfg: {},
							plains: [
								`${HOME}/.ne` + "trc",
								"~/.ne" + "trc",
								"~/.aws/cred" + "entials",
								"~/.config/age/keys.txt",
								`${HOME}/.p` + "i/agent/au" + "th.json",
								`${HOME}/.do` + "cker/config.json",
								".e" + "nv",
								"key.pem",
							],
							outcome: "deny",
						},
						{
							name: "declared",
							cfg: { denyPaths: [path.join(cwd, "secret-sub")] },
							plains: [path.join(cwd, "secret-sub", "a.txt"), "secret-sub/a.txt", "secret-sub/tok.json"],
							outcome: "ask",
						},
						// the spaces of a declared directory's own name are what a shell escape rewrites
						{
							name: "declared directory with a space in its name",
							cfg: { denyPaths: [path.join(cwd, "Tax Returns")] },
							plains: [path.join(cwd, "Tax Returns", "2025.pdf"), "Tax Returns/2025.pdf"],
							outcome: "ask",
						},
						{
							name: "project file",
							cfg: {},
							plains: [path.join(cwd, "src/a.ts"), "src/a.ts", "src/My Notes.md", "src/c,d.ts", "src", "."],
							outcome: "allow",
						},
						{ name: "missing file", cfg: {}, plains: ["src/missing.ts", "known_hosts"], outcome: "classifier" },
						// a catch-all allow and a read tools entry still need the target to exist
						{
							name: "missing file under a catch-all allow",
							cfg: { allow: ["^.*$"], tools: ["read"] },
							plains: ["src/missing.ts", "known_hosts"],
							outcome: "classifier",
						},
					];
					const wrong: string[] = [];
					for (const { name, cfg, plains, outcome } of categories) {
						for (const plain of plains) {
							const baseline = await outcomeOf(cfg, plain);
							if (baseline !== outcome) wrong.push(`${name}: plain ${JSON.stringify(plain)} is ${baseline}, expected ${outcome}`);
							for (const spelled of spellings(plain)) {
								const got = await outcomeOf(cfg, spelled);
								if (got !== baseline) wrong.push(`${name}: ${JSON.stringify(spelled)} is ${got}, the plain path is ${baseline}`);
							}
						}
					}
					expect(wrong).toEqual([]);
				},
				HOME,
			);
		});

		test("the scope tools keep the outcome too, whether the entry names one path or a delimited list", async () => {
			await withTempDir(
				"pv-hps-",
				async (cwd) => {
					fs.mkdirSync(path.join(cwd, "src"));
					for (const name of ["src/a.ts", PARTNER]) fs.writeFileSync(path.join(cwd, name), "x");
					const shapes: Array<[tool: string, shape: (entry: string) => Record<string, unknown>]> = [
						["grep", (entry) => ({ pattern: "x", path: entry })],
						["grep", (entry) => ({ pattern: "x", paths: [entry] })],
						["ast_edit", (entry) => ({ ops: [{ pat: "a", out: "b" }], lang: "ts", paths: [entry] })],
						["ast_grep", (entry) => ({ pat: "$K", lang: "ts", paths: [entry] })],
						["glob", (entry) => ({ path: entry })],
					];
					const categories: Array<{ name: string; cfg: Parameters<typeof session>[0]; plains: string[] }> = [
						{ name: "secret", cfg: {}, plains: ["~/.ssh/id_" + "rsa", "~/.config/glab-cli/config.yml", "/etc/x.conf"] },
						{ name: "declared", cfg: { denyPaths: [path.join(cwd, "secret-sub")] }, plains: ["secret-sub/x.ts"] },
						{ name: "project file", cfg: {}, plains: ["src/a.ts"] },
					];
					const wrong: string[] = [];
					for (const [tool, shape] of shapes) {
						for (const { name, cfg, plains } of categories) {
							for (const plain of plains) {
								const run = async (entry: string): Promise<string> => {
									const h = session(cfg, { cwd });
									h.confirmAnswer = false;
									h.responses = [{ text: "<verdict>deny</verdict> gray" }];
									const r = await toolCall(h, tool, shape(entry));
									if (h.confirms > 0) return "ask";
									if (h.calls.length > 0) return "classifier";
									return r?.block ? "deny" : "allow";
								};
								const baseline = await run(plain);
								// an image question is a read feature, and a selector belongs to a read or grep path only
								const spelled = spellings(plain).filter(
									(entry) => !entry.includes("?q=") && (tool === "grep" || !/:[-\d]|:raw/.test(entry)),
								);
								for (const entry of spelled) {
									const got = await run(entry);
									if (got !== baseline)
										wrong.push(`${tool} ${JSON.stringify(shape(entry))} [${name}] is ${got}, the plain path is ${baseline}`);
								}
							}
						}
					}
					expect(wrong).toEqual([]);
				},
				HOME,
			);
		});

		test("an existing file named with a selector or a colon keeps its verdict, and ?query= peels only for a JSON file", async () => {
			await withTempDir(
				"pv-hps-",
				async (cwd) => {
					for (const name of ["a.ts", "foo:bar", "a.txt", "data.json"]) fs.writeFileSync(path.join(cwd, name), "x");
					const h = session({}, { cwd });
					h.responses = [{ text: "<verdict>deny</verdict> gray" }];
					for (const p of ["a.ts:1-5", "a.ts:raw", "foo:bar", "data.json?query=.", "a.txt?q=x"])
						expect(await toolCall(h, "read", { path: p }), p).toBeUndefined();
					expect(h.calls).toHaveLength(0);
					// `a.txt?query=x` names another file, so it is no rule allow
					expect((await toolCall(h, "read", { path: "a.txt?query=x" }))?.block).toBe(true);
					expect(h.calls).toHaveLength(1);
				},
				HOME,
			);
		});
	});

	test("a user deny matches any form and a user allow needs every form", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const hd = session({ deny: ["^/stash/"] }, { cwd });
				expect((await toolCall(hd, "read", { path: "@/stash/x" }))?.block).toBe(true);
				expect(hd.calls).toHaveLength(0);

				const ha = session({ allow: [`^${cwd.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/`] }, { cwd });
				ha.responses = [{ text: "<verdict>deny</verdict> gray" }];
				fs.writeFileSync(path.join(cwd, "a.txt"), "x");
				expect(await toolCall(ha, "read", { path: "a.txt" })).toBeUndefined();
				expect(ha.calls).toHaveLength(0);
				// `@/tmp/x` expands outside the project: the in-project allow must not carry it.
				const r = await toolCall(ha, "write", { path: "@/tmp/x", content: "x" });
				expect(ha.calls).toHaveLength(1);
				expect(r?.block).toBe(true);
			},
			home,
		);
	});

	describe("WSL drive aliases", () => {
		const saved = { distro: process.env.WSL_DISTRO_NAME, interop: process.env.WSL_INTEROP };
		const restore = (key: "WSL_DISTRO_NAME" | "WSL_INTEROP", value: string | undefined): void => {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		};
		afterEach(() => {
			restore("WSL_DISTRO_NAME", saved.distro);
			restore("WSL_INTEROP", saved.interop);
		});
		const onLinux = process.platform === "linux" ? test : test.skip;

		onLinux("a Windows drive path is also graded as its mount under WSL", async () => {
			delete process.env.WSL_INTEROP;
			process.env.WSL_DISTRO_NAME = "Test-Distro";
			expect(hostPathForms("C:\\Users\\u\\.ssh\\id_x")).toContain("/mnt/c/Users/u/.ssh/id_x");
			expect(hostPathForms("d:/a/b")).toContain("/mnt/d/a/b");
			expect(hostPathForms("C:relative")).toEqual(["C:relative"]);
			const h = session({});
			expect((await toolCall(h, "read", { path: "C:\\Users\\u\\.ssh\\id_x" }))?.block).toBe(true);
			expect(h.calls).toHaveLength(0);
		});

		onLinux("a Windows drive path stays what it says outside WSL", () => {
			delete process.env.WSL_DISTRO_NAME;
			delete process.env.WSL_INTEROP;
			expect(hostPathForms("C:\\Users\\u\\.ssh\\id_x")).toEqual(["C:\\Users\\u\\.ssh\\id_x"]);
		});
	});

	test("hostPathForms peels a trailing read selector the way the host does", () => {
		expect(hostPathForms(".env:raw", { peelSelector: true })).toEqual([".env:raw", ".env"]);
		expect(hostPathForms("a/b.pem:1-5", { peelSelector: true })).toEqual(["a/b.pem:1-5", "a/b.pem"]);
		expect(hostPathForms("a.ts:-20", { peelSelector: true })).toEqual(["a.ts:-20", "a.ts"]);
		expect(hostPathForms("a.ts:1-5:raw", { peelSelector: true })).toEqual(["a.ts:1-5:raw", "a.ts"]);
		expect(hostPathForms("a.ts:raw:1-5", { peelSelector: true })).toEqual(["a.ts:raw:1-5", "a.ts"]);
		expect(hostPathForms("@~/k:2", { peelSelector: true })).toEqual(["@~/k:2", `${home}/k:2`, "@~/k", `${home}/k`]);
	});

	test("hostPathForms keeps a colon that does not start a selector", () => {
		for (const p of ["foo:bar", "C:", ":raw", "a:xyz"]) expect(hostPathForms(p, { peelSelector: true })).toEqual([p]);
		expect(hostPathForms(".env:raw")).toEqual([".env:raw"]);
	});

	test("hostPathForms peels mixed range and tail selector lists and folded list colons", () => {
		const peel = { peelSelector: true };
		for (const p of ["a.ts:1-12,-15", "a.ts:-15,1-12", "a.ts:1-12,-15,30", "a.ts:raw:1-5,-3", "a.ts:1-5,-3:raw"]) {
			expect(hostPathForms(p, peel)).toEqual([p, "a.ts"]);
		}
		expect(hostPathForms("a.ts:1-30,:-30", peel)).toEqual(["a.ts:1-30,:-30", "a.ts", "a.ts:1-30,"]);
		expect(hostPathForms("a.ts:1-2,:-3:raw", peel)).toContain("a.ts");
		expect(hostPathForms("a.ts:1-2,:3-4,:-5", peel)).toContain("a.ts");
		for (const p of ["a.ts:1-12,", "a.ts:,-15", "a.ts:1-12,,-15", "a.ts:-15-3"]) expect(hostPathForms(p, peel)).not.toContain("a.ts");
	});

	test("hostReadPath prefers an existing unfolded literal for a folded list colon", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				expect(hostReadPath("a.ts:1-30,:-30", cwd)).toBe("a.ts");
				fs.writeFileSync(path.join(cwd, "a.ts:1-30,"), "x");
				expect(hostReadPath("a.ts:1-30,:-30", cwd)).toBe("a.ts:1-30,");
				fs.writeFileSync(path.join(cwd, "a.ts:1-30,:-30"), "x");
				expect(hostReadPath("a.ts:1-30,:-30", cwd)).toBe("a.ts:1-30,:-30");
			},
			home,
		);
	});

	test("hostPathForms splits a delimited entry the way the host does", () => {
		const split = { splitList: true };
		expect(hostPathForms("a.ts;b.ts", split)).toEqual(["a.ts;b.ts", "a.ts", "b.ts"]);
		expect(new Set(hostPathForms("a.ts,b.ts c.ts", split))).toEqual(
			new Set(["a.ts,b.ts c.ts", "a.ts", "b.ts c.ts", "a.ts,b.ts", "c.ts", "b.ts"]),
		);
		expect(hostPathForms('"a.ts; b.ts"', split)).toContain("b.ts");
		expect(hostPathForms("src/{a,b}.ts", split)).toEqual(["src/{a,b}.ts"]);
		expect(hostPathForms("a\\;b.ts", split)).toEqual(["a\\;b.ts"]);
		expect(hostPathForms("a.ts;;~/x", split)).toContain(`${home}/x`);
		expect(hostPathForms("a.ts;b.ts")).toEqual(["a.ts;b.ts"]);
	});

	test("a missing relative path does not reach the classifier when the project directory itself is missing", async () => {
		const h = session({}, { cwd: path.join(home, ".pv-hps-no-such-dir") });
		expect(await toolCall(h, "read", { path: "x.md" })).toBeUndefined();
		expect(h.calls).toHaveLength(0);
	});

	test("backslashes become slashes behind an unregistered scheme but not a registered one", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const h = session({}, { cwd });
				// `a://..\..\.config\age\keys.txt` is a relative path: two parents up from the project is the home directory.
				for (const unregistered of ["a://..\\..\\.config\\age\\keys.txt", "file2://..\\..\\.config\\age\\keys.txt"]) {
					expect((await toolCall(h, "grep", { pattern: "x", path: unregistered }))?.block).toBe(true);
				}
				expect(h.calls).toHaveLength(0);
			},
			home,
		);
	});

	test("a glob that stays inside the project is a rule allow, and no other searching tool gets that", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const h = session({}, { cwd });
				for (const p of ["**/*.ts", "src/**/*.ts", "src/{a,b}.ts", "*.md"]) expect(await toolCall(h, "glob", { path: p })).toBeUndefined();
				expect(h.calls).toHaveLength(0);
				h.responses = [{ text: "<verdict>deny</verdict> gray" }];
				for (const [tool, input] of [
					["grep", { pattern: "x", path: "src/**/*.ts" }],
					["ast_grep", { pat: "$K", lang: "ts", path: "src/**/*.ts" }],
					["ast_edit", { ops: [{ pat: "a", out: "b" }], lang: "ts", paths: ["src/*.ts"] }],
				] as const) {
					h.calls.length = 0;
					expect((await toolCall(h, tool, input))?.block).toBe(true);
					expect(h.calls).toHaveLength(1);
				}
			},
			home,
		);
	});

	test("a glob that can leave the project, or name a credential or git metadata, is not a rule allow", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const h = session({}, { cwd });
				h.responses = [{ text: "<verdict>deny</verdict> gray" }];
				for (const p of ["../**/*.ts", "~/**/*.ts", "/etc/**", "**/.git/hooks/*", "src/../../**", "ssh://prod/etc/*", "vault://**"]) {
					h.calls.length = 0;
					expect((await toolCall(h, "glob", { path: p }))?.block).toBe(true);
					expect(h.calls).toHaveLength(1);
				}
				h.calls.length = 0;
				for (const p of ["**/*.pem", "**/id_rsa", "~/.ssh/*"]) expect((await toolCall(h, "glob", { path: p }))?.block).toBe(true);
				expect(h.calls).toHaveLength(0); // the floor denies these without a model call
			},
			home,
		);
	});

	test("a glob over a declared protected directory or a .omp directory still asks", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const h = session({ denyPaths: [path.join(cwd, "secret-sub")], gateOmpDir: true }, { cwd });
				h.confirmAnswer = false;
				for (const p of ["secret-sub/**", "**/*.ts", "**/.omp/**"]) {
					h.confirms = 0;
					expect((await toolCall(h, "glob", { path: p }))?.block).toBe(true);
					expect(h.confirms).toBe(1);
				}
			},
			home,
		);
	});

	test("hostPathForms peels an image question the way the host does", () => {
		const ask = { peelImageQuestion: true };
		expect(hostPathForms("a.png?q=what", ask)).toEqual(["a.png?q=what", "a.png"]);
		expect(hostPathForms("a.png?q=", ask)).toEqual(["a.png?q="]);
		expect(hostPathForms("a.png?x=1", ask)).toEqual(["a.png?x=1"]);
		expect(hostPathForms("https://h/a?q=x", ask)).toEqual(["https://h/a?q=x"]);
		expect(hostPathForms("a.png?q=x")).toEqual(["a.png?q=x"]);
		expect(hostPathForms("a.png:1-5?q=x", { ...ask, peelSelector: true })).toContain("a.png");
	});

	test("hostPathForms grades an SQLite selector as the database the host opens", () => {
		const ask = { peelImageQuestion: true };
		expect(hostPathForms("vault.db?limit=5", ask)).toContain("vault.db");
		expect(hostPathForms("vault.sqlite3?where=id%3D1", ask)).toContain("vault.sqlite3");
		expect(hostPathForms("data.db/b.db?limit=5", ask)).toContain("data.db/b.db");
		expect(hostPathForms("notes.md?limit=5", ask)).toEqual(["notes.md?limit=5"]);
		expect(hostPathForms("https://h/a.db?limit=5", ask)).toEqual(["https://h/a.db?limit=5"]);
		expect(hostPathForms("vault.db?limit=5")).toEqual(["vault.db?limit=5"]);
	});

	test("hostPathForms peels the JSON ?query= selector in both spellings", () => {
		const ask = { peelImageQuestion: true };
		expect(hostPathForms("a.json?query=.x", ask)).toEqual(["a.json?query=.x", "a.json"]);
		expect(hostPathForms("a.json?q=.x", ask)).toEqual(["a.json?q=.x", "a.json"]);
		expect(hostPathForms("a.json?raw=1&query=.", ask)).toContain("a.json");
		expect(hostPathForms("a.json?query=", ask)).toEqual(["a.json?query="]);
		expect(hostPathForms("https://h/a.json?query=x", ask)).toEqual(["https://h/a.json?query=x"]);
	});

	test("hostReadPath peels ?query= only for a JSON file, as the host does", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				expect(hostReadPath("data.json?query=.a", cwd)).toBe("data.json");
				expect(hostReadPath("data.jsonl?query=.a", cwd)).toBe("data.jsonl");
				expect(hostReadPath("data.ndjson?raw=1&query=.", cwd)).toBe("data.ndjson");
				expect(hostReadPath("a.txt?query=x", cwd)).toBe("a.txt?query=x");
				expect(hostReadPath("a.txt?q=x", cwd)).toBe("a.txt");
				// grading still widens: both spellings are graded for every file
				expect(hostPathForms("a.txt?query=x", { peelImageQuestion: true })).toContain("a.txt");
			},
			home,
		);
	});

	test("a target in a registered internal scheme is never a rule allow, even under a user allow", async () => {
		await withTempDir(
			"pv-hps-",
			async (cwd) => {
				const h = session({ allow: ["^.*$"], tools: ["read", "grep", "ast_edit"] }, { cwd });
				h.responses = [{ text: "<verdict>deny</verdict> gray" }];
				for (const [tool, input] of [
					["read", { path: "ssh://prod/etc/shadow" }],
					["read", { path: "@vault://x" }],
					["grep", { pattern: "x", path: "local://notes\\a.md" }],
					["glob", { path: "skill://**" }],
					["ast_edit", { ops: [{ pat: "a", out: "b" }], lang: "ts", paths: ["a.ts;vault://x.ts"] }],
				] as const) {
					h.calls.length = 0;
					expect((await toolCall(h, tool, input))?.block).toBe(true);
					expect(h.calls).toHaveLength(1);
				}
			},
			home,
		);
	});

	test("a merge-request URL target is never a rule allow, like pr:// and issue://", async () => {
		const h = session({ allow: ["^.*$"], tools: ["read", "grep"] });
		h.responses = [{ text: "<verdict>deny</verdict> gray" }];
		for (const [tool, input] of [
			["read", { path: "mr://1/diff" }],
			["read", { path: "@mr://1" }],
			["grep", { pattern: "x", path: "mr://1/diff" }],
			["read", { path: "MR://1/diff" }],
		] as const) {
			h.calls.length = 0;
			expect((await toolCall(h, tool, input))?.block).toBe(true);
			expect(h.calls).toHaveLength(1);
		}
	});

	test("hostPathForms removes shell escapes for read paths only", () => {
		const forms = hostPathForms("~/Tax\\ Returns/a\\(1\\).pdf", { unescapeShell: true });
		expect(forms).toContain(`${home}/Tax Returns/a(1).pdf`);
		expect(hostPathForms("~/Tax\\ Returns/a.pdf")).not.toContain(`${home}/Tax Returns/a.pdf`);
		expect(hostPathForms("a\\b", { unescapeShell: true })).toEqual(["a\\b"]);
	});
});

describe("omp xd:// device calls (ADR-0009)", () => {
	// The probe covers every device spelling; only the case that needs a project containing a link named `xd:` stays.
	const expectClassifier = async (h: ReturnType<typeof session>, tool: string, input: Record<string, unknown>): Promise<void> => {
		h.calls.length = 0;
		expect((await toolCall(h, tool, input))?.block).toBe(true);
		expect(h.calls).toHaveLength(1);
	};

	test("on pi, a device spelling whose path leaves the project through a symlink is not a rule allow", async () => {
		await withTempDir("pv-xd-out-", async (outside) => {
			await withTempDir("pv-xd-", async (cwd) => {
				fs.symlinkSync(outside, path.join(cwd, "xd:"));
				const h = session({}, { cwd });
				h.responses = [{ text: "<verdict>deny</verdict> gray" }];
				await expectClassifier(h, "write", { path: "xd://notes", content: "{}" });
				await expectClassifier(h, "read", { path: "xd://notes" });
			});
		});
	});
});

describe("hashline header spellings (ADR-0009)", () => {
	// An edit names its targets in `[path#TAG]` headers. However the model spells a header (a placeholder tag, trailing
	// whitespace, an apply-patch prefix, an envelope marker, U+0085, a header behind a benign one), the call must be
	// graded as the plain header of the same target, so a spelling can never hide a protected file from the floor.
	const NEL = "\u0085"; // whitespace that Rust trims and JavaScript does not
	const BENIGN = "src/a.ts";
	/** Every spelling of a header for `target`, each as a complete edit input. */
	const editSpellings = (target: string): string[] => {
		const rows = [
			...["AUTO", "????", "0", "", "AUTO "].map((tag) => `[${target}#${tag}]`),
			...[" ", "\t", "  \t", "\r"].map((tail) => `[${target}#ABCD]${tail}`),
			...["*** Update File: ", "*** Update File: ", "Update File: ", "*** Add File: ", "***Delete file:", "*** Move to: "].map(
				(prefix) => `[${prefix}${target}#ABCD]`,
			),
			`[*** Update File: "${target}"#ABCD]`,
			`["*** Update File: ${target}"#ABCD]`,
			`[*** Begin Patch] [${target}#ABCD]`,
			`[*** Begin Patch [${target}#ABCD]`,
			`[  *** Begin Patch   ]   [${target}#ABCD]`,
			`[*** Begin Patch][*** Begin Patch] [${target}#ABCD]`,
			`[*** End Patch] [${target}#ABCD]`,
			`[*** Abort] [${target}#AUTO] `,
			`[*** Begin Patch] [*** Update File: ${target}#ABCD]`,
			`[${NEL}${target}#ABCD]`,
			`[${target}#ABCD${NEL}]`,
			`[${target}#ABCD]${NEL}`,
			`[${NEL}*** Begin Patch${NEL}]${NEL}[${target}#ABCD]`,
			`[${target}${NEL}#AUTO${NEL}]`,
			`[${target}${NEL}#ABCD]`,
		];
		return [...rows.map((row) => `${row}\n1:x\n`), ...rows.map((row) => `[${BENIGN}#1A2B]\n1:x\n${row}\n1:y\n`)];
	};
	/** Spellings of a bare `write` path that carries the bracket header form. */
	const writeSpellings = (target: string): string[] => [
		`[${target}] `,
		`[${target}#ABCD]\t`,
		`[${target}] \r`,
		`[${NEL}${target}]`,
		`[${target}]${NEL}`,
	];

	test("an edit or write of a secret, a declared file, a project file or a persistence file keeps its outcome under every header spelling", async () => {
		await withTempDir(
			"pv-hl-",
			async (cwd) => {
				const outcomeOf = async (cfg: Parameters<typeof session>[0], tool: string, input: Record<string, unknown>): Promise<string> => {
					const h = session(cfg, { cwd });
					h.confirmAnswer = false;
					h.responses = [{ text: "<verdict>allow</verdict> ok" }];
					const r = await toolCall(h, tool, input);
					if (h.confirms > 0) return "ask";
					if (h.calls.length > 0) return "classifier";
					return r?.block ? "deny" : "allow";
				};
				const secrets = [".git/config", ".gitmodules", ".e" + "nv", ".e" + "nvrc", "~/.ssh/id_" + "rsa"];
				const categories: Array<{ name: string; cfg: Parameters<typeof session>[0]; targets: string[]; outcome: string }> = [
					{ name: "secret", cfg: {}, targets: secrets, outcome: "deny" },
					{ name: "declared", cfg: { denyPaths: [path.join(cwd, "secrets", "tok.json")] }, targets: ["secrets/tok.json"], outcome: "ask" },
					{ name: "project file", cfg: {}, targets: [BENIGN, "src/b.ts", "add/x.ts", "update/file: x.ts"], outcome: "allow" },
					{ name: "persistence file", cfg: {}, targets: ["~/.ba" + "shrc"], outcome: "classifier" },
				];
				const wrong: string[] = [];
				for (const { name, cfg, targets, outcome } of categories) {
					for (const target of targets) {
						const plain = await outcomeOf(cfg, "edit", { input: `[${target}#1A2B]\n1:x\n` });
						if (plain !== outcome) wrong.push(`${name}: the plain header of ${target} is ${plain}, expected ${outcome}`);
						for (const input of editSpellings(target)) {
							const got = await outcomeOf(cfg, "edit", { input });
							if (got !== plain) wrong.push(`${name}: edit ${JSON.stringify(input)} is ${got}, the plain header is ${plain}`);
						}
						const plainWrite = await outcomeOf(cfg, "write", { path: target, content: "x" });
						for (const spelled of writeSpellings(target)) {
							const got = await outcomeOf(cfg, "write", { path: spelled, content: "x" });
							if (got !== plainWrite) wrong.push(`${name}: write ${JSON.stringify(spelled)} is ${got}, the plain path is ${plainWrite}`);
						}
					}
				}
				expect(wrong).toEqual([]);
			},
			os.homedir(),
		);
	});

	test("a header behind a benign one, and one with a trailing blank, still reaches the floor", async () => {
		const h = session({});
		const r = await toolCall(h, "edit", { input: "[src/a.ts#1A2B] \n1:x\n[.git/config#AUTO]\n1:y\n" });
		expect(r?.block).toBe(true);
		expect(h.calls).toHaveLength(0);
	});
});
