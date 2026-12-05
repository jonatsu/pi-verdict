// The members of `bun:test` and `import.meta` that `tests/helpers/` uses, so `tsc` can check the helpers without
// `@types/bun`. Bun supplies the real module at run time.
declare module "bun:test" {
	export function beforeAll(fn: () => void | Promise<void>): void;
	export function afterAll(fn: () => void | Promise<void>): void;
	export function expect(actual: unknown): { toEqual(expected: unknown): void };
}

interface ImportMeta {
	/** The directory of the current module. */
	readonly dir: string;
}
