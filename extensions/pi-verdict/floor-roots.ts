import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

// ============================================================================
// Floor roots: the process-level directories the path floor anchors to, with their test seams
// ============================================================================

/** The XDG config root: `XDG_CONFIG_HOME` REPLACES `~/.config` — it
 *  does not nest under it — so `$XDG_CONFIG_HOME/gnupg` (etc.) is the same credential home at a
 *  different root. An empty or relative value is ignored, as the XDG spec requires; unset → no
 *  alternatives and the anchored S0 entries keep their home-only patterns. App-level honouring of
 *  `XDG_CONFIG_HOME` by these tools (gnupg/age/sops/glab/gh) is unverified — anchoring is the
 *  conservative direction. `GNUPGHOME` stays out: an explicit override is the recorded `deliberate`
 *  case. */
const ENV_XDG_CONFIG_ROOTS: readonly string[] = (() => {
	const raw = process.env.XDG_CONFIG_HOME;
	return raw && path.isAbsolute(raw) ? [raw] : [];
})();

let xdgConfigRoots: readonly string[] = ENV_XDG_CONFIG_ROOTS;

/** The XDG config roots, as raw directories. A new array after `setXdgConfigRootsForTests`, so a caller can
 *  cache what it derives from them by identity. */
export function currentXdgConfigRoots(): readonly string[] {
	return xdgConfigRoots;
}

/** Test seam; null restores the production roots (mirrors `setTmpdirBasesForTests`). Takes raw
 *  dirs and derives their rule forms, so a test needs no regex escaping; empty and relative
 *  values are ignored exactly as the production `XDG_CONFIG_HOME` guard does. */
export function setXdgConfigRootsForTests(roots: string[] | null): void {
	xdgConfigRoots = roots === null ? ENV_XDG_CONFIG_ROOTS : roots.filter((r) => r && path.isAbsolute(r));
}

/** Compute macOS confstr-family temp bases at the confstr depth. A hand-set
 *  TMPDIR must not widen the system-path exemption beyond /var/folders/<xx>/<yy>.
 *  Other platforms are inert because their temp directories do not match S1. */
export function computeTmpdirBases(platform: NodeJS.Platform, tmp: string, realpath: (p: string) => string | null): string[] {
	if (platform !== "darwin" || !tmp) return [];
	const lexical = path.resolve(tmp);
	const real = realpath(lexical);
	const bases = real === null ? [lexical] : [lexical, real];
	const confstrFamily = /^(?:\/private)?\/var\/folders\/[^/]+\/[^/]+(?:\/|$)/;
	return bases.every((b) => confstrFamily.test(b)) ? bases : [];
}

/** Resolve the process temp directory once; its location is stable for a session. */
function defaultTmpdirBases(): string[] {
	return computeTmpdirBases(process.platform, os.tmpdir(), (p) => {
		try {
			return fs.realpathSync(p);
		} catch {
			return null;
		}
	});
}

let tmpdirExemptBases = defaultTmpdirBases();

/** Test seam; null restores the production bases. */
export function setTmpdirBasesForTests(bases: string[] | null): void {
	tmpdirExemptBases = bases ?? defaultTmpdirBases();
}

/** Exempt only when every canonical target form stays inside a trusted temp base. */
export const tmpdirExempt = (forms: string[]): boolean =>
	tmpdirExemptBases.length > 0 && forms.every((f) => tmpdirExemptBases.some((b) => f === b || f.startsWith(b + path.sep)));
