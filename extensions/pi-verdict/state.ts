import * as path from "node:path";
import { agentDirPath, OWN_FILE_PATH } from "./agent-dir.ts";
import { AuditLog } from "./audit.ts";
import { ensureStarterConfig, type LoadedRules, loadUserRules, type UserRules } from "./config.ts";
import { anchorDenyPaths } from "./deny-paths.ts";
import { FLOOR_RULE_IDS } from "./floor.ts";
import { knownOverrides } from "./floor-overrides.ts";
import { type RedactorFn, redactorFor } from "./redaction.ts";
import { buildProtectedSet, type ProtectedSet } from "./self-protection.ts";
import { ShellStateLedger } from "./shell-state.ts";

// ============================================================================
// Confidence cascade statistics (#63, #67): kept in memory for the session only
// ============================================================================

export interface FallbackStats {
	/** The confidence floor fired, or the first layer failed closed, with a fallback model configured. */
	triggered: number;
	/** The fallback ruled as the first layer did; a fail-closed first layer counts as deny. */
	agreed: number;
	/** The fallback ruled otherwise; enforce mode applies its ruling, shadow mode only records it. */
	overruled: number;
	/** The fallback model was unresolvable or its call failed. */
	errored: number;
	/** The fallback allowed a call whose first layer failed closed (#71); a subset of `overruled`. */
	rescuedAllow: number;
}

class FallbackCascade {
	readonly stats: FallbackStats = { triggered: 0, agreed: 0, overruled: 0, errored: 0, rescuedAllow: 0 };

	reset(): void {
		Object.assign(this.stats, { triggered: 0, agreed: 0, overruled: 0, errored: 0, rescuedAllow: 0 });
	}

	/** Records one cascade run: `first` is null when the first layer failed closed, `fb` is null when the fallback errored. */
	note(first: "allow" | "ask" | "deny" | null, fb: "allow" | "ask" | "deny" | null): void {
		this.stats.triggered++;
		if (fb === null) {
			this.stats.errored++;
			return;
		}
		if (first === null && fb === "allow") this.stats.rescuedAllow++;
		if ((first ?? "deny") !== fb) this.stats.overruled++;
		else this.stats.agreed++;
	}
}

// ============================================================================
// Session state
// ============================================================================

type VerdictCounts = { allow: number; ask: number; deny: number };

const NO_VERDICTS: Readonly<VerdictCounts> = { allow: 0, ask: 0, deny: 0 };

/** The degraded-policy wording of each surface that names the state (ADR-0010). The footer badge and the withheld
 *  allow's reason prefix keep their short forms in `ui/footer.ts` and `adjudicate.ts`. */
export const POLICY_DEGRADED = {
	blockNote: "[policy degraded: the user's own rules failed to load, so model-originated allows are withheld — ADR-0010]",
	denyNotice: "Auto Mode blocked (policy degraded, allow withheld)",
	status: "policy degraded: model-originated allows withheld (ADR-0010)",
	sessionWarning:
		"pi-verdict: policy degraded — your own rules could not be fully loaded, so model-originated allows are withheld (each becomes a confirm) until the config is fixed (ADR-0010)",
} as const;

/** Drops the `floorOverrides` entries that name no floor rule, with a skipped note each. The config loader
 *  cannot check the ids, because the rule tables sit in modules it does not import. An unknown id changes
 *  nothing, so it does not degrade the policy. */
function withKnownOverrides(loaded: LoadedRules): LoadedRules {
	const known = knownOverrides(loaded.rules.floorOverrides, FLOOR_RULE_IDS);
	if (known.warnings.length === 0) return loaded;
	return { ...loaded, rules: { ...loaded.rules, floorOverrides: known.overrides }, skipped: [...loaded.skipped, ...known.warnings] };
}

/** What a rules load reported besides the rules, for the presentation layer to notify on. */
export type RulesLoadReport = Omit<LoadedRules, "rules">;

/**
 * The adjudication pipeline's per-session state. `reset()` is the single reset list, so every new
 * per-session field registers there.
 */
export class SessionState {
	readonly fallback = new FallbackCascade();
	readonly protectedSet: ProtectedSet;
	userRules: UserRules;
	audit: AuditLog | null;
	private denyPathBases: string[] | null = null;
	/** The agent directory this state reads its config and trust store from. */
	readonly agentDir: string;
	/** Root-session verdicts only; an ask counts once whatever the user answers. A `/verdict` reload keeps them. */
	private counts: VerdictCounts = { ...NO_VERDICTS };
	/** The user's own policy did not load in full; while set, every model-originated allow becomes an ask (ADR-0010). */
	policyDegraded = false;
	/** The warning that the host's handler budget is too short for subagent asks was shown this session. */
	hostBudgetWarned = false;
	/** Keys of the warnings shown this session, so a warning a call would repeat shows once per session. */
	private readonly warned = new Set<string>();
	/** What the commands run in each session's persistent shell void among the user allows (ADR-0008). */
	readonly shellStates = new ShellStateLedger();

	/** Anchors self-protection and the audit log to `agentDir`, and loads the user rules, so a state used before
	 *  `session_start` already gates. A config that fails to load gives empty rules with the floor on and sets
	 *  `policyDegraded` (ADR-0010). */
	constructor(agentDir: string = agentDirPath()) {
		this.agentDir = agentDir;
		this.protectedSet = buildProtectedSet(agentDir, OWN_FILE_PATH);
		const loaded = this.loadRules(null, null);
		this.userRules = loaded.rules;
		this.policyDegraded = loaded.degraded;
		this.audit = this.makeAudit(this.userRules);
	}

	/** Loads the rules from this state's agent dir, then writes the starter config if none existed. The write comes
	 *  second, so a first run still gets the empty rules, not the template's. */
	private loadRules(cwd: string | null, sessionTrustedRoot: string | null): LoadedRules {
		const loaded = loadUserRules(this.agentDir, cwd, sessionTrustedRoot);
		ensureStarterConfig(this.agentDir);
		return withKnownOverrides(loaded);
	}

	private makeAudit(rules: UserRules): AuditLog | null {
		return rules.audit ? new AuditLog(path.join(this.agentDir, "verdicts")) : null;
	}

	/** Reloads the user and trusted project rules and anchors `denyPaths` to `cwd` (ADR-0002); `/verdict` calls it after
	 *  a config edit. Keeps the cascade statistics and verdict counts. */
	reloadRules(cwd: string, sessionTrustedRoot: string | null = null): RulesLoadReport {
		const { rules, ...report } = this.loadRules(cwd, sessionTrustedRoot);
		this.userRules = rules;
		this.policyDegraded = report.degraded;
		this.denyPathBases = anchorDenyPaths(rules.denyPaths, cwd);
		this.audit = this.makeAudit(rules);
		return report;
	}

	/** Starts a session: reloads the rules for `cwd` and clears every per-session field. */
	reset(cwd: string, sessionTrustedRoot: string | null = null): RulesLoadReport {
		const report = this.reloadRules(cwd, sessionTrustedRoot);
		this.fallback.reset();
		this.counts = { ...NO_VERDICTS };
		this.hostBudgetWarned = false;
		this.warned.clear();
		this.shellStates.clear();
		return report;
	}

	/** Records the warning `key` as shown; true when it had not been shown yet this session, so the caller shows it. */
	recordWarning(key: string): boolean {
		if (this.warned.has(key)) return false;
		this.warned.add(key);
		return true;
	}

	get verdictCounts(): Readonly<VerdictCounts> {
		return this.counts;
	}

	countVerdict(verdict: keyof VerdictCounts): void {
		this.counts[verdict]++;
	}

	/** Returns the `denyPaths` bases anchored at `session_start`. A tool call that arrives first anchors them to its
	 *  own cwd, once. */
	anchoredDenyPathBases(cwd: string): string[] {
		if (this.denyPathBases === null) this.denyPathBases = anchorDenyPaths(this.userRules.denyPaths, cwd);
		return this.denyPathBases;
	}

	/** Returns the session's wide redactor for model payloads and notifications over the `denyPaths` bases as they
	 *  stand now, so a redactor built after a `/verdict` edit covers the new entries (ADR-0002). */
	redactor(cwd: string): RedactorFn {
		return redactorFor(cwd, this.anchoredDenyPathBases(cwd));
	}
}
