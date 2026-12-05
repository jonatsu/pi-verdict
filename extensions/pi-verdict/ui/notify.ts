import type { ExtensionContext } from "@earendil-works/pi-coding-agent";

/** The mark every notification the gate shows the user starts with. */
export const NOTIFY_PREFIX = "🛡️";

export type NotifyLevel = "info" | "warning" | "error";

/** Shows one notification, starting with `NOTIFY_PREFIX`: the single path every `ui.notify` in the gate takes, so
 *  no message goes out unmarked. A subagent's `label` follows the prefix, so the user sees whose call it is. The
 *  caller passes the text without the prefix. */
export function notify(ui: Pick<ExtensionContext["ui"], "notify">, text: string, level: NotifyLevel, label?: string | null): void {
	ui.notify(`${NOTIFY_PREFIX} ${label ? `[${label}] ` : ""}${text}`, level);
}
