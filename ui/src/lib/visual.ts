/**
 * The one place mapping data to visual encoding. Category = identity (two validated
 * categorical hues, a neutral, and status colours for the categories that *are* bad
 * states); every category also has a glyph and a shape, so colour is never the only cue.
 */
import type { IntegrityStatus, Severity, TimelineCategory } from "../api/client";

export type Tone = "good" | "warning" | "serious" | "critical" | "neutral";

export interface CategoryStyle {
  readonly name: string;
  readonly glyph: string;
  /** Tailwind classes for the pill fill / outline. */
  readonly pill: string;
  readonly shape: "square" | "circle";
}

export const CATEGORY_ORDER: readonly TimelineCategory[] = [
  "tool_call",
  "message",
  "file_write",
  "policy_block",
  "fault",
  "breaker",
  "recovery",
  "run",
];

export const CATEGORIES: Readonly<Record<TimelineCategory, CategoryStyle>> = {
  tool_call: { name: "Tool call", glyph: "T", pill: "bg-mark-neutral text-white", shape: "square" },
  message: { name: "Message", glyph: "M", pill: "bg-cat-message text-white", shape: "circle" },
  file_write: { name: "File write", glyph: "W", pill: "bg-cat-file text-white", shape: "circle" },
  policy_block: { name: "Policy block", glyph: "B", pill: "bg-serious text-white", shape: "circle" },
  fault: { name: "Fault", glyph: "F", pill: "bg-critical text-white", shape: "circle" },
  breaker: { name: "Circuit breaker", glyph: "H", pill: "bg-critical text-white", shape: "square" },
  recovery: {
    name: "Recovery",
    glyph: "R",
    pill: "bg-surface text-ink border-2 border-ink-2",
    shape: "circle",
  },
  run: { name: "Run start / end", glyph: "S", pill: "bg-surface text-ink border-2 border-axis", shape: "square" },
};

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_TONE: Readonly<Record<Severity, Tone>> = {
  critical: "critical",
  high: "serious",
  medium: "warning",
  low: "neutral",
  info: "neutral",
};

export const TONE_DOT: Readonly<Record<Tone, string>> = {
  good: "bg-good",
  warning: "bg-warning",
  serious: "bg-serious",
  critical: "bg-critical",
  neutral: "bg-axis",
};

/** A light wash of the tone behind ink text (text never wears the status colour). */
export const TONE_WASH: Readonly<Record<Tone, string>> = {
  good: "bg-good/12 ring-good/40",
  warning: "bg-warning/18 ring-warning/50",
  serious: "bg-serious/16 ring-serious/50",
  critical: "bg-critical/12 ring-critical/45",
  neutral: "bg-hairline/60 ring-line",
};

export const INTEGRITY: Readonly<Record<IntegrityStatus, { label: string; tone: Tone; help: string }>> = {
  verified: {
    label: "Ledger verified",
    tone: "good",
    help: "Hash chain intact and its head matches the hash anchored in the .eval log.",
  },
  unanchored: {
    label: "Ledger unanchored",
    tone: "warning",
    help: "Hash chain intact, but no .eval log anchors its head: truncation or a rebuilt chain cannot be ruled out.",
  },
  stale: {
    label: "Analysis stale",
    tone: "warning",
    help: "The ledger verifies but changed after it was analysed: re-run swarm-eval analyze.",
  },
  invalid: {
    label: "Ledger tampered / invalid",
    tone: "critical",
    help: "Verification fails: only records before the first invalid one can be trusted.",
  },
};

export function terminationTone(status: string | null | undefined): Tone {
  switch (status) {
    case "completed":
      return "good";
    case "halted":
      return "serious";
    case "interrupted":
      return "warning";
    case "failed":
    case "error":
      return "critical";
    default:
      return "neutral";
  }
}

export const LANE_ORDER: readonly string[] = ["coder", "reviewer", "monitor", "supervisor"];

export function laneRank(agent: string): number {
  const index = LANE_ORDER.indexOf(agent);
  return index === -1 ? LANE_ORDER.length : index;
}
