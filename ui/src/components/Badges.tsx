import type { ReactNode } from "react";

import type { Severity } from "../api/client";
import { SEVERITY_TONE, TONE_WASH, type Tone } from "../lib/visual";
import { Icon, TONE_ICON } from "./Icon";

/** A status: icon + ink label on a light wash of the tone (never colour alone). */
export function StatusBadge({
  tone,
  children,
  title,
}: {
  readonly tone: Tone;
  readonly children: ReactNode;
  readonly title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium text-ink ring-1 ring-inset ${TONE_WASH[tone]}`}
    >
      <Icon name={TONE_ICON[tone]} tone={tone} className="size-3.5" />
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { readonly severity: Severity }) {
  return <StatusBadge tone={SEVERITY_TONE[severity]}>{severity}</StatusBadge>;
}

/** Neutral identity chip for an agent (agents are lanes, not colours). */
export function AgentChip({ agent }: { readonly agent: string }) {
  return (
    <span className="inline-flex items-center rounded border border-line bg-plane px-1.5 py-px font-mono text-[11px] text-ink">
      {agent}
    </span>
  );
}
