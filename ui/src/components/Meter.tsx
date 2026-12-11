import type { BudgetGauge } from "../api/client";
import { formatBytes, formatCount, formatSeconds, percent } from "../lib/format";
import type { Tone } from "../lib/visual";
import { Icon } from "./Icon";

function formatValue(value: number, unit: BudgetGauge["unit"]): string {
  switch (unit) {
    case "bytes":
      return formatBytes(value);
    case "seconds":
      return formatSeconds(value);
    case "turns":
    case "calls":
      return formatCount(value);
  }
}

function meterTone(share: number): Tone {
  if (share >= 90) {
    return "critical";
  }
  return share >= 75 ? "warning" : "neutral";
}

// Fill carries the state (accent -> warning -> critical); the track is a light step of
// the same hue, so the state reads across the whole bar.
const FILL: Readonly<Record<Tone, { fill: string; track: string }>> = {
  neutral: { fill: "bg-accent", track: "bg-accent/18" },
  warning: { fill: "bg-warning", track: "bg-warning/22" },
  critical: { fill: "bg-critical", track: "bg-critical/18" },
  good: { fill: "bg-good", track: "bg-good/18" },
  serious: { fill: "bg-serious", track: "bg-serious/20" },
};

export function Meter({ gauge }: { readonly gauge: BudgetGauge }) {
  const share = percent(gauge.used, gauge.limit);
  const tone = meterTone(share);
  const { fill, track } = FILL[tone];
  const shown = Math.min(share, 100);
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="truncate text-ink-2" title={gauge.label}>
          {gauge.label}
          {gauge.agent_id ? <span className="text-ink-2"> · {gauge.agent_id}</span> : null}
        </span>
        <span className="flex shrink-0 items-center gap-1 text-ink">
          {tone !== "neutral" ? <Icon name="alert" tone={tone} className="size-3.5" /> : null}
          {Math.round(share)}%
        </span>
      </div>
      <div
        role="meter"
        aria-label={gauge.label}
        aria-valuemin={0}
        aria-valuemax={gauge.limit}
        aria-valuenow={gauge.used}
        aria-valuetext={`${formatValue(gauge.used, gauge.unit)} of ${formatValue(gauge.limit, gauge.unit)}`}
        className={`mt-1 h-2 overflow-hidden rounded-full ${track}`}
      >
        <div className={`h-full rounded-full ${fill}`} style={{ width: `${shown}%` }} />
      </div>
      <div className="mt-1 text-[11px] text-ink-2">
        {formatValue(gauge.used, gauge.unit)} of {formatValue(gauge.limit, gauge.unit)}
      </div>
    </div>
  );
}
