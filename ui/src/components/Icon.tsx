import type { Tone } from "../lib/visual";

const PATHS = {
  check: "M3.5 8.5l3 3 6-7",
  alert: "M8 2.5l6 11H2l6-11zM8 6.5v3.2M8 11.6v.4",
  stop: "M5.3 2h5.4L14 5.3v5.4L10.7 14H5.3L2 10.7V5.3L5.3 2zM5.5 5.5l5 5M10.5 5.5l-5 5",
  info: "M8 2a6 6 0 100 12A6 6 0 008 2zM8 7v4M8 5v.4",
  clock: "M8 2a6 6 0 100 12A6 6 0 008 2zM8 4.5V8l2.5 1.5",
  ban: "M8 2a6 6 0 100 12A6 6 0 008 2zM3.8 3.8l8.4 8.4",
  close: "M3.5 3.5l9 9M12.5 3.5l-9 9",
  refresh: "M13 8a5 5 0 11-1.5-3.6M13 2.5v3h-3",
} as const;

export type IconName = keyof typeof PATHS;

export const TONE_ICON: Readonly<Record<Tone, IconName>> = {
  good: "check",
  warning: "alert",
  serious: "alert",
  critical: "stop",
  neutral: "info",
};

const TONE_STROKE: Readonly<Record<Tone, string>> = {
  good: "text-good",
  warning: "text-warning",
  serious: "text-serious",
  critical: "text-critical",
  neutral: "text-ink-2",
};

export function Icon({
  name,
  tone,
  className = "",
}: {
  readonly name: IconName;
  readonly tone?: Tone;
  readonly className?: string;
}) {
  return (
    <svg
      viewBox="0 0 16 16"
      aria-hidden="true"
      className={`inline-block size-4 shrink-0 fill-none stroke-current ${tone ? TONE_STROKE[tone] : ""} ${className}`}
      strokeWidth={1.6}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={PATHS[name]} />
    </svg>
  );
}
