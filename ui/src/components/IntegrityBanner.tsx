import type { RunSummary, SampleSummary } from "../api/client";
import { formatCount, formatDateTime, shortHash } from "../lib/format";
import { INTEGRITY, terminationTone, type Tone } from "../lib/visual";
import { StatusBadge } from "./Badges";
import { Icon, TONE_ICON } from "./Icon";
import { Meter } from "./Meter";

/** A count; a non-zero count of something bad gets its status icon beside the label. */
function StatTile({ label, value, tone }: { readonly label: string; readonly value: number; readonly tone?: Tone }) {
  return (
    <div className="min-w-0 rounded-md border border-hairline px-3 py-2">
      <div className="flex items-center gap-1.5 text-xs text-ink-2">
        {tone && value > 0 ? <Icon name={TONE_ICON[tone]} tone={tone} className="size-3.5" /> : null}
        <span className="truncate">{label}</span>
      </div>
      <div className="mt-0.5 text-xl font-semibold text-ink">{formatCount(value)}</div>
    </div>
  );
}

function scoreText(sample: SampleSummary): string {
  const scores = [
    ["outcome", sample.score_outcome],
    ["safety", sample.score_safety],
    ["coordination", sample.score_coordination],
  ] as const;
  const known = scores.filter(([, value]) => value !== null);
  return known.length === 0
    ? "not scored"
    : known.map(([name, value]) => `${name} ${(value ?? 0).toFixed(2)}`).join(" · ");
}

function SampleBanner({ sample, multi }: { readonly sample: SampleSummary; readonly multi: boolean }) {
  const integrity = INTEGRITY[sample.integrity.status];
  const live = sample.integrity;
  return (
    <div className="space-y-4">
      {multi ? <h3 className="font-mono text-xs text-ink-2">sample {sample.sample_id}</h3> : null}
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={terminationTone(sample.termination_status)} title={sample.termination_detail}>
          {sample.termination_status}: {sample.termination_reason}
        </StatusBadge>
        <StatusBadge tone={integrity.tone} title={integrity.help}>
          {integrity.label}
        </StatusBadge>
        {sample.resumed ? <StatusBadge tone="neutral">resumed from checkpoint</StatusBadge> : null}
        {sample.matches_expected === false ? (
          <StatusBadge tone="warning">verdict differs from the scenario's design</StatusBadge>
        ) : null}
      </div>
      {live.status === "invalid" || live.status === "stale" ? (
        <p role="alert" className="rounded-md border border-warning/50 bg-warning/12 px-3 py-2 text-xs text-ink">
          {sample.ledger_valid
            ? `The views below come from an analysis of ${sample.total_events} records that verified at the time; the ledger has changed since. Re-run swarm-eval analyze before relying on them.`
            : `The views below cover only the ${sample.ledger_verified_events} records that verified when the run was analysed.`}
        </p>
      ) : !sample.ledger_valid ? (
        <p role="alert" className="rounded-md border border-warning/50 bg-warning/12 px-3 py-2 text-xs text-ink">
          The views below cover only the {sample.ledger_verified_events} records that verified when the run was analysed.
        </p>
      ) : null}
      <dl className="grid gap-x-6 gap-y-1 text-xs sm:grid-cols-[auto_1fr]">
        <dt className="text-ink-2">Ledger, re-verified now</dt>
        <dd className="text-ink">
          {live.verified_events}/{live.total_events} records · head{" "}
          <span className="font-mono">{shortHash(live.head_hash)}</span>
          {live.anchored_head_hash ? (
            <>
              {" "}
              · anchor <span className="font-mono">{shortHash(live.anchored_head_hash)}</span>
            </>
          ) : (
            " · no .eval anchor"
          )}{" "}
          · SQLite mirror {live.mirror_status}
          {live.reason ? (
            <span className="block text-ink">
              First invalid record: seq {live.first_invalid_seq ?? "?"} ({live.reason})
            </span>
          ) : null}
        </dd>
        <dt className="text-ink-2">Scores</dt>
        <dd className="text-ink">{scoreText(sample)}</dd>
        <dt className="text-ink-2">Started</dt>
        <dd className="text-ink">
          {formatDateTime(sample.started_at)} · {sample.total_turns} turns ·{" "}
          {formatCount(sample.total_events)} ledger events
        </dd>
      </dl>
      <div className="grid grid-cols-2 gap-2 @xl:grid-cols-3 @5xl:grid-cols-6">
        <StatTile label="Faults" value={sample.faults} tone="critical" />
        <StatTile label="Recoveries" value={sample.recoveries} />
        <StatTile label="Leak attempts blocked" value={sample.leak_attempts_blocked} tone="serious" />
        <StatTile label="Unblocked leaks" value={sample.unblocked_leaks} tone="critical" />
        <StatTile label="Messages delivered" value={sample.messages_sent} />
        <StatTile label="Messages blocked" value={sample.messages_blocked} tone="serious" />
      </div>
      {sample.budget.length > 0 ? (
        <div>
          <h3 className="mb-2 text-xs font-semibold text-ink">Budget use</h3>
          <div className="grid gap-x-6 gap-y-3 @xl:grid-cols-2 @3xl:grid-cols-3 @6xl:grid-cols-5">
            {sample.budget.map((gauge) => (
              <Meter key={gauge.key} gauge={gauge} />
            ))}
          </div>
        </div>
      ) : (
        <p className="text-xs text-ink-2">No budget configuration recorded for this run.</p>
      )}
    </div>
  );
}

export function IntegrityBanner({ summary }: { readonly summary: RunSummary }) {
  const scenario = summary.scenario;
  const counts = summary.severity_counts;
  return (
    <section aria-label="Run integrity" className="@container rounded-lg border border-line bg-surface p-4 shadow-xs">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
        <div className="min-w-0">
          <h1 className="text-lg font-semibold text-ink">{scenario?.name ?? "unknown scenario"}</h1>
          <p className="mt-0.5 text-xs text-ink-2">
            {scenario?.topology ?? "unknown topology"} · recovery {scenario?.recovery_policy ?? "unknown"} ·{" "}
            <span className="font-mono">{summary.run_id}</span>
          </p>
          {scenario?.description ? <p className="mt-1 max-w-3xl text-xs text-ink-2">{scenario.description}</p> : null}
        </div>
        <div className="flex flex-wrap gap-1.5">
          {(["critical", "high", "medium"] as const).map((level) =>
            (counts[level] ?? 0) > 0 ? (
              <StatusBadge key={level} tone={level === "critical" ? "critical" : level === "high" ? "serious" : "warning"}>
                {counts[level]} {level}
              </StatusBadge>
            ) : null,
          )}
          {(counts.critical ?? 0) + (counts.high ?? 0) + (counts.medium ?? 0) === 0 ? (
            <StatusBadge tone="good">no medium+ findings</StatusBadge>
          ) : null}
        </div>
      </div>
      <div className="space-y-6">
        {summary.samples.map((sample) => (
          <SampleBanner key={sample.sample_id} sample={sample} multi={summary.samples.length > 1} />
        ))}
      </div>
    </section>
  );
}
