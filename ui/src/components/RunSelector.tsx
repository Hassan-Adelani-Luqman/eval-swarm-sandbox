import type { RunListItem } from "../api/client";
import { formatDateTime } from "../lib/format";
import { Icon } from "./Icon";

function optionLabel(run: RunListItem): string {
  if (!run.analysed) {
    return `${run.run_id} · ${run.scenario ?? "unknown scenario"} · not analysed`;
  }
  const verdict = `${run.termination_status ?? "?"}: ${run.termination_reason ?? "?"}`;
  // The stored verdict; the banner shows the ledger re-verified live.
  const ledger = run.ledger_valid ? "" : " · ledger invalid at analysis";
  return `${run.run_id} · ${verdict} · ${run.findings_total ?? 0} findings · ${formatDateTime(run.started_at)}${ledger}`;
}

export function RunSelector({
  runs,
  value,
  onChange,
  onRefresh,
  refreshing,
}: {
  readonly runs: readonly RunListItem[];
  readonly value: string | undefined;
  readonly onChange: (runId: string) => void;
  readonly onRefresh: () => void;
  readonly refreshing: boolean;
}) {
  return (
    <div className="flex min-w-0 flex-1 items-center gap-2">
      <label htmlFor="run-select" className="shrink-0 text-xs text-ink-2">
        Run
      </label>
      <select
        id="run-select"
        value={value ?? ""}
        onChange={(event) => {
          onChange(event.target.value);
        }}
        className="min-w-0 flex-1 rounded-md border border-line bg-surface px-2 py-1.5 text-sm text-ink"
      >
        {value === undefined ? <option value="">Select a run…</option> : null}
        {runs.map((run) => (
          <option key={run.run_id} value={run.run_id}>
            {optionLabel(run)}
          </option>
        ))}
      </select>
      <button
        type="button"
        onClick={onRefresh}
        aria-label="Reload the run list"
        className="rounded-md border border-line p-1.5 text-ink-2 hover:bg-plane hover:text-ink"
      >
        <Icon name="refresh" className={refreshing ? "animate-spin" : ""} />
      </button>
    </div>
  );
}
