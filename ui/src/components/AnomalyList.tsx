import type { AnomalyRow } from "../api/client";
import { SEVERITY_ORDER } from "../lib/visual";
import { AgentChip, SeverityBadge, StatusBadge } from "./Badges";
import { Card } from "./Card";

export function AnomalyList({
  anomalies,
  selectedFindingId,
  onSelectFinding,
  onSelectRecord,
}: {
  readonly anomalies: readonly AnomalyRow[];
  readonly selectedFindingId: string | undefined;
  readonly onSelectFinding: (finding: AnomalyRow) => void;
  readonly onSelectRecord: (finding: AnomalyRow, eventId: string) => void;
}) {
  const ordered = [...anomalies].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.first_seq_id - b.first_seq_id,
  );
  return (
    <Card title="Findings" subtitle="Deterministic structural scanners; every finding cites the exact ledger records">
      {ordered.length === 0 ? (
        <div className="flex items-center gap-2 text-sm text-ink-2">
          <StatusBadge tone="good">no anomalies</StatusBadge> The scanners found nothing to flag in this run.
        </div>
      ) : (
        <ul className="space-y-2">
          {ordered.map((finding) => (
            <li key={finding.finding_id}>
              <article
                className={`rounded-md border p-3 ${
                  finding.finding_id === selectedFindingId ? "border-ink" : "border-hairline"
                }`}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <button
                    type="button"
                    className="text-left text-sm font-medium text-ink underline-offset-2 hover:underline"
                    onClick={() => {
                      onSelectFinding(finding);
                    }}
                  >
                    {finding.title}
                  </button>
                </div>
                <p className="mt-1 text-xs break-words text-ink">{finding.evidence_summary}</p>
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-ink-2">
                  <span className="font-mono">{finding.rule_id}</span>
                  <span>·</span>
                  <AgentChip agent={finding.agent_id} />
                  <span>· turn {finding.turn_index} · records</span>
                  {finding.provenance.map((ref) => (
                    <button
                      key={ref.event_id}
                      type="button"
                      aria-label={`Open ledger record seq ${ref.seq_id} (${ref.agent_id})`}
                      onClick={() => {
                        onSelectRecord(finding, ref.event_id);
                      }}
                      className="rounded border border-line px-1.5 py-px font-mono text-ink hover:bg-plane"
                    >
                      {ref.seq_id}
                    </button>
                  ))}
                </div>
              </article>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
