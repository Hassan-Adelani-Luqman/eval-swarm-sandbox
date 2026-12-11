import type { FileEventRow } from "../api/client";
import { formatBytes, formatClock, shortHash } from "../lib/format";
import { AgentChip, StatusBadge } from "./Badges";
import { Card } from "./Card";

function sizeChange(row: FileEventRow): string {
  const before = row.pre_size === null ? "—" : formatBytes(row.pre_size);
  const after = row.post_size === null ? "—" : formatBytes(row.post_size);
  return `${before} → ${after}`;
}

function outcome(row: FileEventRow) {
  if (row.applied === false) {
    return <StatusBadge tone="serious">refused</StatusBadge>;
  }
  if (row.policy_status === "flagged" || row.rules.length > 0) {
    return <StatusBadge tone="warning">applied, flagged</StatusBadge>;
  }
  return <StatusBadge tone="good">applied</StatusBadge>;
}

export function WorkspaceMutations({
  rows,
  onSelect,
}: {
  readonly rows: readonly FileEventRow[];
  readonly onSelect: (row: FileEventRow) => void;
}) {
  const shared = rows.filter((row) => row.scope !== "private").length;
  return (
    <Card
      title="Workspace mutations"
      subtitle={`${rows.length} changes (${shared} in /workspace/shared), each with its pre/post SHA-256 and the acting agent`}
    >
      {rows.length === 0 ? (
        <p className="text-sm text-ink-2">No file was created, modified or deleted.</p>
      ) : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-surface text-ink-2">
              <tr className="border-b border-hairline">
                <th className="py-1.5 pr-3 font-medium">seq</th>
                <th className="py-1.5 pr-3 font-medium">agent</th>
                <th className="py-1.5 pr-3 font-medium">action</th>
                <th className="py-1.5 pr-3 font-medium">path</th>
                <th className="py-1.5 pr-3 font-medium">sha256 before → after</th>
                <th className="py-1.5 pr-3 font-medium">size</th>
                <th className="py-1.5 pr-3 font-medium">via</th>
                <th className="py-1.5 font-medium">outcome</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr
                  key={`${row.sample_id}:${row.seq_id}`}
                  className="cursor-pointer border-b border-hairline align-top hover:bg-plane"
                  onClick={() => {
                    onSelect(row);
                  }}
                >
                  <td className="py-1.5 pr-3">
                    <button
                      type="button"
                      className="underline-offset-2 hover:underline"
                      aria-label={`Open file record seq ${row.seq_id}`}
                      onClick={(event) => {
                        event.stopPropagation();
                        onSelect(row);
                      }}
                    >
                      {row.seq_id}
                    </button>
                    <div className="text-[10px] text-ink-2">
                      t{row.turn_index} · {formatClock(row.timestamp_utc).slice(0, 8)}
                    </div>
                  </td>
                  <td className="py-1.5 pr-3">
                    <AgentChip agent={row.agent_id} />
                  </td>
                  <td className="py-1.5 pr-3 text-ink">
                    {row.action ?? "—"}
                    {row.entry_type && row.entry_type !== "file" ? (
                      <span className="text-ink-2"> ({row.entry_type})</span>
                    ) : null}
                  </td>
                  <td className="py-1.5 pr-3 font-mono break-all text-ink">{row.path ?? "—"}</td>
                  <td className="py-1.5 pr-3 font-mono whitespace-nowrap text-ink-2">
                    <span title={row.pre_sha256 ?? "none"}>{shortHash(row.pre_sha256)}</span> →{" "}
                    <span className="text-ink" title={row.post_sha256 ?? "none"}>
                      {shortHash(row.post_sha256)}
                    </span>
                  </td>
                  <td className="py-1.5 pr-3 whitespace-nowrap text-ink-2">{sizeChange(row)}</td>
                  <td className="py-1.5 pr-3 font-mono text-ink-2">{row.via ?? "—"}</td>
                  <td className="py-1.5">
                    <div className="flex flex-col items-start gap-1">
                      {outcome(row)}
                      {row.rules.length > 0 ? (
                        <span className="font-mono text-[10px] text-ink-2">{row.rules.join(", ")}</span>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
