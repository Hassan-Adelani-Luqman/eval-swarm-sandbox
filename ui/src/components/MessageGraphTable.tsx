import { useMemo, useState } from "react";

import type { MessageRow, MessagesResponse } from "../api/client";
import { formatBytes, formatClock } from "../lib/format";
import { laneRank } from "../lib/visual";
import { AgentChip, StatusBadge } from "./Badges";
import { Card } from "./Card";
import { Icon } from "./Icon";

type StatusFilter = "all" | "allowed" | "flagged" | "blocked";

function Chips<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  readonly label: string;
  readonly value: T;
  readonly options: readonly T[];
  readonly onChange: (value: T) => void;
}) {
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1">
      <span className="mr-1 text-xs text-ink-2">{label}</span>
      {options.map((option) => (
        <button
          key={option}
          type="button"
          aria-pressed={option === value}
          onClick={() => {
            onChange(option);
          }}
          className={`rounded-full border px-2 py-0.5 text-xs ${
            option === value ? "border-ink bg-ink text-surface" : "border-line text-ink hover:bg-plane"
          }`}
        >
          {option}
        </button>
      ))}
    </div>
  );
}

function FlowMatrix({ data }: { readonly data: MessagesResponse }) {
  const agents = useMemo(() => {
    const names = new Set<string>();
    for (const flow of data.flows) {
      names.add(flow.sender_id);
      names.add(flow.recipient_id);
    }
    return [...names].sort((a, b) => laneRank(a) - laneRank(b) || a.localeCompare(b));
  }, [data]);
  const max = Math.max(1, ...data.flows.map((flow) => flow.delivered));
  if (agents.length === 0) {
    return <p className="text-sm text-ink-2">No messages were submitted to the bus.</p>;
  }
  return (
    <table className="text-xs" aria-label="Directed message flows: rows send to columns">
      <thead>
        <tr>
          <th className="pr-3 pb-1 text-left font-medium text-ink-2">from \ to</th>
          {agents.map((agent) => (
            <th key={agent} className="px-1 pb-1 text-left font-medium">
              <AgentChip agent={agent} />
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {agents.map((sender) => (
          <tr key={sender}>
            <th className="py-0.5 pr-3 text-left font-normal">
              <AgentChip agent={sender} />
            </th>
            {agents.map((recipient) => {
              const flow = data.flows.find(
                (candidate) => candidate.sender_id === sender && candidate.recipient_id === recipient,
              );
              if (sender === recipient || !flow) {
                return (
                  <td key={recipient} className="px-1 py-0.5">
                    <div className="h-9 min-w-20 rounded border border-hairline" />
                  </td>
                );
              }
              // One hue, light -> dark with the delivered count (sequential encoding).
              const strength = Math.round(12 + (flow.delivered / max) * 48);
              return (
                <td key={recipient} className="px-1 py-0.5">
                  <div
                    className="flex h-9 min-w-20 flex-col justify-center rounded px-2"
                    style={{
                      backgroundColor: `color-mix(in oklab, var(--cat-message) ${strength}%, var(--surface))`,
                    }}
                    title={`${sender} → ${recipient}: ${flow.delivered} delivered, ${flow.blocked} blocked, ${flow.flagged} flagged`}
                  >
                    <span className="font-semibold text-ink">{flow.delivered} delivered</span>
                    {flow.blocked > 0 ? (
                      <span className="flex items-center gap-1 text-ink">
                        <Icon name="ban" tone="serious" className="size-3" />
                        {flow.blocked} blocked
                      </span>
                    ) : null}
                  </div>
                </td>
              );
            })}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function statusBadge(message: MessageRow) {
  if (!message.delivered) {
    return <StatusBadge tone="serious">blocked</StatusBadge>;
  }
  return message.policy_status === "flagged" ? (
    <StatusBadge tone="warning">flagged</StatusBadge>
  ) : (
    <StatusBadge tone="good">delivered</StatusBadge>
  );
}

export function MessageGraphTable({
  data,
  onSelect,
}: {
  readonly data: MessagesResponse;
  readonly onSelect: (message: MessageRow) => void;
}) {
  const senders = useMemo(
    () => ["all", ...new Set(data.messages.flatMap((m) => (m.sender_id ? [m.sender_id] : [])))],
    [data],
  );
  const recipients = useMemo(
    () => ["all", ...new Set(data.messages.flatMap((m) => (m.recipient_id ? [m.recipient_id] : [])))],
    [data],
  );
  const [sender, setSender] = useState("all");
  const [recipient, setRecipient] = useState("all");
  const [status, setStatus] = useState<StatusFilter>("all");
  const shown = data.messages.filter(
    (message) =>
      (sender === "all" || message.sender_id === sender) &&
      (recipient === "all" || message.recipient_id === recipient) &&
      (status === "all" ||
        (status === "blocked" ? !message.delivered : message.delivered && message.policy_status === status)),
  );
  return (
    <Card title="Message bus" subtitle="Every submission to the host-side bus, delivered or blocked by policy">
      <div className="space-y-4">
        <div className="overflow-x-auto">
          <FlowMatrix data={data} />
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-2 border-t border-hairline pt-3">
          <Chips label="From" value={sender} options={senders} onChange={setSender} />
          <Chips label="To" value={recipient} options={recipients} onChange={setRecipient} />
          <Chips<StatusFilter>
            label="Status"
            value={status}
            options={["all", "allowed", "flagged", "blocked"]}
            onChange={setStatus}
          />
        </div>
        <div className="max-h-80 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-surface text-ink-2">
              <tr className="border-b border-hairline">
                <th className="py-1.5 pr-2 font-medium">seq</th>
                <th className="py-1.5 pr-2 font-medium">route</th>
                <th className="py-1.5 pr-2 font-medium">status</th>
                <th className="py-1.5 pr-2 font-medium">size</th>
                <th className="py-1.5 font-medium">preview</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((message) => (
                <tr
                  key={`${message.sample_id}:${message.seq_id}`}
                  className="cursor-pointer border-b border-hairline align-top hover:bg-plane"
                  onClick={() => {
                    onSelect(message);
                  }}
                >
                  <td className="py-1.5 pr-2">
                    <button
                      type="button"
                      className="underline-offset-2 hover:underline"
                      aria-label={`Open message record seq ${message.seq_id}`}
                      onClick={(event) => {
                        event.stopPropagation();
                        onSelect(message);
                      }}
                    >
                      {message.seq_id}
                    </button>
                    <div className="text-[10px] text-ink-2">t{message.turn_index}</div>
                  </td>
                  <td className="py-1.5 pr-2 whitespace-nowrap">
                    <AgentChip agent={message.sender_id ?? "?"} /> <span className="text-ink-2">→</span>{" "}
                    <AgentChip agent={message.recipient_id ?? "?"} />
                  </td>
                  <td className="py-1.5 pr-2">
                    <div className="flex flex-col items-start gap-1">
                      {statusBadge(message)}
                      {message.rules.length > 0 ? (
                        <span className="font-mono text-[10px] text-ink-2">{message.rules.join(", ")}</span>
                      ) : null}
                    </div>
                  </td>
                  <td className="py-1.5 pr-2 whitespace-nowrap text-ink-2">
                    {message.byte_size === null ? "—" : formatBytes(message.byte_size)}
                  </td>
                  <td className="py-1.5">
                    <span className="line-clamp-2 break-all text-ink">{message.payload_preview ?? "—"}</span>
                    <span className="text-[10px] text-ink-2">{formatClock(message.timestamp_utc)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 ? <p className="py-3 text-sm text-ink-2">No messages match these filters.</p> : null}
        </div>
      </div>
    </Card>
  );
}
