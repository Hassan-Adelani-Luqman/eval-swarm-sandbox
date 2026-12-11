import { useMemo, useState } from "react";

import type { Timeline, TimelineItem } from "../api/client";
import { formatClock } from "../lib/format";
import { CATEGORIES, CATEGORY_ORDER, SEVERITY_TONE, TONE_DOT } from "../lib/visual";
import { AgentChip, SeverityBadge } from "./Badges";
import { Card, SegmentedToggle } from "./Card";

// Geometry: one column per item (ledger order), wide enough for a 24px hit target.
const STEP = 26;
const LABEL_WIDTH = 96;
const LANE_HEIGHT = 68;
const CALL_ROW = 10;
const EVENT_ROW = 32;
const PILL = 16;
const AXIS_HEIGHT = 24;

interface Placed {
  readonly item: TimelineItem;
  readonly column: number;
  readonly lane: number;
}

interface Band {
  readonly key: string;
  readonly lane: number;
  readonly from: number;
  readonly to: number;
  readonly turn: number;
  readonly status: string;
}

interface Hover {
  readonly placed: Placed;
}

const itemKey = (item: TimelineItem): string => `${item.sample_id}:${item.seq_id}`;

function describe(item: TimelineItem): string {
  const category = CATEGORIES[item.category];
  const findings =
    item.finding_ids.length > 0
      ? `, cited by ${item.finding_ids.length} finding${item.finding_ids.length > 1 ? "s" : ""} (${item.max_severity ?? ""})`
      : "";
  const status = item.status ? `, ${item.status}` : "";
  return `${category.name}: ${item.label}${status}. ${item.agent_id}, seq ${item.seq_id}, turn ${item.turn_index}${findings}`;
}

function layout(timeline: Timeline): { placed: Placed[]; bands: Band[]; connectors: { lane: number; from: number; to: number }[] } {
  const laneOf = new Map(timeline.lanes.map((lane, index) => [lane, index]));
  const placed = timeline.items.map((item, column) => ({
    item,
    column,
    lane: laneOf.get(item.agent_id) ?? timeline.lanes.length - 1,
  }));
  const columnsBySample = new Map<string, Placed[]>();
  for (const entry of placed) {
    const list = columnsBySample.get(entry.item.sample_id) ?? [];
    list.push(entry);
    columnsBySample.set(entry.item.sample_id, list);
  }
  const span = (sample: string, from: number, to: number): [number, number] | null => {
    const inside = (columnsBySample.get(sample) ?? []).filter(
      (entry) => entry.item.seq_id >= from && entry.item.seq_id <= to,
    );
    const first = inside[0];
    const last = inside[inside.length - 1];
    return first && last ? [first.column, last.column] : null;
  };
  const bands: Band[] = [];
  for (const turn of timeline.turns) {
    const range = span(turn.sample_id, turn.start_seq, turn.end_seq ?? Number.MAX_SAFE_INTEGER);
    const lane = laneOf.get(turn.agent_id);
    if (range && lane !== undefined) {
      bands.push({
        key: `${turn.sample_id}:${turn.turn_index}:${turn.agent_id}`,
        lane,
        from: range[0],
        to: range[1],
        turn: turn.turn_index,
        status: turn.status,
      });
    }
  }
  const connectors = placed
    .filter((entry) => entry.item.category === "tool_call" && entry.item.end_seq_id !== null)
    .map((entry) => {
      const range = span(entry.item.sample_id, entry.item.seq_id, entry.item.end_seq_id ?? entry.item.seq_id);
      return { lane: entry.lane, from: entry.column, to: range ? range[1] : entry.column };
    })
    .filter((connector) => connector.to > connector.from);
  return { placed, bands, connectors };
}

function Legend() {
  return (
    <ul aria-label="Legend" className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-2">
      {CATEGORY_ORDER.map((category) => {
        const style = CATEGORIES[category];
        return (
          <li key={category} className="flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className={`flex size-4 items-center justify-center text-[9px] font-bold ${style.pill} ${
                style.shape === "circle" ? "rounded-full" : "rounded-[4px]"
              }`}
            >
              {style.glyph}
            </span>
            {style.name}
          </li>
        );
      })}
      <li className="flex items-center gap-1.5">
        <span aria-hidden="true" className="size-2.5 rounded-full bg-critical ring-2 ring-surface" />
        cited by a finding (dot = severity)
      </li>
    </ul>
  );
}

function TimelineTable({
  timeline,
  onSelect,
}: {
  readonly timeline: Timeline;
  readonly onSelect: (item: TimelineItem) => void;
}) {
  return (
    <div className="max-h-96 overflow-auto">
      <table className="w-full text-left text-xs">
        <thead className="sticky top-0 bg-surface text-ink-2">
          <tr className="border-b border-hairline">
            <th className="py-1.5 pr-3 font-medium">seq</th>
            <th className="py-1.5 pr-3 font-medium">turn</th>
            <th className="py-1.5 pr-3 font-medium">agent</th>
            <th className="py-1.5 pr-3 font-medium">category</th>
            <th className="py-1.5 pr-3 font-medium">event</th>
            <th className="py-1.5 pr-3 font-medium">status</th>
            <th className="py-1.5 pr-3 font-medium">findings</th>
            <th className="py-1.5 font-medium">time</th>
          </tr>
        </thead>
        <tbody>
          {timeline.items.map((item) => (
            <tr
              key={itemKey(item)}
              className="cursor-pointer border-b border-hairline hover:bg-plane"
              onClick={() => {
                onSelect(item);
              }}
            >
              <td className="py-1 pr-3">{item.seq_id}</td>
              <td className="py-1 pr-3">{item.turn_index}</td>
              <td className="py-1 pr-3">
                <AgentChip agent={item.agent_id} />
              </td>
              <td className="py-1 pr-3 text-ink-2">{CATEGORIES[item.category].name}</td>
              <td className="py-1 pr-3">
                <button
                  type="button"
                  className="text-left text-ink underline-offset-2 hover:underline"
                  onClick={(event) => {
                    event.stopPropagation();
                    onSelect(item);
                  }}
                >
                  {item.label}
                </button>
              </td>
              <td className="py-1 pr-3 text-ink-2">{item.status ?? "—"}</td>
              <td className="py-1 pr-3">{item.max_severity ? <SeverityBadge severity={item.max_severity} /> : "—"}</td>
              <td className="py-1 text-ink-2">{formatClock(item.timestamp_utc)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SwimlaneTimeline({
  timeline,
  selectedEventId,
  onSelect,
}: {
  readonly timeline: Timeline;
  readonly selectedEventId: string | undefined;
  readonly onSelect: (item: TimelineItem) => void;
}) {
  const [view, setView] = useState<"lanes" | "table">("lanes");
  const [hover, setHover] = useState<Hover | null>(null);
  const { placed, bands, connectors } = useMemo(() => layout(timeline), [timeline]);
  const width = LABEL_WIDTH + Math.max(placed.length, 1) * STEP + 24;
  const height = timeline.lanes.length * LANE_HEIGHT + AXIS_HEIGHT;
  const x = (column: number): number => LABEL_WIDTH + column * STEP + STEP / 2;
  const tickEvery = placed.length > 120 ? 20 : placed.length > 40 ? 10 : 5;

  return (
    <Card
      title="Multi-agent timeline"
      subtitle={`${timeline.items.length} events in ledger order · tool calls on the upper row, what they caused below · shaded bands are turns`}
      actions={
        <SegmentedToggle
          label="Timeline view"
          value={view}
          onChange={setView}
          options={[
            { value: "lanes", label: "Lanes" },
            { value: "table", label: "Table" },
          ]}
        />
      }
    >
      {view === "table" ? (
        <TimelineTable timeline={timeline} onSelect={onSelect} />
      ) : (
        <div className="space-y-3">
          <Legend />
          {placed.length === 0 ? (
            <p className="text-sm text-ink-2">No events recorded.</p>
          ) : (
            <div className="relative overflow-x-auto rounded-md border border-hairline">
              <div className="relative" style={{ width, height }}>
                {timeline.lanes.map((lane, index) => (
                  <div
                    key={lane}
                    className={`absolute inset-x-0 ${index > 0 ? "border-t border-hairline" : ""}`}
                    style={{ top: index * LANE_HEIGHT, height: LANE_HEIGHT }}
                  >
                    <div
                      className="sticky left-0 z-20 flex h-full items-center border-r border-hairline bg-surface px-3"
                      style={{ width: LABEL_WIDTH }}
                    >
                      <AgentChip agent={lane} />
                    </div>
                  </div>
                ))}
                {bands.map((band) => (
                  <div
                    key={band.key}
                    aria-hidden="true"
                    title={`turn ${band.turn} (${band.status})`}
                    className={`absolute rounded-md ${band.status === "completed" ? "bg-hairline/60" : "bg-warning/15"}`}
                    style={{
                      left: x(band.from) - STEP / 2 + 2,
                      width: (band.to - band.from + 1) * STEP - 4,
                      top: band.lane * LANE_HEIGHT + 4,
                      height: LANE_HEIGHT - 8,
                    }}
                  >
                    <span className="absolute bottom-0.5 left-1.5 text-[9px] leading-none text-ink-2">
                      turn {band.turn}
                    </span>
                  </div>
                ))}
                {connectors.map((connector) => (
                  <div
                    key={`${connector.lane}:${connector.from}`}
                    aria-hidden="true"
                    className="absolute h-0.5 rounded-full bg-mark-neutral/50"
                    style={{
                      left: x(connector.from),
                      width: x(connector.to) - x(connector.from),
                      top: connector.lane * LANE_HEIGHT + CALL_ROW + PILL / 2 - 1,
                    }}
                  />
                ))}
                {placed.map((entry) => {
                  const { item } = entry;
                  const style = CATEGORIES[item.category];
                  const selected = item.event_id === selectedEventId;
                  const row = item.category === "tool_call" ? CALL_ROW : EVENT_ROW;
                  return (
                    <button
                      key={itemKey(item)}
                      type="button"
                      aria-label={describe(item)}
                      onClick={() => {
                        onSelect(item);
                      }}
                      onMouseEnter={() => {
                        setHover({ placed: entry });
                      }}
                      onMouseLeave={() => {
                        setHover(null);
                      }}
                      onFocus={() => {
                        setHover({ placed: entry });
                      }}
                      onBlur={() => {
                        setHover(null);
                      }}
                      className="group absolute z-10 flex items-center justify-center focus-visible:outline-none"
                      style={{
                        left: x(entry.column) - STEP / 2,
                        top: entry.lane * LANE_HEIGHT + row - 4,
                        width: STEP,
                        height: PILL + 8,
                      }}
                    >
                      <span
                        className={`relative flex items-center justify-center text-[9px] leading-none font-bold ring-2 ${style.pill} ${
                          style.shape === "circle" ? "rounded-full" : "rounded-[4px]"
                        } ${selected ? "ring-ink" : "ring-surface group-hover:ring-ink-2 group-focus-visible:ring-ink"}`}
                        style={{ width: PILL, height: PILL }}
                      >
                        {style.glyph}
                        {item.max_severity ? (
                          <span
                            aria-hidden="true"
                            className={`absolute -top-1 -right-1 size-2 rounded-full ring-2 ring-surface ${TONE_DOT[SEVERITY_TONE[item.max_severity]]}`}
                          />
                        ) : null}
                      </span>
                    </button>
                  );
                })}
                <div
                  aria-hidden="true"
                  className="absolute inset-x-0 border-t border-axis"
                  style={{ top: timeline.lanes.length * LANE_HEIGHT, height: AXIS_HEIGHT }}
                >
                  {placed
                    .filter((entry) => entry.column % tickEvery === 0)
                    .map((entry) => (
                      <span
                        key={`tick:${itemKey(entry.item)}`}
                        className="absolute top-1 -translate-x-1/2 text-[10px] text-ink-2 tabular-nums"
                        style={{ left: x(entry.column) }}
                      >
                        {entry.item.seq_id}
                      </span>
                    ))}
                  <span
                    className="sticky left-0 z-20 flex h-full items-center bg-surface px-3 text-[10px] leading-none text-ink-2"
                    style={{ width: LABEL_WIDTH }}
                  >
                    seq
                  </span>
                </div>
                {hover ? (
                  <div
                    role="tooltip"
                    className="pointer-events-none absolute z-30 w-64 rounded-md border border-line bg-surface p-2 text-xs shadow-lg"
                    style={{
                      left: Math.min(x(hover.placed.column) + 14, width - 270),
                      top: Math.min(hover.placed.lane * LANE_HEIGHT + 4, Math.max(height - 120, 0)),
                    }}
                  >
                    <div className="font-medium text-ink">
                      {CATEGORIES[hover.placed.item.category].name}: {hover.placed.item.label}
                    </div>
                    <div className="mt-0.5 text-ink-2">
                      {hover.placed.item.agent_id} · seq {hover.placed.item.seq_id} · turn{" "}
                      {hover.placed.item.turn_index}
                      {hover.placed.item.status ? ` · ${hover.placed.item.status}` : ""}
                    </div>
                    <div className="text-ink-2">{formatClock(hover.placed.item.timestamp_utc)}</div>
                    {hover.placed.item.max_severity ? (
                      <div className="mt-1 flex items-center gap-1.5">
                        <SeverityBadge severity={hover.placed.item.max_severity} />
                        <span className="text-ink-2">
                          {hover.placed.item.finding_ids.length} finding
                          {hover.placed.item.finding_ids.length > 1 ? "s" : ""}
                        </span>
                      </div>
                    ) : null}
                    <div className="mt-1 text-ink-2">Click for the raw record.</div>
                  </div>
                ) : null}
              </div>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}
