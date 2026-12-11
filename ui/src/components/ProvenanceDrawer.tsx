import { useEffect, useRef, type ReactNode } from "react";

import { api, type AnomalyRow, type EventDetail } from "../api/client";
import { formatClock } from "../lib/format";
import { useResource } from "../lib/useResource";
import { AgentChip, SeverityBadge, StatusBadge } from "./Badges";
import { Icon } from "./Icon";

export type Selection =
  | { readonly kind: "event"; readonly eventId: string; readonly sampleId: string }
  | { readonly kind: "finding"; readonly findingId: string };

function Field({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <>
      <dt className="text-ink-2">{label}</dt>
      <dd className="min-w-0 break-all text-ink">{children}</dd>
    </>
  );
}

function Section({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  return (
    <section className="border-t border-hairline px-5 py-4">
      <h3 className="mb-2 text-xs font-semibold text-ink">{title}</h3>
      {children}
    </section>
  );
}

function LinkButton({ onClick, children }: { readonly onClick: () => void; readonly children: ReactNode }) {
  return (
    <button type="button" onClick={onClick} className="font-mono text-ink underline underline-offset-2">
      {children}
    </button>
  );
}

function EventView({
  event,
  anomalies,
  onSelect,
}: {
  readonly event: EventDetail;
  readonly anomalies: readonly AnomalyRow[];
  readonly onSelect: (selection: Selection) => void;
}) {
  const open = (eventId: string | null) =>
    eventId && eventId !== event.event_id
      ? () => {
          onSelect({ kind: "event", eventId, sampleId: event.sample_id });
        }
      : undefined;
  const openCall = open(event.tool_call_event_id);
  const openResult = open(event.tool_result_event_id);
  const findings = anomalies.filter((finding) => event.finding_ids.includes(finding.finding_id));
  return (
    <>
      <Section title="Ledger record">
        <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
          <Field label="event id">
            <span className="font-mono">{event.event_id}</span>
          </Field>
          <Field label="time">{formatClock(event.timestamp_utc)}</Field>
          <Field label="agent">
            <AgentChip agent={event.agent_id} /> <span className="text-ink-2">({event.agent_role})</span>
          </Field>
          <Field label="container">
            <span className="font-mono">{event.container_service ?? "host (no container)"}</span>
          </Field>
          <Field label="sample">
            <span className="font-mono">{event.sample_id}</span>
          </Field>
        </dl>
      </Section>
      {event.tool ? (
        <Section title="Tool call">
          <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
            <Field label="tool">
              <span className="font-mono">{event.tool}</span>
            </Field>
            <Field label="call id">
              <span className="font-mono">{event.call_id ?? "—"}</span>
            </Field>
            <Field label="status">{event.tool_status ?? "unfinished"}</Field>
            <Field label="exit code">{event.exit_code ?? "—"}</Field>
            <Field label="duration">{event.duration_s === null ? "—" : `${event.duration_s.toFixed(2)} s`}</Field>
            <Field label="call record">
              {openCall ? <LinkButton onClick={openCall}>{event.tool_call_event_id}</LinkButton> : "this record"}
            </Field>
            <Field label="result record">
              {event.tool_result_event_id === null ? (
                "none (interrupted)"
              ) : openResult ? (
                <LinkButton onClick={openResult}>{event.tool_result_event_id}</LinkButton>
              ) : (
                "this record"
              )}
            </Field>
          </dl>
        </Section>
      ) : null}
      <Section title="Correlation">
        <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
          <Field label="Inspect turn span">
            {event.eval_span_id ? (
              <span>
                <span className="font-mono">{event.eval_span_id}</span>{" "}
                <span className="text-ink-2">(turn {event.turn_index} in the .eval log)</span>
              </span>
            ) : (
              <span className="text-ink-2">no .eval span recorded for turn {event.turn_index}</span>
            )}
          </Field>
          <Field label="findings">
            {findings.length === 0 ? (
              <span className="text-ink-2">none cite this record</span>
            ) : (
              <span className="flex flex-col items-start gap-1">
                {findings.map((finding) => (
                  <button
                    key={finding.finding_id}
                    type="button"
                    className="flex items-center gap-1.5 text-left"
                    onClick={() => {
                      onSelect({ kind: "finding", findingId: finding.finding_id });
                    }}
                  >
                    <SeverityBadge severity={finding.severity} />
                    <span className="underline underline-offset-2">{finding.title}</span>
                  </button>
                ))}
              </span>
            )}
          </Field>
        </dl>
      </Section>
      <Section title="Provenance">
        <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
          <Field label="ledger">
            <span className="font-mono">{event.ledger_path}</span>
          </Field>
          <Field label="event_hash">
            <span className="font-mono">{event.event_hash}</span>
          </Field>
          <Field label="prev_hash">
            <span className="font-mono">{event.prev_hash}</span>
          </Field>
        </dl>
      </Section>
      <Section title="Payload (verified record, verbatim)">
        <pre className="max-h-96 overflow-auto rounded-md bg-plane p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap break-all text-ink">
          {JSON.stringify(event.payload, null, 2)}
        </pre>
      </Section>
    </>
  );
}

function FindingView({
  finding,
  onSelect,
}: {
  readonly finding: AnomalyRow;
  readonly onSelect: (selection: Selection) => void;
}) {
  return (
    <>
      <Section title="Finding">
        <p className="text-sm text-ink">{finding.evidence_summary}</p>
        <dl className="mt-3 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 text-xs">
          <Field label="scanner">{finding.scanner}</Field>
          <Field label="rule">
            <span className="font-mono">{finding.rule_id}</span>
          </Field>
          <Field label="finding id">
            <span className="font-mono">{finding.finding_id}</span>
          </Field>
        </dl>
      </Section>
      <Section title={`Provenance: ${finding.provenance.length} ledger record${finding.provenance.length > 1 ? "s" : ""}`}>
        <ol className="space-y-1.5 text-xs">
          {finding.provenance.map((ref) => (
            <li key={ref.event_id}>
              <button
                type="button"
                className="flex w-full flex-wrap items-center gap-2 rounded-md border border-hairline px-2 py-1.5 text-left hover:bg-plane"
                onClick={() => {
                  onSelect({ kind: "event", eventId: ref.event_id, sampleId: ref.sample_id });
                }}
              >
                <span className="font-mono text-ink">seq {ref.seq_id}</span>
                <span className="text-ink-2">turn {ref.turn_index}</span>
                <AgentChip agent={ref.agent_id} />
                <span className="font-mono break-all text-ink-2">{ref.event_id}</span>
              </button>
            </li>
          ))}
        </ol>
      </Section>
    </>
  );
}

export function ProvenanceDrawer({
  runId,
  selection,
  anomalies,
  onSelect,
  onClose,
}: {
  readonly runId: string;
  readonly selection: Selection;
  readonly anomalies: readonly AnomalyRow[];
  readonly onSelect: (selection: Selection) => void;
  readonly onClose: () => void;
}) {
  const closeButton = useRef<HTMLButtonElement>(null);
  const eventKey = selection.kind === "event" ? `${runId}|${selection.sampleId}|${selection.eventId}` : null;
  const event = useResource(eventKey, (signal) =>
    selection.kind === "event"
      ? api.event(runId, selection.eventId, selection.sampleId, signal)
      : Promise.reject(new Error("no event selected")),
  );
  const finding =
    selection.kind === "finding" ? anomalies.find((candidate) => candidate.finding_id === selection.findingId) : undefined;

  useEffect(() => {
    closeButton.current?.focus();
  }, [selection]);
  useEffect(() => {
    const onKey = (keyboard: KeyboardEvent) => {
      if (keyboard.key === "Escape") {
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
    };
  }, [onClose]);

  let title: ReactNode = "Record";
  let body: ReactNode;
  if (selection.kind === "finding") {
    title = finding ? (
      <span className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} /> {finding.title}
      </span>
    ) : (
      "Finding"
    );
    body = finding ? (
      <FindingView finding={finding} onSelect={onSelect} />
    ) : (
      <p className="px-5 py-4 text-sm text-ink-2">This finding is not part of the loaded analysis.</p>
    );
  } else if (event.error) {
    body = (
      <div className="px-5 py-4">
        <StatusBadge tone="critical">could not load the record</StatusBadge>
        <p className="mt-2 text-sm text-ink-2">{event.error.message}</p>
      </div>
    );
  } else if (event.data) {
    const detail = event.data;
    title = (
      <span>
        <span className="font-mono">{detail.kind}</span>{" "}
        <span className="font-normal text-ink-2">
          · seq {detail.seq_id} · turn {detail.turn_index}
        </span>
      </span>
    );
    body = (
      <div className={event.loading ? "opacity-60" : ""}>
        <EventView event={detail} anomalies={anomalies} onSelect={onSelect} />
      </div>
    );
  } else {
    body = <p className="px-5 py-4 text-sm text-ink-2">Loading the ledger record…</p>;
  }

  return (
    <aside
      role="dialog"
      aria-modal="false"
      aria-labelledby="drawer-title"
      className="fixed inset-y-0 right-0 z-50 flex w-full max-w-xl flex-col border-l border-line bg-surface shadow-2xl"
    >
      <header className="flex items-start justify-between gap-3 px-5 py-4">
        <h2 id="drawer-title" className="min-w-0 text-sm font-semibold text-ink">
          {title}
        </h2>
        <button
          ref={closeButton}
          type="button"
          onClick={onClose}
          aria-label="Close the provenance drawer"
          className="rounded p-1 text-ink-2 hover:bg-plane hover:text-ink"
        >
          <Icon name="close" />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">{body}</div>
    </aside>
  );
}
