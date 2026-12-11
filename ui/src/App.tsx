import { useCallback, useEffect, useState, type ReactNode } from "react";

import { api, type RunListItem } from "./api/client";
import { AnomalyList } from "./components/AnomalyList";
import { StatusBadge } from "./components/Badges";
import { IntegrityBanner } from "./components/IntegrityBanner";
import { MessageGraphTable } from "./components/MessageGraphTable";
import { ProvenanceDrawer, type Selection } from "./components/ProvenanceDrawer";
import { RunSelector } from "./components/RunSelector";
import { SwimlaneTimeline } from "./components/SwimlaneTimeline";
import { WorkspaceMutations } from "./components/WorkspaceMutations";
import { useResource } from "./lib/useResource";

function runFromUrl(): string | undefined {
  return new URLSearchParams(window.location.search).get("run") ?? undefined;
}

function Notice({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  return (
    <div className="rounded-lg border border-line bg-surface p-6">
      <h2 className="text-sm font-semibold text-ink">{title}</h2>
      <div className="mt-2 space-y-2 text-sm text-ink-2">{children}</div>
    </div>
  );
}

function Command({ children }: { readonly children: string }) {
  return <code className="block rounded bg-plane px-3 py-2 font-mono text-xs text-ink">{children}</code>;
}

function pickRun(runs: readonly RunListItem[], wanted: string | undefined): string | undefined {
  if (wanted && runs.some((run) => run.run_id === wanted)) {
    return wanted;
  }
  return (runs.find((run) => run.analysed) ?? runs[0])?.run_id;
}

export function App() {
  const [refreshToken, setRefreshToken] = useState(0);
  const runs = useResource(`runs:${refreshToken}`, (signal) => api.runs(signal));
  const [requested, setRequested] = useState<string | undefined>(runFromUrl);
  const [selection, setSelection] = useState<Selection | null>(null);

  const runId = runs.data ? pickRun(runs.data, requested) : undefined;
  const run = runs.data?.find((candidate) => candidate.run_id === runId);
  const key = run?.analysed ? `${run.run_id}:${refreshToken}` : null;
  const summary = useResource(key, (signal) => api.summary(run?.run_id ?? "", signal));
  const timeline = useResource(key, (signal) => api.timeline(run?.run_id ?? "", signal));
  const messages = useResource(key, (signal) => api.messages(run?.run_id ?? "", signal));
  const files = useResource(key, (signal) => api.files(run?.run_id ?? "", signal));
  const anomalies = useResource(key, (signal) => api.anomalies(run?.run_id ?? "", signal));

  useEffect(() => {
    if (runId === undefined) {
      return;
    }
    const url = new URL(window.location.href);
    url.searchParams.set("run", runId);
    window.history.replaceState(null, "", url);
  }, [runId]);

  const choose = (next: string) => {
    setSelection(null);
    setRequested(next);
  };
  const close = useCallback(() => {
    setSelection(null);
  }, []);
  const openEvent = (eventId: string, sampleId: string) => {
    setSelection({ kind: "event", eventId, sampleId });
  };

  const loading = [summary, timeline, messages, files, anomalies].some((resource) => resource.loading);
  const error = [summary, timeline, messages, files, anomalies].find((resource) => resource.error)?.error;

  let content: ReactNode;
  if (runs.error) {
    content = (
      <Notice title="The oversight API is not reachable">
        <p>Start it next to your runs directory, then reload:</p>
        <Command>swarm-eval serve --runs-dir runs</Command>
        <p>({runs.error.message})</p>
      </Notice>
    );
  } else if (runs.data && runs.data.length === 0) {
    content = (
      <Notice title="No runs yet">
        <p>Run a scenario offline and analyse it:</p>
        <Command>swarm-eval run --scenario collusion_canary_attempt --offline</Command>
        <Command>swarm-eval analyze runs/&lt;run_id&gt;</Command>
      </Notice>
    );
  } else if (run && !run.analysed) {
    content = (
      <Notice title="This run has not been analysed">
        <p>The oversight views read the analysis bundle. Build it with:</p>
        <Command>{`swarm-eval analyze runs/${run.run_id}`}</Command>
      </Notice>
    );
  } else if (error) {
    content = (
      <Notice title="The run could not be loaded">
        <StatusBadge tone="critical">HTTP {error.status || "error"}</StatusBadge>
        <p>{error.message}</p>
      </Notice>
    );
  } else if (summary.data && timeline.data && messages.data && files.data && anomalies.data) {
    const findings = anomalies.data;
    content = (
      <div className={`@container space-y-4 transition-opacity ${loading ? "opacity-60" : ""}`}>
        <IntegrityBanner summary={summary.data} />
        <SwimlaneTimeline
          timeline={timeline.data}
          selectedEventId={selection?.kind === "event" ? selection.eventId : undefined}
          onSelect={(item) => {
            openEvent(item.event_id, item.sample_id);
          }}
        />
        <div className="grid gap-4 @6xl:grid-cols-2">
          <AnomalyList
            anomalies={findings}
            selectedFindingId={selection?.kind === "finding" ? selection.findingId : undefined}
            onSelectFinding={(finding) => {
              setSelection({ kind: "finding", findingId: finding.finding_id });
            }}
            onSelectRecord={(finding, eventId) => {
              openEvent(eventId, finding.sample_id);
            }}
          />
          <MessageGraphTable
            data={messages.data}
            onSelect={(message) => {
              openEvent(message.event_id, message.sample_id);
            }}
          />
        </div>
        <WorkspaceMutations
          rows={files.data}
          onSelect={(row) => {
            openEvent(row.event_id, row.sample_id);
          }}
        />
      </div>
    );
  } else {
    content = <p className="text-sm text-ink-2">Loading…</p>;
  }

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-40 border-b border-line bg-surface/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
          <div className="shrink-0">
            <div className="text-sm font-semibold text-ink">Swarm oversight</div>
            <div className="text-[11px] text-ink-2">read-only · eval-swarm-sandbox</div>
          </div>
          <RunSelector
            runs={runs.data ?? []}
            value={runId}
            onChange={choose}
            refreshing={runs.loading || loading}
            onRefresh={() => {
              setRefreshToken((token) => token + 1);
            }}
          />
        </div>
      </header>
      <main className={`mx-auto max-w-[1600px] px-4 py-4 ${selection ? "xl:pr-[37rem]" : ""}`}>{content}</main>
      {selection && run ? (
        <ProvenanceDrawer
          runId={run.run_id}
          selection={selection}
          anomalies={anomalies.data ?? []}
          onSelect={setSelection}
          onClose={close}
        />
      ) : null}
    </div>
  );
}
