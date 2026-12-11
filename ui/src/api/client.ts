/**
 * Typed client for the read-only oversight API. Every response type is derived from the
 * generated OpenAPI types (`schema.d.ts`), so a backend schema change that the UI does
 * not follow fails `npm run typecheck`.
 */
import type { components, paths } from "./schema";

type Schemas = components["schemas"];
type Ok<P extends keyof paths> = paths[P]["get"] extends {
  readonly responses: { readonly 200: { readonly content: { readonly "application/json": infer T } } };
}
  ? T
  : never;

export type RunListItem = Schemas["RunListItem"];
export type RunSummary = Schemas["RunSummary"];
export type SampleSummary = Schemas["SampleSummary"];
export type BudgetGauge = Schemas["BudgetGauge"];
export type IntegrityStatus = Schemas["IntegrityStatus"];
export type Timeline = Schemas["Timeline"];
export type TimelineItem = Schemas["TimelineItem"];
export type TimelineCategory = Schemas["TimelineCategory"];
export type TurnSpan = Schemas["TurnSpan"];
export type MessagesResponse = Schemas["MessagesResponse"];
export type MessageRow = Schemas["MessageRow"];
export type FileEventRow = Schemas["FileEventRow"];
export type AnomalyRow = Schemas["AnomalyRow"];
export type EventDetail = Schemas["EventDetail"];
export type Severity = AnomalyRow["severity"];

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function getJson<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await fetch(path, { signal, headers: { Accept: "application/json" } });
  if (!response.ok) {
    let detail = response.statusText || `HTTP ${response.status}`;
    try {
      const body: unknown = await response.json();
      if (typeof body === "object" && body !== null && "detail" in body) {
        const value = (body as { detail: unknown }).detail;
        if (typeof value === "string") {
          detail = value;
        }
      }
    } catch {
      // Not JSON: keep the status text.
    }
    throw new ApiError(response.status, detail);
  }
  return (await response.json()) as T;
}

const runPath = (runId: string): string => `/api/runs/${encodeURIComponent(runId)}`;

export const api = {
  runs: (signal: AbortSignal) => getJson<Ok<"/api/runs">>("/api/runs", signal),
  summary: (runId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/summary">>(`${runPath(runId)}/summary`, signal),
  timeline: (runId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/timeline">>(`${runPath(runId)}/timeline`, signal),
  messages: (runId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/messages">>(`${runPath(runId)}/messages`, signal),
  files: (runId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/files">>(`${runPath(runId)}/files`, signal),
  anomalies: (runId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/anomalies">>(`${runPath(runId)}/anomalies`, signal),
  event: (runId: string, eventId: string, sampleId: string, signal: AbortSignal) =>
    getJson<Ok<"/api/runs/{run_id}/events/{event_id}">>(
      `${runPath(runId)}/events/${encodeURIComponent(eventId)}?sample_id=${encodeURIComponent(sampleId)}`,
      signal,
    ),
};
