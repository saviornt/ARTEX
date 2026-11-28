"use client";

import { Badge } from "@/components/ui/badge";

// Shape of a REA (rea-agents) canonical Evidence record, as stored verbatim in a
// finding's evidence field by the server-side applier. See
// docs/integration_plans/rea-mcp-contract.md.
interface ReaRecord {
  evidence_id: string;
  operation?: string;
  provider?: { id?: string; name?: string; version?: string };
  subject?: { name?: string; identity?: { sha256?: string; format?: string; architecture?: string } };
  confidence?: string;
  authority?: string;
  limitations?: string[];
  normalized_result?: unknown;
}

// tryParseReaEvidence returns a REA record when the evidence text is one, else null so
// the caller can fall back to its plain renderer.
export function tryParseReaEvidence(text?: string): ReaRecord | null {
  if (!text) return null;
  const t = text.trim();
  if (!t.startsWith("{")) return null;
  try {
    const o = JSON.parse(t) as ReaRecord;
    if (o && typeof o.evidence_id === "string" && o.evidence_id.startsWith("ev_") && o.subject) {
      return o;
    }
  } catch {
    // not JSON — plain evidence
  }
  return null;
}

/**
 * ReaEvidenceView renders a reverse-engineering Evidence record as a structured card:
 * the operation, provider, artifact identity and limitations up front, with the full
 * record available in a collapsible block. Returns null for non-REA evidence so callers
 * keep their existing rendering.
 */
export function ReaEvidenceView({ text }: { text?: string }) {
  const rec = tryParseReaEvidence(text);
  if (!rec) return null;
  const sha = rec.subject?.identity?.sha256;
  const fmt = rec.subject?.identity?.format;
  const arch = rec.subject?.identity?.architecture;
  return (
    <div className="space-y-3 rounded-md border bg-muted/30 px-3 py-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="secondary">REA evidence</Badge>
        {rec.operation ? <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{rec.operation}</code> : null}
        {rec.provider?.id ? <span className="text-muted-foreground">provider: {rec.provider.id}</span> : null}
        {rec.confidence ? <span className="text-muted-foreground">· {rec.confidence}</span> : null}
        {rec.authority ? <span className="text-muted-foreground">· {rec.authority}</span> : null}
      </div>
      <div className="grid gap-1">
        {rec.subject?.name ? (
          <div>
            <span className="text-muted-foreground">artifact:</span> {rec.subject.name}
            {fmt ? (
              <span className="text-muted-foreground">
                {" "}
                ({fmt}
                {arch ? `/${arch}` : ""})
              </span>
            ) : null}
          </div>
        ) : null}
        {sha ? (
          <div className="break-all">
            <span className="text-muted-foreground">sha256:</span> <span className="font-mono">{sha}</span>
          </div>
        ) : null}
        <div className="break-all">
          <span className="text-muted-foreground">evidence id:</span>{" "}
          <span className="font-mono">{rec.evidence_id}</span>
        </div>
      </div>
      {rec.limitations && rec.limitations.length > 0 ? (
        <div>
          <div className="mb-1 font-medium text-muted-foreground">Limitations</div>
          <ul className="list-disc space-y-0.5 pl-4">
            {rec.limitations.map((l, i) => (
              <li key={i}>{l}</li>
            ))}
          </ul>
        </div>
      ) : null}
      <details>
        <summary className="cursor-pointer text-muted-foreground">Full record</summary>
        <pre className="mt-2 max-h-[40vh] overflow-auto rounded bg-muted px-2 py-2 font-mono text-[11px] whitespace-pre-wrap">
          {text}
        </pre>
      </details>
    </div>
  );
}
