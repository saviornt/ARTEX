"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckCircle2Icon,
  CopyIcon,
  FileDigitIcon,
  PlugZapIcon,
  RefreshCwIcon,
  TriangleAlertIcon,
  UploadIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { Asset, ReaStatus } from "@/lib/types";

function formatBytes(n?: number): string {
  if (!n || n <= 0) return "—";
  const units = ["B", "KB", "MB", "GB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

function ShortHash({ value }: { value?: string }) {
  if (!value) return <span className="text-muted-foreground">—</span>;
  return (
    <button
      type="button"
      className="font-mono text-xs hover:underline"
      title={`${value} (click to copy)`}
      onClick={() => {
        navigator.clipboard?.writeText(value).then(
          () => toast.success("SHA256 copied"),
          () => toast.error("Copy failed"),
        );
      }}
    >
      {value.slice(0, 16)}…
    </button>
  );
}

function StatusCard({
  status,
  loading,
  onRefresh,
}: {
  status: ReaStatus | null;
  loading: boolean;
  onRefresh: () => void;
}) {
  const tone = (() => {
    if (!status?.configured) return { icon: TriangleAlertIcon, label: "Not configured", cls: "text-muted-foreground" };
    if (!status.enabled) return { icon: PlugZapIcon, label: "Disabled", cls: "text-amber-500" };
    if (!status.healthy) return { icon: TriangleAlertIcon, label: "Unreachable", cls: "text-red-500" };
    return { icon: CheckCircle2Icon, label: "Ready", cls: "text-emerald-500" };
  })();
  const Icon = tone.icon;
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Icon className={`size-5 ${tone.cls}`} />
            <CardTitle>REA engine · {tone.label}</CardTitle>
          </div>
          <Button variant="ghost" size="sm" onClick={onRefresh} disabled={loading}>
            <RefreshCwIcon className={`size-4 ${loading ? "animate-spin" : ""}`} />
          </Button>
        </div>
        <CardDescription>
          The bundled REA reverse-engineering MCP sidecar. Analysis runs locally; REA reads artifacts and never executes
          them.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          <span>
            Tools discovered: <span className="font-mono">{status?.tool_count ?? 0}</span>
          </span>
          {status?.url ? (
            <span>
              Endpoint: <span className="font-mono text-xs">{status.url}</span>
            </span>
          ) : null}
        </div>
        {status?.data_root ? (
          <p className="text-muted-foreground text-xs">
            Shared artifact path: <span className="font-mono">{status.data_root}</span>
          </p>
        ) : null}
        {status && !status.enabled ? (
          <p className="text-muted-foreground">
            {status.configured ? "The REA MCP server is seeded but disabled." : "No REA MCP server is configured."}{" "}
            Start the sidecar (<span className="font-mono text-xs">docker compose --profile rea up -d --build</span>)
            and enable it on the{" "}
            <Link href="/system/mcp" className="underline">
              MCP page
            </Link>
            .
          </p>
        ) : null}
        {status?.enabled && !status.healthy && status.last_error ? (
          <p className="text-red-500 text-xs">Last error: {status.last_error}</p>
        ) : null}
      </CardContent>
    </Card>
  );
}

function UploadCard({ onRegistered }: { onRegistered: () => void }) {
  const [file, setFile] = React.useState<File | null>(null);
  const [source, setSource] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement>(null);

  const submit = async () => {
    if (!file) {
      toast.error("Choose a file to register");
      return;
    }
    setBusy(true);
    try {
      const res = await api.reaUploadArtifact(file, source);
      toast.success(`Registered ${res.name}`, { description: res.path });
      setFile(null);
      setSource("");
      if (inputRef.current) inputRef.current.value = "";
      onRegistered();
    } catch (e) {
      toast.error(`Registration failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <UploadIcon className="size-5" /> Register an artifact
        </CardTitle>
        <CardDescription>
          Upload a binary, app package, firmware image or JS/Electron bundle to authorize it as a reverse-engineering
          target. It is hashed and stored on the shared mount so REA can read it.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <Field>
          <FieldLabel htmlFor="rea-file">Artifact file</FieldLabel>
          <Input
            id="rea-file"
            ref={inputRef}
            type="file"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            disabled={busy}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="rea-source">Source (optional)</FieldLabel>
          <Input
            id="rea-source"
            placeholder="where it came from — a URL, endpoint, or note"
            value={source}
            onChange={(e) => setSource(e.target.value)}
            disabled={busy}
          />
        </Field>
        <Button onClick={submit} disabled={busy || !file}>
          <UploadIcon className="size-4" /> {busy ? "Registering…" : "Register artifact"}
        </Button>
      </CardContent>
    </Card>
  );
}

export default function ReaPage() {
  const [status, setStatus] = React.useState<ReaStatus | null>(null);
  const [statusLoading, setStatusLoading] = React.useState(true);
  const [artifacts, setArtifacts] = React.useState<Asset[]>([]);
  const [listLoading, setListLoading] = React.useState(true);

  const loadStatus = React.useCallback(() => {
    setStatusLoading(true);
    api
      .reaStatus()
      .then(setStatus)
      .catch((e) => toast.error(`Failed to read REA status: ${e.message}`))
      .finally(() => setStatusLoading(false));
  }, []);

  const loadArtifacts = React.useCallback(() => {
    setListLoading(true);
    api
      .reaArtifacts(200, 0)
      .then((r) => setArtifacts(r.assets))
      .catch((e) => toast.error(`Failed to load artifacts: ${e.message}`))
      .finally(() => setListLoading(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
    loadArtifacts();
  }, [loadStatus, loadArtifacts]);

  return (
    <div className="space-y-4 p-4 md:p-6">
      <div>
        <h1 className="font-semibold text-xl">Reverse Engineering</h1>
        <p className="text-muted-foreground text-sm">
          Inspect binaries and application packages with REA — from app behavior down to native code.
        </p>
      </div>

      <StatusCard status={status} loading={statusLoading} onRefresh={loadStatus} />
      <UploadCard onRegistered={loadArtifacts} />

      <Card>
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <FileDigitIcon className="size-5" /> Registered artifacts
            </CardTitle>
            <Button variant="ghost" size="sm" onClick={loadArtifacts} disabled={listLoading}>
              <RefreshCwIcon className={`size-4 ${listLoading ? "animate-spin" : ""}`} />
            </Button>
          </div>
          <CardDescription>
            Each artifact is a scoped target keyed by its SHA256. Open Chat and ask the agent to reverse-engineer one
            with the <span className="font-mono text-xs">rea</span> skill.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {artifacts.length === 0 ? (
            <p className="py-6 text-center text-muted-foreground text-sm">
              {listLoading ? "Loading…" : "No artifacts registered yet. Upload one above to get started."}
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>SHA256</TableHead>
                  <TableHead>Format</TableHead>
                  <TableHead>Size</TableHead>
                  <TableHead>Source</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {artifacts.map((a) => (
                  <TableRow key={a.id}>
                    <TableCell className="font-medium">{a.artifact_name || "—"}</TableCell>
                    <TableCell>
                      <ShortHash value={a.artifact_sha256} />
                    </TableCell>
                    <TableCell>
                      {a.artifact_format ? (
                        <Badge variant="secondary">{a.artifact_format}</Badge>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="text-xs">{formatBytes(a.artifact_size)}</TableCell>
                    <TableCell className="max-w-48 truncate text-muted-foreground text-xs" title={a.artifact_source}>
                      {a.artifact_source || "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="flex justify-end gap-1">
                        <Button asChild variant="ghost" size="sm">
                          <Link
                            href={`/function/findings?dsl=${encodeURIComponent(`artifact_sha256="${a.artifact_sha256}"`)}`}
                          >
                            Findings
                          </Link>
                        </Button>
                        <Button asChild variant="outline" size="sm">
                          <Link href="/chat">Analyze</Link>
                        </Button>
                        {a.artifact_sha256 ? (
                          <Button
                            variant="ghost"
                            size="icon"
                            title="Copy SHA256"
                            onClick={() =>
                              navigator.clipboard?.writeText(a.artifact_sha256 ?? "").then(
                                () => toast.success("SHA256 copied"),
                                () => toast.error("Copy failed"),
                              )
                            }
                          >
                            <CopyIcon className="size-4" />
                          </Button>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
