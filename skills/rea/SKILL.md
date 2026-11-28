---
name: rea
description: "Reverse-engineer binaries and application packages (ELF, PE, Mach-O, APK, IPA, HAP, WASM, ZIP/JAR containers, JavaScript bundles) through the rea MCP server running on the host. Invoke when a task needs static analysis of a compiled or packaged target: embedded secrets, hardcoded endpoints, native library review, string and constant extraction, managed code structure, or deobfuscation."
mcps: rea
---

# rea: binary and application reverse engineering

The rea MCP server (rea-agents) is the `rea-mcp` compose sidecar, speaking streamable HTTP. Its tools are named `mcp__rea__<tool>`. After this skill loads, their names appear as deferred tools: fetch each tool's schema with SearchExtraTools (for example `select:mcp__rea__inspect_artifact`, or keywords like `rea strings`), then invoke it with ExecuteExtraTool. The server exposes 263 tools; use the one that directly answers the question (start with `inspect_artifact` for an unknown file) and do not enumerate the whole catalog. rea reads files only; it never executes the target.

The sidecar is seeded DISABLED. If its tools are unavailable, the operator has not started it (`docker compose --profile rea up -d --build`) or not enabled the `rea` MCP entry on the MCP page — report that and stop rather than improvising.

## 1. File paths: one shared path

The `rea-mcp` sidecar and this container share the same `./data` mount at the SAME path (`/app/data`), so a file ARTEX writes to `/app/data/tasks/<task_id>/rea/` is readable by rea at the identical path. There is no host/container translation.

Rules:
- Save or download every target file under `/app/data/tasks/<task_id>/rea/`. Files elsewhere in this container are NOT on the shared mount and rea cannot see them.
- Pass that same `/app/data/...` path in rea tool parameters.
- Verify the file exists (ls) before opening it with rea. If rea reports the path as missing, the file is not under the shared `/app/data` mount — move it there.

## 2. Session lifecycle

1. `open_binary` with `path` (the shared `/app/data/...` path). For native binaries (ELF, PE, Mach-O) set `provider_id: "ghidra"`; if the error lists candidate provider ids, retry with one of them. Packages and bundles (APK, IPA, HAP, zip, JAR, wasm, JavaScript) need no provider.
2. Run analysis tools (`search_strings`, `list_strings`, `search_procedures`, `inspect_native_*`, `project_managed_application_graph`, family-specific graph tools, ...). Results are Evidence objects: they carry an evidence id, a normalized result, and a limitations section. Record anything task-relevant as facts in the knowledge graph and cite the evidence id in findings.
3. `close_binary` when done. One open target per session; close before opening another. Never leave a binary open at the end of a run.

## 3. What to use it for (authorized targets only)

- Client-side artifacts fetched from an in-scope target: mobile apps (APK, IPA, HAP), desktop binaries, Electron app archives, obfuscated JavaScript bundles, wasm modules.
- Embedded secrets and configuration: API keys, tokens, endpoints, debug flags, test accounts (`search_strings` with patterns like `key`, `token`, `secret`, `password`, `http`, base64 blobs).
- Fingerprinting: sha256 and component inventories identify the exact build and its third-party libraries.
- Deep dives: strings and constants, imports and exports, procedures, managed type graphs, native API usage.

## 4. Practical notes

- Prefer scoped queries (one string pattern, one procedure) over whole-binary deep passes; some analyses take minutes. If the server is configured with a short request timeout, budget accordingly.
- Large results are truncated to the session output limit with spill to disk; narrow the query instead of paging through huge output.
- If a call fails with `capability_unavailable`, read the message: it usually lists the exact candidate provider ids or the remediation to apply.
- rea reads files only; it never executes the target.
- rea cannot see container-only paths; do not try to open files outside the shared `/app/data` mount.

## 5. Writing evidence back into ARTEX

Every evidence-producing rea tool returns a canonical Evidence record (`evidence_id`,
`subject.identity.sha256`, `normalized_result`, `limitations`). ARTEX ingests these:
the artifact becomes an **artifact asset** keyed by its sha256 (operator-authorized,
like any scoped target), and a finding binds the full record as its proof. A finding is
marked `verified` only when the record stands on its own (a retained `evidence_id` plus
a concrete `normalized_result`); surface the record's `limitations` as the verification
note. So: record the sha256 and `evidence_id` for anything task-relevant, and quote the
exact bytes/strings from `normalized_result` that justify a finding.

## 6. Methodology references

Deeper per-target workflow guidance (adapted from REA, MIT) is under `references/`:
`native-and-artifacts.md`, `javascript-applications.md`, `android-applications.md`,
`runtime-observation.md`, `evidence-workflows.md`, `connection-and-recovery.md`. Read
the one matching the target family before a deep pass.
