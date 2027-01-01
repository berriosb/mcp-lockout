# mcp-lockout

> **Industrial Lockout/Tagout (LOTO) for AI agents (`stdio` + Streamable HTTP).**  
> One declarative policy file across **Claude Code, OpenCode, Cursor, Antigravity, and Codex** with **live SQLite `ROLLBACK` & unified-diff preflight**, **native MCP Elicitation (1-click in-client approval)**, **anti-rug-pull schema pinning**, and **HMAC-chained audit dossiers**.

[![npm version](https://img.shields.io/npm/v/mcp-lockout)](https://www.npmjs.com/package/mcp-lockout)
[![CI](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml/badge.svg)](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

---

## Try it in 5 seconds (zero setup)

```bash
npx -y mcp-lockout demo --report lockout-audit.html
```

This runs an isolated live attack-and-defense showcase through the real `mcp-lockout` proxy:
1. **Read + Redaction:** `list_items` passes through while scrubbing leaked `sk-...` tokens.
2. **Live SQLite `BEGIN ... ROLLBACK`:** `DELETE FROM invoices WHERE status = 'draft'` simulates inside a rolled-back transaction and reports **`48 of 120 rows (40%)` — `0` committed**.
3. **Stacked SQL Bypass Caught (`CRITICAL`):** `/* cleanup */ SELECT 1; DROP TABLE invoices` is intercepted before reaching the database.
4. **Level 2 Native Dry-Run:** `deploy_model({ dry_run: false })` is forced to `dry_run: true` automatically.
5. **Level 3 Unified Diff:** `write_file(prod.yaml)` returns a real `+`/`-` diff while keeping disk untouched.
6. **Anti-Prompt-Injection Tamper Block:** reusing an approved `plan_hash` with modified arguments triggers `BLOCKED_PLAN_HASH_MISMATCH`.
7. **Single-Use Release + Cryptographic Dossier:** exact approved payload executes once, `audit verify` confirms the HMAC-SHA256 chain, and a self-contained offline HTML dossier is written to `lockout-audit.html`.

![mcp-lockout Governance and HMAC Audit Dossier](docs/audit-dossier.png)

---

## Why `mcp-lockout`?

In industrial engineering, **Lockout/Tagout (LOTO)** keeps hazardous machinery physically de-energized until an operator inspects the state and removes the personal lock.

Today's MCP setups suffer from three real operational failures:
1. **Fragmented configs across agents:** you lock down production in Claude Code, then open OpenCode, Cursor, or Codex and the same MCP server runs unrestricted.
2. **Blind pop-ups cause approval fatigue:** generic wrappers ask *"Allow `run_sql`?"* without showing how many rows will be deleted or what lines will change.
3. **Silent rug-pulls and zero tamper-evident attribution:** upstream MCP servers can mutate tool schemas/descriptions silently, and there is no cryptographic record of *who*, *which client*, and *what exact payload* ran.

**`mcp-lockout` wraps both local `stdio` and remote `Streamable HTTP` MCP servers transparently** (zero upstream changes, only **2 runtime dependencies**: `zod` and `yaml`).

---

## 3-Level Preflight Simulation + Native MCP Elicitation

When an agent calls a mutating tool under `mode: lockout`, **`mcp-lockout` does NOT execute the mutation**. It runs the highest available simulator and locks execution behind a single-use SHA-256 `plan_hash`:

| Level | Simulator | What happens before execution |
|---|---|---|
| **Level 3c** | `sql-live-rollback` | On Node 22+ with `sqlitePreviewDb` (or `db_path`), copies the DB (+ WAL/SHM, capped at 64 MB) to an isolated temp dir, executes single DML inside **`BEGIN IMMEDIATE; ...; ROLLBACK;`** and reports exact affected row count & table percentage with **0 committed changes** and zero writes to the real DB file. |
| **Level 3b** | `sql-preview` | Strips SQL comments (`--`, `/* */`), defends against standard vs backslash-escaped quote bypasses, splits stacked statements, detects writable CTEs, `EXPLAIN ANALYZE <DML>`, `INTO OUTFILE`, and `WHERE`-less mutations (`CRITICAL`), and returns safe `SELECT COUNT(*)` / `ROLLBACK` templates. |
| **Level 3a** | `fs-diff` | Computes a **real multi-hunk LCS unified diff (`+`/`-`)** against files inside `workspaceRoot` (including `edit_file` `old_string`/`new_string` & `edits[]`) without modifying disk. |
| **Level 2** | `schema-dryrun` | Inspects upstream `tools/list` schemas. If a tool declares `dry_run`, `dryRun`, `validate_only`, `what_if`, or `simulate`, forces it to `true` automatically (even if the agent passed `false`), returning the upstream dry-run output while keeping live execution locked. |
| **Level 1** | `plan-preview` | Universal fallback for 100 % of MCP tools: locks the call, redacts secrets, hashes `{server, tool, args}`, and requests human release. |

### Two Seamless Human Release Flows
1. **In-client 1-click approval (MCP Elicitation — `elicitation/create`):** When your client supports MCP Elicitation (**Claude Code, OpenCode, Antigravity, Codex, VS Code**), `mcp-lockout` prompts you directly inside the agent with the risk level, diff/row-count preview, and `plan_hash`. Approve once and execution proceeds seamlessly in a single turn.
2. **Out-of-band terminal release (`watch` / `approve`):** On clients without Elicitation (or with `elicitation: never`), `mcp-lockout` fails closed with `PREFLIGHT_LOCKED` (plus MCP `2026-07-28` `inputRequired` payload for stateless clients) so the operator can inspect and press `[a]` in `mcp-lockout watch` or run `mcp-lockout approve <shortHash>`.

---

## Quickstart

### 1. Route ALL your MCPs across ALL your agents at once

```bash
# Discover MCP servers in Claude Code, Claude Desktop, VS Code, Gemini CLI, Cursor, OpenCode, Windsurf, Antigravity & Codex
npx -y mcp-lockout init --apply

# Preview how mcp-lockout will wrap every agent config (dry-run by default!)
npx -y mcp-lockout sync

# Apply wrapping (add --include-remote to also wrap Streamable HTTP servers; *.lockout.bak backups created)
npx -y mcp-lockout sync --include-remote --apply

# Restore original unwrapped configs anytime
npx -y mcp-lockout unwrap --apply
```

### 2. Wrap a local `stdio` OR remote `Streamable HTTP` MCP server directly

```json
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": [
        "-y", "mcp-lockout", "wrap",
        "--server", "postgres",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://..."
      ]
    },
    "github-remote": {
      "command": "npx",
      "args": [
        "-y", "mcp-lockout", "wrap",
        "--server", "github-remote",
        "--url", "https://api.githubcopilot.com/mcp/",
        "--auth-env", "GITHUB_MCP_TOKEN"
      ]
    }
  }
}
```

Remote non-loopback connections enforce `https://` by default (pass `--allow-insecure-http` explicitly only on isolated local/dev networks) and refuse HTTP redirects (`redirect: "error"`). Add `--readonly` or export `MCP_LOCKOUT_READONLY=1` for a deployment-level kill switch that **no prompt or server policy can bypass**.

### 3. Diagnostics, operator console, schema pinning & audit dossiers

```bash
mcp-lockout doctor                         # Read-only check: Node/SQLite, strict YAML, HMAC key source, lock stores & coverage
mcp-lockout doctor --json                  # Machine-readable posture output for CI/security checks
mcp-lockout watch                          # Real-time single-keypress approval console ([a]/[r]) with feedback toasts
mcp-lockout pending                        # List pending lockout plans
mcp-lockout approve <hash>                 # Release single-use lockout tag for exact payload (>= 6 hex chars)
mcp-lockout reject <hash>                  # Revoke a pending plan (preserved against retry)
mcp-lockout pin list                       # Inspect SHA-256 pinned tool schemas (anti-rug-pull; opt-in strictPins)
mcp-lockout pin reset [server]             # Re-pin after auditing an upstream server upgrade
mcp-lockout audit tail                     # View recent calls with actor & client attribution (bounded backward reader)
mcp-lockout audit verify                   # Stream-verify every HMAC link in audit.jsonl (timingSafeEqual)
mcp-lockout audit checkpoint --out <file>  # Save HMAC-signed anchor against truncation / rewrite-from-GENESIS
mcp-lockout audit checkpoint --verify <f>  # Verify audit.jsonl against a saved checkpoint
mcp-lockout audit report --out audit.html  # Generate CSP-hardened offline HTML audit dossier (accurate total KPIs + print CSS)
mcp-lockout status                         # Read-only posture & detected agents JSON
```

---

## Enterprise Examples & Security Docs

- **Multi-server enterprise policy (Power BI + SQL + Filesystem + Remote GitHub):** [`examples/powerbi-and-ops.yaml`](./examples/powerbi-and-ops.yaml) — shows [`powerbi-orchestrator-mcp`](https://github.com/berriosb/powerbi-orchestrator-mcp) (Level 2 native `dry_run`), SQLite/Postgres (Level 3b/3c), Filesystem (Level 3a), and remote Streamable HTTP GitHub MCP governed together.
- **Starter policy:** [`examples/mcp-lockout.yaml`](./examples/mcp-lockout.yaml)
- **Sample generated HTML dossier:** [`docs/demo-audit.html`](./docs/demo-audit.html)
- **Formal threat model:** [`SECURITY.md`](./SECURITY.md)
- **System architecture & Mermaid flow:** [`ARCHITECTURE.md`](./ARCHITECTURE.md)

---

## Development (`pnpm`)

```bash
pnpm install
pnpm run typecheck
pnpm run build
pnpm test   # 87 tests across 9 suites (pretest builds dist/)
```
