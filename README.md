# mcp-lockout

> **Industrial Lockout/Tagout (LOTO) for AI agents.**  
> One declarative policy file across all your MCP clients (**Claude Code, OpenCode, Cursor, Antigravity, Codex**) with **3-level preflight simulation**, **2-phase human release (`plan_hash`)**, **anti-rug-pull schema pinning**, **workspace & secret boundaries**, and **HMAC-chained audit dossiers**.

[![npm version](https://img.shields.io/npm/v/mcp-lockout)](https://www.npmjs.com/package/mcp-lockout)
[![CI](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml/badge.svg)](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

---

## Try it in 5 seconds (zero setup)

```bash
npx -y mcp-lockout demo --report lockout-audit.html
```

This runs an isolated live attack-and-defense showcase through the real `stdio` proxy:
1. **Read + Redaction:** `list_items` passes through while scrubbing leaked `sk-...` tokens.
2. **SQL Bypass Caught (`CRITICAL`):** `/* cleanup */ SELECT 1; DELETE FROM invoices` is intercepted before reaching the database.
3. **Level 2 Native Dry-Run:** `deploy_model({ dry_run: false })` is forced to `dry_run: true` automatically.
4. **Level 3 Unified Diff:** `write_file(prod.yaml)` returns a real `+`/`-` diff while keeping disk untouched.
5. **Anti-Prompt-Injection Tamper Block:** reusing an approved `plan_hash` with modified arguments triggers `BLOCKED_PLAN_HASH_MISMATCH`.
6. **Single-Use Release + Cryptographic Audit:** exact approved payload executes once, `audit verify` confirms the HMAC-SHA256 chain, and a self-contained HTML dossier is written to `lockout-audit.html`.

---

## Why `mcp-lockout`?

In industrial engineering, **Lockout/Tagout (LOTO)** keeps hazardous machinery physically de-energized until an operator inspects the state and removes the personal lock.

Today's MCP setups suffer from three real operational failures:
1. **Fragmented configs across agents:** you lock down production in Claude Code, then open OpenCode, Cursor, or Codex and the same MCP server runs unrestricted.
2. **Blind pop-ups cause approval fatigue:** generic wrappers ask *"Allow `run_sql`?"* without showing what will actually change.
3. **Silent rug-pulls and zero tamper-evident attribution:** upstream MCP servers can mutate tool descriptions/schemas silently, and there is no verifiable record of *who*, *which client*, and *what exact payload* ran.

**`mcp-lockout` wraps any `stdio` MCP server transparently** (zero upstream changes, only **2 runtime dependencies**: `zod` and `yaml`).

---

## 3-Level Preflight Simulation (Safe-by-Default)

When an agent calls a mutating tool under `mode: lockout`, **`mcp-lockout` does NOT execute the mutation**. It runs the highest available simulator and locks execution behind a single-use SHA-256 `plan_hash`:

| Level | Simulator | What happens before execution |
|---|---|---|
| **Level 3a** | `fs-diff` | Computes a **real unified diff (`+`/`-`)** against the file inside `workspaceRoot` without modifying disk. |
| **Level 3b** | `sql-preview` | Strips SQL comments (`--`, `/* */`), splits stacked statements, detects writable CTEs (`WITH ... DELETE/UPDATE/INSERT`) and `WHERE`-less mutations (`CRITICAL`), and returns safe `SELECT COUNT(*)` / `BEGIN; ...; ROLLBACK;` templates. |
| **Level 2** | `schema-dryrun` | Inspects upstream `tools/list` schemas. If a tool declares `dry_run`, `dryRun`, `validate_only`, `what_if`, or `simulate`, forces it to `true` automatically (even if the agent passed `false`), returning the real upstream dry-run output while keeping live execution locked. |
| **Level 1** | `plan-preview` | Universal fallback for 100 % of MCP tools: locks the call, redacts secrets, hashes `{server, tool, args}`, and emits an operator release command. |

---

## Quickstart

### 1. Route ALL your MCPs across ALL your agents at once

```bash
# Discover MCP servers in Claude Code, Cursor, OpenCode, Antigravity & Codex
npx -y mcp-lockout init --apply

# Preview how mcp-lockout will wrap every agent config (dry-run by default!)
npx -y mcp-lockout sync

# Apply wrapping (automatic *.lockout.bak backups created)
npx -y mcp-lockout sync --apply

# Restore original unwrapped configs anytime
npx -y mcp-lockout unwrap --apply
```

### 2. Or wrap a single MCP server directly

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
    }
  }
}
```

Add `--readonly` or export `MCP_LOCKOUT_READONLY=1` for a deployment-level kill switch that **no prompt or server policy can bypass**.

### 3. Live operator console, schema pinning & audit dossiers

```bash
mcp-lockout watch                          # Real-time single-keypress approval console ([a]/[r])
mcp-lockout pending                        # List pending lockout plans
mcp-lockout approve <hash>                 # Release single-use lockout tag for exact payload
mcp-lockout reject <hash>                  # Revoke a pending plan
mcp-lockout pin list                       # Inspect SHA-256 pinned tool schemas (anti-rug-pull)
mcp-lockout pin reset [server]             # Re-pin after auditing an upstream server upgrade
mcp-lockout audit tail                     # View recent calls with actor & client attribution
mcp-lockout audit verify                   # Cryptographically verify every HMAC link in audit.jsonl
mcp-lockout audit report --out audit.html  # Generate self-contained offline HTML audit dossier
mcp-lockout status                         # Print active security posture & detected agents
```

---

## Security Controls Built In

- **Anti-rug-pull schema pinning & poisoning defense:** pins `{name, description, inputSchema, annotations}` in `tools.lock.json` and quarantines drifted or prompt-injected tool definitions (`BLOCKED_RUG_PULL`).
- **Deployment-level `--readonly` (`MCP_LOCKOUT_READONLY=1`):** hides mutating tools from `tools/list` and blocks direct calls fail-closed.
- **Workspace path containment:** resolves symlinks via existing ancestors, decodes `file://` URIs, blocks `..`, `.env*`, and OS/credential paths (`/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`).
- **No secrets in tool arguments:** rejects secret-named keys (`*secret*`, `*password*`, `*api_key*`, `*token*`) and scrubs leaked tokens in responses and audit logs.
- **Concurrency-safe fail-closed HMAC-SHA256 audit chain:** advisory `O_CREAT|O_EXCL` file locks + atomic writes allow Claude Code, OpenCode, and Cursor to share one verifiable audit chain without corruption; unwritable audit logs abort mutations (`LOCKOUT_AUDIT_FAILURE`).
- **Self-reporting posture (`lockout_health`):** read-only MCP tool exposing live mode, pinned/quarantined tools, and HMAC chain status.

See [`SECURITY.md`](./SECURITY.md) for the formal threat model, [`ARCHITECTURE.md`](./ARCHITECTURE.md) for system flow, and [`examples/mcp-lockout.yaml`](./examples/mcp-lockout.yaml) for a full multi-server policy.

---

## Honest Scope & Roadmap

- **v0.2 (current):** `stdio` JSON-RPC 2.0 proxy, 3-level preflight simulation, hardened SQL parser, anti-rug-pull schema pinning, `watch` console, 1-command `demo`, HTML audit dossier, multi-agent `sync`/`unwrap`, 39 automated tests.
- **Planned (v0.3):** Streamable HTTP proxying for remote MCP servers, native MCP Elicitation UI approval hooks, and optional live SQLite/Postgres `BEGIN ... ROLLBACK` row-count execution adapter.

## Development (`pnpm`)

```bash
pnpm install
pnpm run typecheck
pnpm run build
pnpm test
```
