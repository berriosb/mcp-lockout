# mcp-lockout

> **Industrial Lockout/Tagout (LOTO) for AI agents.**  
> One declarative policy file across all your MCP clients (**Claude Code, OpenCode, Cursor, Antigravity, Codex**) with **3-level preflight simulation**, **2-phase human release (`plan_hash`)**, **workspace & secret boundaries**, and **HMAC-chained tamper-evident audit logs**.

[![CI](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml/badge.svg)](https://github.com/berriosb/mcp-lockout/actions/workflows/ci.yml)
[![Node](https://img.shields.io/badge/node-%3E%3D20-brightgreen)](./package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

---

## Why `mcp-lockout`?

In industrial engineering, **Lockout/Tagout (LOTO)** ensures dangerous machinery stays physically de-energized until an operator inspects the state and removes the personal lock.

Today's MCP setups have the opposite problem:
1. **Fragmented configs across agents:** you lock down production in Claude Code, then open OpenCode, Cursor, or Codex and the same MCP server runs unrestricted.
2. **Blind pop-ups cause approval fatigue:** generic wrappers ask *"Allow `run_sql`?"* without showing what will actually change.
3. **Zero tamper-evident attribution:** when an agent mutates data, there is no verifiable record of *who*, *which client*, *what exact payload*, and *whether it was approved*.

**`mcp-lockout` sits transparently between any MCP client and any `stdio` MCP server** (zero upstream code changes required) and enforces safe-by-default preflight before any mutation can run.

---

## 3-Level Preflight Simulation (Safe-by-Default)

When an agent calls a mutating tool under `mode: lockout`, **`mcp-lockout` does NOT execute the mutation**. Instead, it runs the highest available preflight simulator and locks the call behind a single-use SHA-256 `plan_hash`:

| Level | Simulator | What happens before execution |
|---|---|---|
| **Level 3a** | `fs-diff` | For file write/edit/delete tools, reads the current file inside `workspaceRoot` and returns a **real unified diff (`+`/`-` lines)** while keeping the disk untouched. |
| **Level 3b** | `sql-preview` | For SQL mutations (`DELETE`, `UPDATE`, `DROP`, `TRUNCATE`, `ALTER`), detects `CRITICAL` hazards (e.g., `WHERE`-less `DELETE`/`UPDATE`, `WHERE 1=1`, stacked batches), extracts target tables, and returns a safe `SELECT COUNT(*)` / `BEGIN; ...; ROLLBACK;` preview without touching the database. |
| **Level 2** | `schema-dryrun` | Inspects upstream `tools/list` JSON schemas. If a tool accepts `dry_run`, `dryRun`, `validate_only`, `what_if`, or `simulate`, `mcp-lockout` **forces it to `true` automatically** (even if the agent passed `false`), returns the upstream simulation output, and keeps live execution locked. |
| **Level 1** | `plan-preview` | Universal fallback for 100 % of MCP tools: locks the call, redacts secrets, computes `plan_hash = sha256(canonical_json(server, tool, args))`, and returns an operator release command. |

### 2-Phase Human Release (Anti-Prompt-Injection)

```text
1. Agent calls:  write_file({ path: "prod.yaml", content: "..." })
2. mcp-lockout:  Returns PREFLIGHT_LOCKED + unified diff + shortHash "a1b2c3d4e5f6"
                 (Disk is untouched. Event signed in HMAC audit chain.)
3. Operator:     Inspects diff and runs in terminal:
                   mcp-lockout approve a1b2c3d4e5f6
4. Agent retries the EXACT same tool call -> single-use lock consumed -> executes!
   (If a prompt injection alters ANY argument, the payload hash changes -> BLOCKED_PLAN_HASH_MISMATCH.)
```

---

## Quickstart

### 1. Wrap any single MCP server (zero config needed)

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

Want a hard deployment kill switch that **no prompt or config can bypass**? Add `--readonly` or export `MCP_LOCKOUT_READONLY=1`.

### 2. Route ALL your MCPs across ALL your agents at once

```bash
# Discover MCP servers configured in Claude Code, Cursor, OpenCode, Antigravity & Codex
npx mcp-lockout init --apply

# Preview how mcp-lockout will wrap every detected agent config (dry-run by default!)
npx mcp-lockout sync

# Apply wrapping (automatic *.lockout.bak backups created)
npx mcp-lockout sync --apply

# Restore original unwrapped configs anytime
npx mcp-lockout unwrap --apply
```

### 3. Operator governance & audit verification

```bash
mcp-lockout pending          # Inspect locked plans awaiting human release
mcp-lockout approve <hash>   # Release single-use lockout tag for exact payload
mcp-lockout reject <hash>    # Revoke a pending plan
mcp-lockout audit tail       # View recent tool calls with actor & client attribution
mcp-lockout audit verify     # Cryptographically verify every HMAC link in audit.jsonl
mcp-lockout status           # Print active posture, workspace root & detected agents
```

---

## Security Controls Built In

- **Deployment-level `--readonly` (`MCP_LOCKOUT_READONLY=1`):** hides mutating tools from `tools/list` and blocks direct calls fail-closed regardless of per-server policy.
- **Fail-closed tool classification:** explicit `blockedTools` / `denyTools` / `allowTools` globs + MCP `readOnlyHint` / `destructiveHint` annotations + conservative verb rules (unknown tools default to `mutate`).
- **Workspace path containment (`src/security/paths.ts`):** blocks `..` traversal, symlink escapes outside `workspaceRoot`, `.env*` files, and sensitive system/credential paths (`/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`).
- **No secrets in tool arguments (`src/security/redactor.ts`):** rejects secret-like parameter keys (`*secret*`, `*password*`, `*api_key*`, `*token*`) and redacts leaked tokens (`sk-...`, `ghp_...`, `AKIA...`, `Bearer ...`, private keys) in both tool responses and audit logs.
- **Blast-radius caps:** optional `blastRadius.maxArrayItems` stops bulk mutations before they run.
- **Fail-closed HMAC-SHA256 audit chain (`src/audit/hmac-log.ts`):** every read, preflight, approval, block, and execution is chained (`prevHmac -> hmac`) with `actor` (`local:<os_user>` or `MCP_LOCKOUT_ACTOR`) and `client` attribution. If writing the audit log fails, mutations are aborted.
- **Self-reporting posture (`lockout_health`):** read-only MCP tool injected automatically so any agent or operator can inspect whether readonly mode, workspace boundary, and HMAC integrity are active.

---

## Honest Scope & Limitations (v0.1)

- **Transport:** v0.1 wraps `stdio` JSON-RPC 2.0 MCP servers (the dominant local agent transport). Streamable HTTP proxying and native MCP Elicitation UI hooks are planned for v0.2.
- **SQL simulation:** v0.1 performs deterministic static hazard analysis + rollback query templating without opening direct DB credentials from the proxy. Live `BEGIN ... ROLLBACK` execution via read-only DB adapter is planned for v0.2.
- **Codex TOML:** `mcp-lockout sync` detects `~/.codex/config.toml` and prints the exact wrapped TOML block rather than rewriting arbitrary TOML comments/formatting automatically.

---

## Development (`pnpm`)

```bash
pnpm install
pnpm run typecheck
pnpm run build
pnpm test
```

See [`examples/mcp-lockout.yaml`](./examples/mcp-lockout.yaml) for a full multi-server policy example.
