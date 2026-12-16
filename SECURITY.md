# Security Policy & Threat Model

`mcp-lockout` treats AI models, prompts, tool outputs, and third-party MCP servers as **untrusted inputs** operating near production systems.

## Threat Model

| Threat | Defense in `mcp-lockout` | Residual Risk / Boundary |
|---|---|---|
| **Unintended destructive mutation** (`DELETE`, `write_file`, `deploy`) | Fail-closed classification (`mode: lockout`), 3-level preflight simulation (`fs-diff`, `sql-preview`, native `dry_run` injection, `plan-preview`), and single-use SHA-256 `plan_hash` release. | Depends on operator inspecting preflight output before approving. |
| **Prompt injection swapping parameters after approval** | `plan_hash = sha256(canonical_json(server, tool, args))` is recomputed on retry; any altered argument triggers `BLOCKED_PLAN_HASH_MISMATCH`. | None for exact argument swaps; out-of-band approval (`mcp-lockout approve` / `watch`) cannot be forged by the LLM. |
| **Replay of an old approval** | Single-use `consumed` state + TTL expiration (`planTtlSeconds`, default 600 s). | Re-execution requires a new preflight and approval. |
| **MCP Tool Poisoning & Rug-Pull** | `tools.lock.json` pins SHA-256 of `{name, description, inputSchema, annotations}` (`TOFU` + drift quarantine -> `BLOCKED_RUG_PULL`) plus static poisoning pattern checks. | First-contact (`TOFU`) still requires trusting the initial upstream server review before connecting. |
| **SQL comment / stacked query / writable CTE bypass** | Strips `--` and `/* */` comments, splits semicolon batches outside string literals, flags stacked queries and `WITH ... DELETE/UPDATE/INSERT` CTEs. | Vendor-specific stored procedures (`CALL sp_cleanup()`) are caught by `CALL`/`EXEC` head rules, not deep AST execution. |
| **Workspace escape & credential exfiltration** | `realpathSync` ancestor resolution defeats symlink escapes; blocks `..`, `file://`, `.env*`, `/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`; rejects secret-named args and redacts leaked tokens in responses & logs. | Assumes the local OS user account itself is trusted; does not replace OS/container sandboxing. |
| **Audit log tampering or silent loss** | Fail-closed HMAC-SHA256 hash chain (`prevHmac -> hmac`) with advisory file locks for multi-agent concurrency; `audit verify` detects any modified, inserted, or deleted line. | Store `MCP_LOCKOUT_HMAC_KEY` outside the repo/workspace for strongest tamper resistance. |
| **Configuration drift across agents** | `MCP_LOCKOUT_READONLY=1` / `--readonly` enforces a deployment-level kill switch that overrides every server policy. | Requires wrapping each agent config (`mcp-lockout sync --apply`). |

## Reporting a Vulnerability

Please report security vulnerabilities via GitHub Security Advisories or by opening a minimal issue without public exploit details at `https://github.com/berriosb/mcp-lockout/issues`.
