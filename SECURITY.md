# Security Policy & Threat Model

`mcp-lockout` treats AI models, prompts, tool outputs, and third-party MCP servers as **untrusted inputs** operating near production systems.

## Threat Model

| Threat | Defense in `mcp-lockout` | Residual Risk / Boundary |
|---|---|---|
| **Unintended destructive mutation** (`DELETE`, `write_file`, `deploy`) | Fail-closed classification (`mode: lockout`), 3-level preflight simulation (`fs-diff`, `sql-preview`, native `dry_run` injection, `plan-preview`), and single-use SHA-256 `plan_hash` release. | Depends on operator inspecting preflight output before approving. |
| **Prompt injection swapping parameters after approval** | `plan_hash = sha256(canonical_json(server, tool, args))` is recomputed on retry; any altered argument triggers `BLOCKED_PLAN_HASH_MISMATCH`. | None for exact argument swaps; out-of-band approval (`mcp-lockout approve` / `watch`) cannot be forged by the LLM. |
| **Replay of an old approval** | Single-use `consumed` state + TTL expiration (`planTtlSeconds`, default 600 s). | Re-execution requires a new preflight and approval. |
| **MCP Tool Poisoning & Rug-Pull** | `tools.lock.json` (fail-closed on corruption) pins SHA-256 of `{name, description, inputSchema, annotations}` (`TOFU` + drift quarantine -> `BLOCKED_RUG_PULL`), re-checks on `notifications/tools/list_changed`, strips invisible/zero-width Unicode, blocks bidi overrides, and detects EN/ES injection & delimiter tags. | First-contact (`TOFU`) still requires trusting the initial upstream server review before connecting. |
| **Untrusted server `readOnlyHint` bypass** | Explicit mutating keywords run before untrusted `readOnlyHint: true` annotations (only operator `readOnlyTools` policy overrides keywords). | Novel mutating verbs without keywords still default fail-closed to `mutate` when `readOnlyHint` is absent. |
| **SQL comment / stacked query / CTE / live bypass** | Strips `--`/`/* */` comments, handles `$$...$$` dollar-quoting and `\'` escapes, flags stacked queries, writable CTEs (never downgrading `CRITICAL`), `DO`/`COPY`/`ATTACH`/`DETACH`/`LOAD`/mutating `PRAGMA`, and blocks `load_extension`/`ATTACH`/`DETACH`/`PRAGMA`/`VACUUM` in live SQLite simulations. | Vendor-specific stored procedures (`CALL sp_cleanup()`) are flagged by head rules rather than deep DB AST execution. |
| **Workspace escape & credential exfiltration** | `realpathSync` ancestor resolution defeats symlink escapes; blocks `..`, `file://`, `.env*`, `/etc`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`; rejects secret-named args and redacts `ASIA`, `AIza`, `sk_live_`, `glpat-`, `npm_`, JWTs, and DB URL passwords in responses & logs. | Assumes the local OS user account itself is trusted; does not replace OS/container sandboxing. |
| **Remote plaintext token leakage** | `StreamableHttpUpstreamBridge` refuses plaintext `http://` to non-loopback hosts unless `--allow-insecure-http` is explicitly set, enforces timeouts, and bounds response size to 5 MB. | Custom headers defined in external agent configs must be migrated to `authEnv` env vars. |
| **Audit log tampering or silent loss** | Fail-closed HMAC-SHA256 hash chain (`prevHmac -> hmac`) verified with `timingSafeEqual`, `O(1)` tail appends, unique-token advisory locks, and `fsyncSync` atomic writes; `mcp-lockout doctor` flags `local-file` HMAC keys vs `MCP_LOCKOUT_HMAC_KEY`. | Store `MCP_LOCKOUT_HMAC_KEY` outside the repo/workspace for strongest tamper resistance. |
| **Configuration drift across agents** | `MCP_LOCKOUT_READONLY=1` / `--readonly` enforces a deployment-level kill switch; `mcp-lockout doctor` lists unprotected MCPs across Claude Code, Cursor, OpenCode, Windsurf, and Antigravity. | Requires wrapping each agent config (`mcp-lockout sync --apply`). |

## Reporting a Vulnerability

Please report security vulnerabilities via GitHub Security Advisories or by opening a minimal issue without public exploit details at `https://github.com/berriosb/mcp-lockout/issues`.
