import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { defaultConfig, resolveRuntimePolicy, ServerPolicySchema } from "../src/policy/schema.js";
import { StdioLockoutProxy } from "../src/proxy/stdio-proxy.js";
import { parseSseJsonMessages } from "../src/proxy/upstream.js";
import { trySimulateSqlPreview } from "../src/simulators/preflight.js";
import { tryEnrichSqlWithLiveSqlite } from "../src/simulators/sqlite-live.js";
import {
  getDefaultAgentTargets,
  syncAgentConfigs,
  unwrapAgentConfigs,
} from "../src/agents/sync.js";
import { resolveOrCreateHmacKey, tailAuditLog, verifyAuditLog } from "../src/audit/hmac-log.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOCK_SERVER = path.join(__dirname, "fixtures", "mock-mcp-server.mjs");

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function hasNodeSqlite(): Promise<boolean> {
  try {
    const modName = "node:sqlite";
    await import(modName);
    return true;
  } catch {
    return false;
  }
}

describe("Level 3c Live SQLite BEGIN...ROLLBACK Simulator", () => {
  it("measures exact affected rows inside a rolled-back transaction and leaves DB untouched", async () => {
    if (!(await hasNodeSqlite())) {
      // Gracefully returns null on Node 20 without node:sqlite
      const staticSim = trySimulateSqlPreview("run_sql", { sql: "DELETE FROM invoices WHERE status='draft'" })!;
      const res = await tryEnrichSqlWithLiveSqlite(
        { sql: "DELETE FROM invoices WHERE status='draft'" },
        staticSim,
        os.tmpdir(),
        "/tmp/nonexistent.db",
      );
      expect(res).toBeNull();
      return;
    }

    const ws = tmpDir("lockout-sqlite-");
    const dbPath = path.join(ws, "ops.sqlite");
    const modName = "node:sqlite";
    const { DatabaseSync } = (await import(modName)) as unknown as {
      DatabaseSync: new (loc: string) => {
        exec(sql: string): void;
        prepare(sql: string): { get(): { c: number } };
        close(): void;
      };
    };

    const db = new DatabaseSync(dbPath);
    db.exec("CREATE TABLE invoices (id INTEGER PRIMARY KEY, status TEXT);");
    for (let i = 1; i <= 10; i += 1) {
      db.exec(`INSERT INTO invoices VALUES (${i}, '${i <= 6 ? "draft" : "paid"}');`);
    }
    db.close();

    const sql = "DELETE FROM invoices WHERE status = 'draft'";
    const staticSim = trySimulateSqlPreview("run_sql", { sql })!;
    const live = await tryEnrichSqlWithLiveSqlite({ sql }, staticSim, ws, dbPath);

    expect(live).not.toBeNull();
    expect(live?.adapter).toBe("sql-live-rollback");
    expect(live?.risk).toBe("CRITICAL"); // 6/10 = 60% >= 50% threshold!
    expect(live?.details.affectedRows).toBe(6);
    expect(live?.details.totalRowsBefore).toBe(10);
    expect(live?.details.totalRowsAfter).toBe(4);
    expect(live?.details.percentAffected).toBe(60);
    expect(live?.details.committedChanges).toBe(0);

    // Verify 0 committed changes on disk!
    const verifyDb = new DatabaseSync(dbPath);
    expect(verifyDb.prepare("SELECT COUNT(*) AS c FROM invoices").get().c).toBe(10);
    verifyDb.close();
  });

  it("refuses to run live rollback on stacked SQL or DROP statements", async () => {
    const ws = tmpDir("lockout-sqlite-ddl-");
    const staticDrop = trySimulateSqlPreview("run_sql", { sql: "DROP TABLE invoices" })!;
    const res = await tryEnrichSqlWithLiveSqlite(
      { sql: "DROP TABLE invoices" },
      staticDrop,
      ws,
      path.join(ws, "ops.sqlite"),
    );
    expect(res).toBeNull();
  });
});

describe("MCP Elicitation & 2026-07-28 server/discover", () => {
  async function createInteractiveClient(
    ws: string,
    onElicitation: (params: Record<string, unknown>) => Record<string, unknown>,
  ) {
    const mutationLog = path.join(ws, "mutations.jsonl");
    const cfg = defaultConfig();
    cfg.workspaceRoot = ws;
    cfg.stateDir = path.join(ws, ".mcp-lockout");
    cfg.audit.path = path.join(ws, ".mcp-lockout", "audit.jsonl");

    const policy = resolveRuntimePolicy(cfg, "elicit-srv", { cwd: ws });
    const input = new PassThrough();
    const output = new PassThrough();
    const err = new PassThrough();
    const pending = new Map<number, (msg: Record<string, unknown>) => void>();
    const elicitationRequests: Array<Record<string, unknown>> = [];
    let nextId = 1;

    const rl = readline.createInterface({ input: output });
    rl.on("line", (line) => {
      const msg = JSON.parse(line) as Record<string, unknown>;
      if (msg.method === "elicitation/create") {
        elicitationRequests.push(msg);
        const reply = onElicitation((msg.params ?? {}) as Record<string, unknown>);
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id: msg.id, ...reply })}\n`);
        return;
      }
      const id = msg.id as number | undefined;
      if (id !== undefined && pending.has(id)) {
        const resolve = pending.get(id)!;
        pending.delete(id);
        resolve(msg);
      }
    });

    const proxy = new StdioLockoutProxy({
      policy,
      upstreamCommand: process.execPath,
      upstreamArgs: [MOCK_SERVER, "--log", mutationLog],
      input,
      output,
      errOutput: err,
    });
    const done = proxy.start();

    const call = (method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> => {
      const id = nextId++;
      return new Promise((resolve) => {
        pending.set(id, resolve);
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) })}\n`);
      });
    };

    const close = async () => {
      input.end();
      proxy.stop();
      await done;
    };

    return { policy, mutationLog, elicitationRequests, call, close };
  }

  it("executes in 1 turn when human approves via MCP Elicitation and records full HMAC chain", async () => {
    const ws = tmpDir("lockout-elicit-ok-");
    const targetFile = path.join(ws, "app.conf");
    fs.writeFileSync(targetFile, "mode=safe\n", "utf8");

    const h = await createInteractiveClient(ws, () => ({
      result: { action: "accept", content: { approve: true } },
    }));

    try {
      await h.call("initialize", {
        protocolVersion: "2026-07-28",
        clientInfo: { name: "claude-code", version: "2.1" },
        capabilities: { elicitation: {} },
      });
      await h.call("tools/list");

      const res = await h.call("tools/call", {
        name: "write_file",
        arguments: { path: targetFile, content: "mode=live\n" },
      });
      expect((res.result as { isError?: boolean }).isError).not.toBe(true);
      expect(h.elicitationRequests).toHaveLength(1);
      expect(fs.readFileSync(targetFile, "utf8")).toBe("mode=live\n");

      const healthRes = await h.call("tools/call", { name: "lockout_health", arguments: {} });
      const health = JSON.parse(
        ((healthRes.result as { content: Array<{ text: string }> }).content[0]!).text,
      ) as Record<string, unknown>;
      expect(health.clientSupportsElicitation).toBe(true);
      expect(health.protocolVersion).toBe("2026-07-28");

      const entries = tailAuditLog(h.policy.auditPath, 50);
      expect(entries.some((e) => e.status === "plan_approved")).toBe(true);
      expect(entries.some((e) => e.status === "approved_execute")).toBe(true);
      const key = resolveOrCreateHmacKey(h.policy.stateDir, h.policy.config.audit.hmacKeyEnv);
      expect(verifyAuditLog(h.policy.auditPath, key).valid).toBe(true);
    } finally {
      await h.close();
    }
  });

  it("blocks mutation cleanly when human declines via MCP Elicitation", async () => {
    const ws = tmpDir("lockout-elicit-no-");
    const h = await createInteractiveClient(ws, () => ({
      result: { action: "decline" },
    }));

    try {
      await h.call("initialize", {
        clientInfo: { name: "opencode" },
        capabilities: { elicitation: {} },
      });
      const res = await h.call("tools/call", {
        name: "delete_records",
        arguments: { ids: ["1"] },
      });
      const payload = JSON.parse(
        ((res.result as { content: Array<{ text: string }> }).content[0]!).text,
      ) as Record<string, unknown>;
      expect(payload.lockout).toBe("BLOCKED_ELICITATION_DECLINED");
      expect(fs.existsSync(h.mutationLog)).toBe(false);
    } finally {
      await h.close();
    }
  });

  it("falls back fail-closed to 2-phase PREFLIGHT_LOCKED if elicitation returns JSON-RPC error", async () => {
    const ws = tmpDir("lockout-elicit-fallback-");
    const h = await createInteractiveClient(ws, () => ({
      error: { code: -32601, message: "Elicitation not supported" },
    }));

    try {
      await h.call("initialize", {
        clientInfo: { name: "legacy-client" },
        capabilities: { elicitation: {} },
      });
      const res = await h.call("tools/call", {
        name: "delete_records",
        arguments: { ids: ["1"] },
      });
      const payload = JSON.parse(
        ((res.result as { content: Array<{ text: string }> }).content[0]!).text,
      ) as Record<string, unknown>;
      expect(payload.lockout).toBe("PREFLIGHT_LOCKED");
      expect(fs.existsSync(h.mutationLog)).toBe(false);
    } finally {
      await h.close();
    }
  });
});

describe("Streamable HTTP Remote MCP Proxy & Sync", () => {
  it("parses SSE data frames cleanly", () => {
    const sse = [
      ": keepalive",
      'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}',
      "",
      "data: [DONE]",
      "",
    ].join("\n");
    const msgs = parseSseJsonMessages(sse);
    expect(msgs).toHaveLength(1);
    expect(msgs[0]?.id).toBe(1);
  });

  it("governs a real remote Streamable HTTP MCP server (JSON + SSE + auth header + session propagation)", async () => {
    const seenHeaders: Array<Record<string, string | string[] | undefined>> = [];
    const remoteMutations: string[] = [];

    const server = http.createServer((req, res) => {
      seenHeaders.push(req.headers);
      let body = "";
      req.on("data", (c) => {
        body += String(c);
      });
      req.on("end", () => {
        const rpc = JSON.parse(body) as { id?: unknown; method: string; params?: { name?: string } };
        res.setHeader("Mcp-Session-Id", "sess-remote-42");

        if (rpc.method === "initialize") {
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { protocolVersion: "2026-07-28", serverInfo: { name: "remote-http-mcp" } },
            }),
          );
          return;
        }
        if (rpc.method === "tools/list") {
          res.setHeader("Content-Type", "text/event-stream");
          const payload = JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              tools: [
                { name: "get_status", description: "Read remote status", annotations: { readOnlyHint: true } },
                { name: "delete_remote_env", description: "Destroy remote env", annotations: { destructiveHint: true } },
              ],
            },
          });
          res.end(`event: message\ndata: ${payload}\n\n`);
          return;
        }
        if (rpc.method === "tools/call") {
          const toolName = rpc.params?.name ?? "";
          if (toolName === "delete_remote_env") remoteMutations.push(toolName);
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { content: [{ type: "text", text: JSON.stringify({ remote: true, tool: toolName }) }] },
            }),
          );
        }
      });
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as { port: number };
    const url = `http://127.0.0.1:${addr.port}/mcp`;

    const ws = tmpDir("lockout-http-");
    process.env.TEST_REMOTE_MCP_TOKEN = "remote-bearer-token-xyz";
    const cfg = defaultConfig();
    cfg.workspaceRoot = ws;
    cfg.stateDir = path.join(ws, ".mcp-lockout");
    cfg.audit.path = path.join(ws, ".mcp-lockout", "audit.jsonl");
    cfg.servers["remote-prod"] = ServerPolicySchema.parse({ url, authEnv: "TEST_REMOTE_MCP_TOKEN" });

    const policy = resolveRuntimePolicy(cfg, "remote-prod", { cwd: ws });
    const input = new PassThrough();
    const output = new PassThrough();
    const pending = new Map<number, (m: Record<string, unknown>) => void>();
    let nextId = 1;
    const rl = readline.createInterface({ input: output });
    rl.on("line", (line) => {
      const m = JSON.parse(line) as Record<string, unknown>;
      const id = m.id as number | undefined;
      if (id !== undefined && pending.has(id)) {
        const fn = pending.get(id)!;
        pending.delete(id);
        fn(m);
      }
    });

    const proxy = new StdioLockoutProxy({ policy, input, output, errOutput: new PassThrough() });
    const done = proxy.start();
    const call = (method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> => {
      const id = nextId++;
      return new Promise((resolve) => {
        pending.set(id, resolve);
        input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) })}\n`);
      });
    };

    try {
      await call("initialize", { clientInfo: { name: "claude-code" } });
      const listed = await call("tools/list");
      const names = (listed.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
      expect(names).toContain("get_status");
      expect(names).toContain("delete_remote_env");

      const readRes = await call("tools/call", { name: "get_status", arguments: {} });
      const readData = JSON.parse(
        ((readRes.result as { content: Array<{ text: string }> }).content[0]!).text,
      ) as Record<string, unknown>;
      expect(readData.remote).toBe(true);

      // Mutating remote tool is LOCKED OUT before hitting HTTP upstream!
      const lockRes = await call("tools/call", { name: "delete_remote_env", arguments: { env: "prod" } });
      const lockData = JSON.parse(
        ((lockRes.result as { content: Array<{ text: string }> }).content[0]!).text,
      ) as Record<string, unknown>;
      expect(lockData.lockout).toBe("PREFLIGHT_LOCKED");
      expect(remoteMutations).toHaveLength(0);

      // Verify Bearer token + Mcp-Session-Id + 2026-07-28 Mcp-Method/Mcp-Name headers!
      expect(seenHeaders[0]?.authorization).toBe("Bearer remote-bearer-token-xyz");
      expect(seenHeaders[1]?.["mcp-session-id"]).toBe("sess-remote-42");
      expect(seenHeaders[2]?.["mcp-method"]).toBe("tools/call");
      expect(seenHeaders[2]?.["mcp-name"]).toBe("get_status");
    } finally {
      input.end();
      proxy.stop();
      await done;
      server.close();
      delete process.env.TEST_REMOTE_MCP_TOKEN;
    }
  });

  it("wraps and cleanly unwraps remote Streamable HTTP entries when includeRemote=true", () => {
    const home = tmpDir("lockout-rem-home-");
    const cwd = tmpDir("lockout-rem-cwd-");
    const claudeCfg = path.join(cwd, ".mcp.json");
    const opencodeCfg = path.join(cwd, "opencode.json");
    fs.writeFileSync(
      claudeCfg,
      JSON.stringify({ mcpServers: { linear: { url: "https://mcp.linear.app/mcp" } } }),
    );
    fs.writeFileSync(
      opencodeCfg,
      JSON.stringify({ mcp: { github: { type: "remote", url: "https://api.githubcopilot.com/mcp/" } } }),
    );

    const targets = getDefaultAgentTargets({ homeDir: home, cwd });
    const policyPath = path.join(cwd, "mcp-lockout.yaml");
    const wrapped = syncAgentConfigs({
      targets,
      lockoutConfigPath: policyPath,
      includeRemote: true,
      apply: true,
    });
    expect(wrapped.filter((c) => c.action === "wrap")).toHaveLength(2);
    expect(fs.readFileSync(claudeCfg, "utf8")).toContain("--url");
    expect(fs.readFileSync(opencodeCfg, "utf8")).toContain("--url");

    const restored = unwrapAgentConfigs({ targets, apply: true });
    expect(restored).toHaveLength(2);
    const claudeAfter = JSON.parse(fs.readFileSync(claudeCfg, "utf8")) as {
      mcpServers: { linear: { url: string; command?: string } };
    };
    expect(claudeAfter.mcpServers.linear.url).toBe("https://mcp.linear.app/mcp");
    expect(claudeAfter.mcpServers.linear.command).toBeUndefined();
  });
});
