import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { defaultConfig, resolveRuntimePolicy } from "../src/policy/schema.js";
import { StdioLockoutProxy } from "../src/proxy/stdio-proxy.js";
import { PlanStore } from "../src/policy/plan-gate.js";
import { resolveOrCreateHmacKey, verifyAuditLog } from "../src/audit/hmac-log.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MOCK_SERVER = path.join(__dirname, "fixtures", "mock-mcp-server.mjs");

class TestRpcClient {
  private readonly input = new PassThrough();
  private readonly output = new PassThrough();
  private readonly err = new PassThrough();
  private readonly pending = new Map<number, (msg: Record<string, unknown>) => void>();
  private nextId = 1;
  readonly proxy: StdioLockoutProxy;

  constructor(policy: ReturnType<typeof resolveRuntimePolicy>, mutationLogPath: string) {
    this.proxy = new StdioLockoutProxy({
      policy,
      upstreamCommand: process.execPath,
      upstreamArgs: [MOCK_SERVER, "--log", mutationLogPath],
      input: this.input,
      output: this.output,
      errOutput: this.err,
    });

    const rl = readline.createInterface({ input: this.output });
    rl.on("line", (line) => {
      const msg = JSON.parse(line) as Record<string, unknown>;
      const id = msg.id as number | undefined;
      if (id !== undefined && this.pending.has(id)) {
        const resolve = this.pending.get(id)!;
        this.pending.delete(id);
        resolve(msg);
      }
    });
  }

  start(): Promise<number> {
    return this.proxy.start();
  }

  call(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.pending.set(id, resolve);
      this.input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) })}\n`);
    });
  }

  close(): void {
    this.input.end();
    this.proxy.stop();
  }
}

function parseToolPayload(res: Record<string, unknown>): Record<string, unknown> {
  const result = res.result as { content: Array<{ text: string }> };
  return JSON.parse(result.content[0]!.text) as Record<string, unknown>;
}

describe("StdioLockoutProxy End-to-End", () => {
  it("enforces LOTO across read-only, native dry_run, fs-diff, sql-preview, 2-phase approval, and HMAC audit", async () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "lockout-e2e-"));
    const mutationLog = path.join(workspace, "upstream-mutations.jsonl");
    const targetFile = path.join(workspace, "hello.txt");
    fs.writeFileSync(targetFile, "original-line\n", "utf8");

    const cfg = defaultConfig();
    cfg.workspaceRoot = workspace;
    cfg.stateDir = path.join(workspace, ".mcp-lockout");
    cfg.audit.path = path.join(workspace, ".mcp-lockout", "audit.jsonl");
    cfg.servers.demo = {
      args: [],
      env: {},
      allowTools: [],
      denyTools: ["secret_nuke_*"],
      readOnlyTools: [],
      mutatingTools: [],
      blockedTools: [],
      pathArgs: ["path"],
      blockSecretArgs: true,
      simulators: { schemaDryRun: true, fsDiff: true, sqlPreview: true },
      blastRadius: { maxArrayItems: 3 },
    };

    const policy = resolveRuntimePolicy(cfg, "demo", { cwd: workspace });
    const client = new TestRpcClient(policy, mutationLog);
    const done = client.start();

    try {
      // 1. Initialize & tools/list hides denied tools and exposes lockout_health
      await client.call("initialize", { clientInfo: { name: "claude-code", version: "1.0" } });
      const listed = await client.call("tools/list");
      const tools = (listed.result as { tools: Array<{ name: string; description: string }> }).tools;
      const names = tools.map((t) => t.name);
      expect(names).toContain("list_items");
      expect(names).toContain("lockout_health");
      expect(names).not.toContain("secret_nuke_all");

      // 2. Read-only tool passes through and redacts leaked API key in response
      const readRes = await client.call("tools/call", { name: "list_items", arguments: {} });
      const readPayload = parseToolPayload(readRes);
      expect(readPayload.items).toEqual(["alpha", "beta"]);
      expect(readPayload.leaked).toBe("[REDACTED]");

      // 3. Level 2: Native dry_run forced to true even when caller asks for dry_run: false
      const deployPre = await client.call("tools/call", {
        name: "deploy_model",
        arguments: { workspace: "prod-bi", dry_run: false },
      });
      const deployPayload = parseToolPayload(deployPre);
      expect(deployPayload.lockout).toBe("PREFLIGHT_LOCKED");
      expect(deployPayload.simulator).toBe("schema-dryrun");
      expect(deployPayload.simulationLevel).toBe(2);
      // Upstream only received dry_run: true!
      const execLines1 = fs.readFileSync(mutationLog, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(execLines1).toHaveLength(1);
      expect(execLines1[0].dry_run).toBe(true);

      // 4. Level 3a: fs-diff previews diff and keeps file untouched until human approves
      const writePre = await client.call("tools/call", {
        name: "write_file",
        arguments: { path: targetFile, content: "updated-line\n" },
      });
      const writePayload = parseToolPayload(writePre);
      expect(writePayload.lockout).toBe("PREFLIGHT_LOCKED");
      expect(writePayload.simulator).toBe("fs-diff");
      expect(fs.readFileSync(targetFile, "utf8")).toBe("original-line\n");

      // Approve exact plan out-of-band, then retry exact same call -> executes!
      const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: 600 });
      expect(store.approve(String(writePayload.shortHash), "local:operator").ok).toBe(true);

      const writeApplied = await client.call("tools/call", {
        name: "write_file",
        arguments: { path: targetFile, content: "updated-line\n" },
      });
      expect((writeApplied.result as { isError?: boolean }).isError).not.toBe(true);
      expect(fs.readFileSync(targetFile, "utf8")).toBe("updated-line\n");

      // 5. Level 3b: SQL DELETE without WHERE flagged CRITICAL and blocked from upstream
      const sqlPre = await client.call("tools/call", {
        name: "run_sql",
        arguments: { sql: "DELETE FROM invoices" },
      });
      const sqlPayload = parseToolPayload(sqlPre);
      expect(sqlPayload.lockout).toBe("PREFLIGHT_LOCKED");
      expect(sqlPayload.simulator).toBe("sql-preview");
      expect(sqlPayload.risk).toBe("CRITICAL");

      // 6. Blast radius cap blocks >3 array items
      const blastRes = await client.call("tools/call", {
        name: "delete_records",
        arguments: { ids: ["1", "2", "3", "4"] },
      });
      expect(parseToolPayload(blastRes).lockout).toBe("BLOCKED_BLAST_RADIUS");

      // 7. Path traversal blocked before touching upstream
      const travRes = await client.call("tools/call", {
        name: "write_file",
        arguments: { path: "/etc/passwd", content: "nope" },
      });
      expect(parseToolPayload(travRes).lockout).toBe("BLOCKED_PATH_BOUNDARY");

      // 8. lockout_health reports intact HMAC chain
      const healthRes = await client.call("tools/call", { name: "lockout_health", arguments: {} });
      const health = parseToolPayload(healthRes);
      expect(health.auditChainValid).toBe(true);
      expect(Number(health.auditEntries)).toBeGreaterThanOrEqual(6);

      const key = resolveOrCreateHmacKey(policy.stateDir, cfg.audit.hmacKeyEnv);
      expect(verifyAuditLog(policy.auditPath, key).valid).toBe(true);
    } finally {
      client.close();
      await done;
    }
  });

  it("blocks all mutations under deployment --readonly kill switch", async () => {
    const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "lockout-ro-"));
    const mutationLog = path.join(workspace, "mutations.jsonl");
    const cfg = defaultConfig();
    cfg.workspaceRoot = workspace;
    cfg.stateDir = path.join(workspace, ".mcp-lockout");
    cfg.audit.path = path.join(workspace, ".mcp-lockout", "audit.jsonl");

    const policy = resolveRuntimePolicy(cfg, "demo", { cwd: workspace, readonlyFlag: true });
    const client = new TestRpcClient(policy, mutationLog);
    const done = client.start();

    try {
      await client.call("initialize", { clientInfo: { name: "opencode" } });
      // Mutating tools hidden in tools/list under readonly
      const listed = await client.call("tools/list");
      const names = (listed.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
      expect(names).toContain("list_items");
      expect(names).not.toContain("delete_records");

      // Direct call still blocked fail-closed
      const blocked = await client.call("tools/call", {
        name: "delete_records",
        arguments: { ids: ["1"] },
      });
      expect(parseToolPayload(blocked).lockout).toBe("BLOCKED_READONLY");
      expect(fs.existsSync(mutationLog)).toBe(false);
    } finally {
      client.close();
      await done;
    }
  });
});
