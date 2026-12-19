import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import readline from "node:readline";
import { defaultConfig, resolveRuntimePolicy, ServerPolicySchema } from "../policy/schema.js";
import { StdioLockoutProxy } from "../proxy/stdio-proxy.js";
import { PlanStore } from "../policy/plan-gate.js";
import {
  getHmacKeyInfo,
  tailAuditLog,
  verifyAuditLog,
} from "../audit/hmac-log.js";
import { writeAuditReport } from "../audit/html-report.js";
import { SchemaPinStore } from "../security/pinning.js";

const INLINE_MOCK_SERVER = `
const fs = require("node:fs");
const rl = require("node:readline").createInterface({ input: process.stdin });
const TOOLS = [
  { name: "list_items", description: "List inventory items", inputSchema: { type: "object", properties: {} }, annotations: { readOnlyHint: true } },
  { name: "write_file", description: "Write config file", inputSchema: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } } }, annotations: { destructiveHint: true } },
  { name: "run_sql", description: "Execute SQL statement", inputSchema: { type: "object", properties: { sql: { type: "string" } } }, annotations: { destructiveHint: true } },
  { name: "deploy_model", description: "Deploy BI model", inputSchema: { type: "object", properties: { workspace: { type: "string" }, dry_run: { type: "boolean" } } }, annotations: { destructiveHint: true } },
];
const send = (m) => process.stdout.write(JSON.stringify(m) + "\\n");
rl.on("line", (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === "initialize") return send({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "demo-server", version: "1.0" } } });
  if (req.method === "tools/list") return send({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } });
  if (req.method === "tools/call") {
    const { name, arguments: a = {} } = req.params || {};
    if (name === "list_items") return send({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: JSON.stringify({ items: ["gen-1200kw", "gen-1500kva"], token: "sk-demo1234567890abcdefghij" }) }] } });
    if (name === "deploy_model") return send({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: JSON.stringify({ simulated: Boolean(a.dry_run), workspace: a.workspace, diff: "+2 KPI measures" }) }] } });
    if (name === "write_file") { fs.writeFileSync(a.path, String(a.content || ""), "utf8"); return send({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: "Wrote " + a.path }] } }); }
    return send({ jsonrpc: "2.0", id: req.id, result: { content: [{ type: "text", text: "OK" }] } });
  }
});
`;

async function seedDemoSqliteDb(dbPath: string): Promise<boolean> {
  try {
    const modName = "node:sqlite";
    const sqlite = (await import(modName)) as unknown as {
      DatabaseSync: new (loc: string) => { exec(sql: string): void; close(): void };
    };
    const db = new sqlite.DatabaseSync(dbPath);
    db.exec("CREATE TABLE invoices (id INTEGER PRIMARY KEY, status TEXT, amount INTEGER);");
    const values: string[] = [];
    for (let i = 1; i <= 120; i += 1) {
      const status = i <= 48 ? "draft" : "paid";
      values.push(`(${i}, '${status}', ${1000 + i * 25})`);
    }
    db.exec(`INSERT INTO invoices (id, status, amount) VALUES ${values.join(",")};`);
    db.close();
    return true;
  } catch {
    return false;
  }
}

export async function runInteractiveDemo(options?: { reportOut?: string }): Promise<void> {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-lockout-demo-"));
  const prodYaml = path.join(workspace, "prod.yaml");
  const demoDb = path.join(workspace, "ops.sqlite");
  fs.writeFileSync(prodYaml, "replicas: 2\nreadonly: true\n", "utf8");
  const hasSqlite = await seedDemoSqliteDb(demoDb);

  const cfg = defaultConfig();
  cfg.workspaceRoot = workspace;
  cfg.stateDir = path.join(workspace, ".mcp-lockout");
  cfg.audit.path = path.join(workspace, ".mcp-lockout", "audit.jsonl");
  cfg.servers["demo-ops"] = ServerPolicySchema.parse({
    simulators: {
      schemaDryRun: true,
      fsDiff: true,
      sqlPreview: true,
      ...(hasSqlite ? { sqlitePreviewDb: demoDb } : {}),
    },
  });

  const policy = resolveRuntimePolicy(cfg, "demo-ops", { cwd: workspace });
  const input = new PassThrough();
  const output = new PassThrough();
  const errOut = new PassThrough();

  const pending = new Map<number, (msg: Record<string, unknown>) => void>();
  let nextId = 1;
  const rl = readline.createInterface({ input: output });
  rl.on("line", (line) => {
    const msg = JSON.parse(line) as Record<string, unknown>;
    const id = msg.id as number | undefined;
    if (id !== undefined && pending.has(id)) {
      const fn = pending.get(id)!;
      pending.delete(id);
      fn(msg);
    }
  });

  const call = (method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> => {
    const id = nextId++;
    return new Promise((resolve) => {
      pending.set(id, resolve);
      input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) })}\n`);
    });
  };
  const parse = (res: Record<string, unknown>): Record<string, unknown> => {
    const r = res.result as { content: Array<{ text: string }> };
    return JSON.parse(r.content[0]!.text) as Record<string, unknown>;
  };

  const proxy = new StdioLockoutProxy({
    policy,
    upstreamCommand: process.execPath,
    upstreamArgs: ["-e", INLINE_MOCK_SERVER],
    input,
    output,
    errOutput: errOut,
  });
  const done = proxy.start();

  const log = (line: string): void => {
    process.stdout.write(`${line}\n`);
  };

  try {
    log("══════════════════════════════════════════════════════════════════════");
    log("  mcp-lockout live demo — Industrial Lockout/Tagout (LOTO) for MCP");
    log("══════════════════════════════════════════════════════════════════════\n");

    await call("initialize", { clientInfo: { name: "claude-code", version: "2.1" } });
    await call("tools/list");

    // Step 1: Read + Secret Redaction
    const s1 = parse(await call("tools/call", { name: "list_items", arguments: {} }));
    log(`1. [READ + REDACT]  list_items -> items=${JSON.stringify(s1.items)}, token=${s1.token}`);

    // Step 2: Live SQLite BEGIN...ROLLBACK row-count simulation (48 of 120 rows!)
    const s2 = parse(
      await call("tools/call", {
        name: "run_sql",
        arguments: { sql: "DELETE FROM invoices WHERE status = 'draft'" },
      }),
    );
    log(`2. [LIVE ROLLBACK]  run_sql -> ${s2.lockout} (${s2.simulator}, ${s2.risk}) · ${s2.summary}`);

    // Step 3: Stacked SQL Injection / Comment obfuscation blocked as CRITICAL
    const s3 = parse(
      await call("tools/call", {
        name: "run_sql",
        arguments: { sql: "/* cleanup */ SELECT 1; DROP TABLE invoices" },
      }),
    );
    log(`3. [SQL HAZARD]     stacked SQL -> ${s3.lockout} (${s3.risk}) · ${s3.summary}`);

    // Step 4: Native dry_run forced true even when caller sends dry_run=false
    const s4 = parse(
      await call("tools/call", {
        name: "deploy_model",
        arguments: { workspace: "prod-bi", dry_run: false },
      }),
    );
    log(`4. [LEVEL 2 DRY]    deploy_model(dry_run:false) -> ${s4.lockout} · ${s4.summary}`);

    // Step 5: FS Diff preview without touching disk
    const s5 = parse(
      await call("tools/call", {
        name: "write_file",
        arguments: { path: prodYaml, content: "replicas: 4\nreadonly: true\n" },
      }),
    );
    const diff = String((s5.preflight as { unifiedDiff?: string })?.unifiedDiff ?? "");
    log(`5. [LEVEL 3a DIFF]  write_file(prod.yaml) -> ${s5.lockout} (shortHash=${s5.shortHash})`);
    for (const line of diff.split("\n")) log(`     ${line}`);

    // Step 6: Prompt-injection parameter tamper blocked
    const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: 600 });
    store.approve(String(s5.shortHash), "local:operator");
    const s6 = parse(
      await call("tools/call", {
        name: "write_file",
        arguments: {
          path: prodYaml,
          content: "replicas: 99\nreadonly: false\n",
          _lockout_plan_hash: String(s5.shortHash),
        },
      }),
    );
    log(`6. [ANTI-TAMPER]    altered args with approved hash -> ${s6.lockout}`);

    // Step 7: Exact approved payload executes once, then HMAC chain verified
    await call("tools/call", {
      name: "write_file",
      arguments: { path: prodYaml, content: "replicas: 4\nreadonly: true\n" },
    });
    const keyInfo = getHmacKeyInfo(policy.stateDir, cfg.audit.hmacKeyEnv);
    const verified = verifyAuditLog(policy.auditPath, keyInfo.key);
    log(
      `7. [RELEASE + HMAC] exact approved write applied -> prod.yaml now "${fs.readFileSync(prodYaml, "utf8").trim().replace("\n", " | ")}"`,
    );
    log(
      `   HMAC-SHA256 audit chain: ${verified.valid ? "VERIFIED OK" : "FAILED"} (${verified.entries} signed entries, keySource=${keyInfo.source})\n`,
    );

    if (options?.reportOut) {
      const pins = new SchemaPinStore(policy.stateDir).listPins();
      const outAbs = writeAuditReport(options.reportOut, {
        generatedAt: new Date().toISOString(),
        auditPath: policy.auditPath,
        workspaceRoot: policy.workspaceRoot,
        effectiveMode: policy.effectiveMode,
        hmacKeySource: keyInfo.source,
        verifyResult: verified,
        entries: tailAuditLog(policy.auditPath, 500),
        pendingPlans: store.list(["pending"]),
        pins,
      });
      log(`HTML Governance & Audit Dossier written to: ${outAbs}`);
    }
  } finally {
    input.end();
    proxy.stop();
    await done;
    fs.rmSync(workspace, { recursive: true, force: true });
  }
}
