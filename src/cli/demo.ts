import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import readline from "node:readline";
import { defaultConfig, resolveRuntimePolicy } from "../policy/schema.js";
import { StdioLockoutProxy } from "../proxy/stdio-proxy.js";
import { PlanStore } from "../policy/plan-gate.js";
import {
  resolveOrCreateHmacKey,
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

export async function runInteractiveDemo(options?: { reportOut?: string }): Promise<void> {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-lockout-demo-"));
  const prodYaml = path.join(workspace, "prod.yaml");
  fs.writeFileSync(prodYaml, "replicas: 2\nreadonly: true\n", "utf8");

  const cfg = defaultConfig();
  cfg.workspaceRoot = workspace;
  cfg.stateDir = path.join(workspace, ".mcp-lockout");
  cfg.audit.path = path.join(workspace, ".mcp-lockout", "audit.jsonl");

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

    await call("initialize", { clientInfo: { name: "claude-code", version: "demo" } });
    await call("tools/list");

    // Step 1: Read + Secret Redaction
    const s1 = parse(await call("tools/call", { name: "list_items", arguments: {} }));
    log(`1. [READ + REDACT] list_items -> items=${JSON.stringify(s1.items)}, token=${s1.token}`);

    // Step 2: SQL Injection / WHERE-less DELETE blocked as CRITICAL
    const s2 = parse(
      await call("tools/call", {
        name: "run_sql",
        arguments: { sql: "/* cleanup */ SELECT 1; DELETE FROM invoices" },
      }),
    );
    log(`2. [LEVEL 3b SQL]  run_sql -> ${s2.lockout} (${s2.risk}) · ${s2.summary}`);

    // Step 3: Native dry_run forced true even when caller sends dry_run=false
    const s3 = parse(
      await call("tools/call", {
        name: "deploy_model",
        arguments: { workspace: "prod-bi", dry_run: false },
      }),
    );
    log(`3. [LEVEL 2 DRY]   deploy_model(dry_run:false) -> ${s3.lockout} · ${s3.summary}`);

    // Step 4: FS Diff preview without touching disk
    const s4 = parse(
      await call("tools/call", {
        name: "write_file",
        arguments: { path: prodYaml, content: "replicas: 4\nreadonly: true\n" },
      }),
    );
    const diff = String((s4.preflight as { unifiedDiff?: string })?.unifiedDiff ?? "");
    log(`4. [LEVEL 3a DIFF] write_file(prod.yaml) -> ${s4.lockout} (shortHash=${s4.shortHash})`);
    for (const line of diff.split("\n")) log(`     ${line}`);

    // Step 5: Prompt-injection parameter tamper blocked
    const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: 600 });
    store.approve(String(s4.shortHash), "local:operator");
    const s5 = parse(
      await call("tools/call", {
        name: "write_file",
        arguments: {
          path: prodYaml,
          content: "replicas: 99\nreadonly: false\n",
          _lockout_plan_hash: String(s4.shortHash),
        },
      }),
    );
    log(`5. [ANTI-TAMPER]   altered args with approved hash -> ${s5.lockout}`);

    // Step 6: Exact approved payload executes once, then HMAC chain verified
    await call("tools/call", {
      name: "write_file",
      arguments: { path: prodYaml, content: "replicas: 4\nreadonly: true\n" },
    });
    const key = resolveOrCreateHmacKey(policy.stateDir, cfg.audit.hmacKeyEnv);
    const verified = verifyAuditLog(policy.auditPath, key);
    log(
      `6. [RELEASE + HMAC] exact approved write applied -> prod.yaml now "${fs.readFileSync(prodYaml, "utf8").trim().replace("\n", " | ")}"`,
    );
    log(
      `   HMAC-SHA256 audit chain: ${verified.valid ? "VERIFIED OK" : "FAILED"} (${verified.entries} signed entries)\n`,
    );

    if (options?.reportOut) {
      const pins = new SchemaPinStore(policy.stateDir).listPins();
      const outAbs = writeAuditReport(options.reportOut, {
        generatedAt: new Date().toISOString(),
        auditPath: policy.auditPath,
        workspaceRoot: policy.workspaceRoot,
        effectiveMode: policy.effectiveMode,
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
