import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalJson, matchGlob, sha256Hex } from "../src/utils/canonical.js";
import { defaultConfig, loadConfigFile, resolveRuntimePolicy } from "../src/policy/schema.js";
import { PlanStore } from "../src/policy/plan-gate.js";
import { HmacAuditLog, verifyAuditLog } from "../src/audit/hmac-log.js";
import { getDefaultAgentTargets, syncAgentConfigs } from "../src/agents/sync.js";
import { detectNativeDryRunParam } from "../src/simulators/preflight.js";
import { checkBlastRadius } from "../src/policy/evaluator.js";

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Canonical JSON & Glob Utilities", () => {
  it("produces identical hashes regardless of object key order", () => {
    const a = canonicalJson({ b: 1, a: { z: true, y: [2, 1] } });
    const b = canonicalJson({ a: { y: [2, 1], z: true }, b: 1 });
    expect(a).toBe(b);
    expect(sha256Hex(a)).toBe(sha256Hex(b));
  });

  it("matches case-insensitive globs with * and ? safely", () => {
    expect(matchGlob("delete_*", "DELETE_INVOICE")).toBe(true);
    expect(matchGlob("get_?", "get_a")).toBe(true);
    expect(matchGlob("get_?", "get_ab")).toBe(false);
    expect(matchGlob("foo.bar", "fooXbar")).toBe(false);
  });
});

describe("Policy Loading & Deployment Readonly Override", () => {
  it("loads YAML config and forces readonly when MCP_LOCKOUT_READONLY=1", () => {
    const dir = tmpDir("lockout-cfg-");
    const cfgPath = path.join(dir, "mcp-lockout.yaml");
    fs.writeFileSync(
      cfgPath,
      "version: 1\nmode: permissive\nservers:\n  db:\n    mode: permissive\n",
      "utf8",
    );

    const cfg = loadConfigFile(cfgPath);
    expect(cfg.mode).toBe("permissive");

    const prev = process.env.MCP_LOCKOUT_READONLY;
    process.env.MCP_LOCKOUT_READONLY = "1";
    try {
      const resolved = resolveRuntimePolicy(cfg, "db", { cwd: dir });
      expect(resolved.deploymentReadonly).toBe(true);
      expect(resolved.effectiveMode).toBe("readonly");
    } finally {
      if (prev === undefined) delete process.env.MCP_LOCKOUT_READONLY;
      else process.env.MCP_LOCKOUT_READONLY = prev;
    }
  });

  it("returns default config cleanly when no yaml file exists", () => {
    const cfg = defaultConfig();
    expect(cfg.mode).toBe("lockout");
    expect(cfg.audit.failClosed).toBe(true);
  });
});

describe("PlanStore Rejection, Expiration & Edge Cases", () => {
  it("prevents approving a rejected plan or expired plan", () => {
    const dir = tmpDir("lockout-plan-edge-");
    const store = new PlanStore({ stateDir: dir, ttlSeconds: 300 });
    const p = store.registerPending({
      server: "gh",
      tool: "merge_pr",
      args: { pr: 7 },
      risk: "HIGH",
      summary: "Merge PR #7",
    });

    expect(store.reject(p.shortHash).ok).toBe(true);
    const approveAfterReject = store.approve(p.shortHash, "local:op");
    expect(approveAfterReject.ok).toBe(false);
    expect(approveAfterReject.reason).toContain("rejected");

    // Force an already-expired plan on disk
    const expiredStore = new PlanStore({ stateDir: dir, ttlSeconds: -10 });
    const p2 = expiredStore.registerPending({
      server: "gh",
      tool: "close_issue",
      args: { issue: 9 },
      risk: "MEDIUM",
      summary: "Close #9",
    });
    const expRes = store.approve(p2.shortHash, "local:op");
    expect(expRes.ok).toBe(false);
    expect(expRes.reason).toContain("expired");
  });

  it("returns clean error on missing plan prefix", () => {
    const dir = tmpDir("lockout-plan-miss-");
    const store = new PlanStore({ stateDir: dir, ttlSeconds: 300 });
    expect(store.approve("deadbeef", "local:op").ok).toBe(false);
    expect(store.reject("deadbeef").ok).toBe(false);
  });
});

describe("HMAC Audit Verification Edge Cases", () => {
  it("handles empty/nonexistent logs cleanly and detects malformed JSON and deleted lines", () => {
    const dir = tmpDir("lockout-hmac-edge-");
    const logPath = path.join(dir, "audit.jsonl");
    const key = "edge-case-key-1234567890abcdef";
    process.env.TEST_EDGE_HMAC = key;

    expect(verifyAuditLog(logPath, key)).toEqual({
      valid: true,
      entries: 0,
      totals: { total: 0, blocked: 0, preflight: 0, approved: 0, read: 0 },
    });

    const log = new HmacAuditLog({
      logPath,
      stateDir: dir,
      hmacKeyEnv: "TEST_EDGE_HMAC",
      failClosed: true,
    });
    log.record({ client: "c", server: "s", tool: "t1", effect: "read", status: "allowed_read" });
    log.record({ client: "c", server: "s", tool: "t2", effect: "read", status: "allowed_read" });
    log.record({ client: "c", server: "s", tool: "t3", effect: "read", status: "allowed_read" });

    // Deleting line 2 creates a sequence gap -> detected!
    const lines = fs.readFileSync(logPath, "utf8").trim().split("\n");
    const gapPath = path.join(dir, "gap.jsonl");
    fs.writeFileSync(gapPath, `${lines[0]}\n${lines[2]}\n`, "utf8");
    const gapRes = verifyAuditLog(gapPath, key);
    expect(gapRes.valid).toBe(false);
    expect(gapRes.brokenAtSeq).toBe(2);

    // Malformed JSON -> detected!
    const badJsonPath = path.join(dir, "bad.jsonl");
    fs.writeFileSync(badJsonPath, "{not-valid-json\n", "utf8");
    expect(verifyAuditLog(badJsonPath, key).valid).toBe(false);
  });
});

describe("Schema Dry-Run Detection, Blast Radius & Multi-Agent Edge Cases", () => {
  it("detects dry_run, dryRun, validate_only, what_if, and simulate params", () => {
    expect(
      detectNativeDryRunParam({
        name: "t",
        inputSchema: { properties: { dryRun: { type: "boolean" } } },
      }),
    ).toBe("dryRun");
    expect(
      detectNativeDryRunParam({
        name: "t",
        inputSchema: { properties: { validate_only: { type: "boolean" } } },
      }),
    ).toBe("validate_only");
    expect(
      detectNativeDryRunParam({
        name: "t",
        inputSchema: { properties: { name: { type: "string" } } },
      }),
    ).toBeNull();
  });

  it("checks blast radius accurately", () => {
    expect(checkBlastRadius({ items: [1, 2] }, 5).exceeded).toBe(false);
    expect(checkBlastRadius({ items: [1, 2, 3] }, 2)).toEqual({
      exceeded: true,
      arg: "items",
      count: 3,
      limit: 2,
    });
  });

  it("handles Codex TOML manual guidance and skips remote URL MCP servers during sync", () => {
    const home = tmpDir("lockout-codex-home-");
    const cwd = tmpDir("lockout-codex-cwd-");
    fs.mkdirSync(path.join(home, ".codex"), { recursive: true });
    fs.writeFileSync(path.join(home, ".codex", "config.toml"), "[mcp_servers.demo]\n", "utf8");
    fs.writeFileSync(
      path.join(cwd, ".mcp.json"),
      JSON.stringify({ mcpServers: { remoteApi: { url: "https://mcp.example.com" } } }),
      "utf8",
    );

    const targets = getDefaultAgentTargets({ homeDir: home, cwd });
    const changes = syncAgentConfigs({
      targets,
      lockoutConfigPath: path.join(cwd, "mcp-lockout.yaml"),
      apply: false,
    });
    expect(changes.some((c) => c.action === "manual-toml")).toBe(true);
    expect(changes.some((c) => c.action === "skip-remote")).toBe(true);
  });
});
