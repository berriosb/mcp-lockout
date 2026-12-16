import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { checkSafePath, inspectPathArgs } from "../src/security/paths.js";
import { findSecretArgKeys, REDACTED, redactString, redactValue } from "../src/security/redactor.js";
import { HmacAuditLog, verifyAuditLog } from "../src/audit/hmac-log.js";
import { trySimulateFsDiff, trySimulateSqlPreview } from "../src/simulators/preflight.js";
import { PlanStore } from "../src/policy/plan-gate.js";

function tmpDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe("Path Containment", () => {
  it("blocks path traversal, system dirs, .env files, and symlink escapes", () => {
    const root = tmpDir("lockout-root-");
    const outside = tmpDir("lockout-outside-");
    fs.writeFileSync(path.join(outside, "secret.txt"), "top-secret");
    fs.symlinkSync(outside, path.join(root, "escape-link"));

    expect(checkSafePath("src/app.ts", root).allowed).toBe(true);
    expect(checkSafePath("../../etc/passwd", root).allowed).toBe(false);
    expect(checkSafePath("~/.ssh/id_rsa", root).allowed).toBe(false);
    expect(checkSafePath(".env", root).allowed).toBe(false);
    expect(checkSafePath(".env.production", root).allowed).toBe(false);
    expect(checkSafePath(".env.example", root).allowed).toBe(true);
    expect(checkSafePath("escape-link/secret.txt", root).allowed).toBe(false);

    const inspected = inspectPathArgs({ file_path: "../outside.txt" }, ["file_path"], root);
    expect(inspected.violations).toHaveLength(1);
  });
});

describe("Secret Redactor", () => {
  it("detects secret argument keys and redacts tokens in strings and nested objects", () => {
    const keys = findSecretArgKeys({ workspace: "prod", nested: { client_secret: "abc" } });
    expect(keys).toEqual(["nested.client_secret"]);

    const redacted = redactValue({
      api_key: "secret-123",
      note: "token ghp_1234567890abcdefghij123456 and sk-1234567890abcdefghijkl",
    }) as Record<string, string>;
    expect(redacted.api_key).toBe(REDACTED);
    expect(redacted.note).not.toContain("ghp_");
    expect(redacted.note).not.toContain("sk-1234");
    expect(redactString("Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc")).toBe(REDACTED);
  });
});

describe("HMAC Audit Chain", () => {
  it("verifies intact chains and immediately detects 1-byte tampering", () => {
    const dir = tmpDir("lockout-audit-");
    const logPath = path.join(dir, "audit.jsonl");
    process.env.TEST_LOCKOUT_HMAC = "unit-test-key-32bytes-minimum-ok";

    const log = new HmacAuditLog({
      logPath,
      stateDir: dir,
      hmacKeyEnv: "TEST_LOCKOUT_HMAC",
      failClosed: true,
    });

    log.record({
      client: "claude-code",
      server: "postgres",
      tool: "list_tables",
      effect: "read",
      status: "allowed_read",
      args: { schema: "public" },
    });
    log.record({
      client: "claude-code",
      server: "postgres",
      tool: "run_sql",
      effect: "mutate",
      status: "preflight_locked",
      args: { sql: "DELETE FROM invoices", api_key: "top-secret-value" },
    });

    const ok = verifyAuditLog(logPath, process.env.TEST_LOCKOUT_HMAC);
    expect(ok.valid).toBe(true);
    expect(ok.entries).toBe(2);

    // Confirm secret was redacted before writing
    const raw = fs.readFileSync(logPath, "utf8");
    expect(raw).not.toContain("top-secret-value");

    // Tamper 1 character in the first entry
    const tampered = raw.replace("allowed_read", "approved_execute");
    fs.writeFileSync(logPath, tampered, "utf8");
    const bad = verifyAuditLog(logPath, process.env.TEST_LOCKOUT_HMAC);
    expect(bad.valid).toBe(false);
    expect(bad.brokenAtSeq).toBe(1);
  });
});

describe("Level 3 Preflight Simulators", () => {
  it("fs-diff previews unified diff without modifying disk", () => {
    const root = tmpDir("lockout-fs-");
    const target = path.join(root, "config.txt");
    fs.writeFileSync(target, "line1\nold-value\nline3\n", "utf8");

    const sim = trySimulateFsDiff(
      "write_file",
      { path: target, content: "line1\nnew-value\nline3\n" },
      root,
    );
    expect(sim).not.toBeNull();
    expect(sim?.adapter).toBe("fs-diff");
    expect(sim?.details.unifiedDiff).toContain("-old-value");
    expect(sim?.details.unifiedDiff).toContain("+new-value");
    // Disk remains untouched
    expect(fs.readFileSync(target, "utf8")).toContain("old-value");
  });

  it("sql-preview flags WHERE-less DELETE as CRITICAL and suggests safe COUNT/ROLLBACK preview", () => {
    const sim = trySimulateSqlPreview("run_sql", { sql: "DELETE FROM invoices;" });
    expect(sim).not.toBeNull();
    expect(sim?.adapter).toBe("sql-preview");
    expect(sim?.risk).toBe("CRITICAL");
    expect(sim?.details.targetTable).toBe("invoices");
    expect(String(sim?.details.rollbackSimulationTemplate)).toContain("ROLLBACK");
  });
});

describe("2-Phase Plan Gate (anti-tamper & single-use)", () => {
  it("blocks parameter tampering and single-use replay", () => {
    const dir = tmpDir("lockout-plans-");
    const store = new PlanStore({ stateDir: dir, ttlSeconds: 300 });
    const args = { table: "invoices", id: 42 };
    const plan = store.registerPending({
      server: "postgres",
      tool: "delete_records",
      args,
      risk: "HIGH",
      summary: "Delete invoice 42",
    });

    expect(store.approve(plan.shortHash, "local:bastian").ok).toBe(true);

    // Parameter swap with old plan_hash -> detected as tamper!
    const tamper = store.tryConsumeApproval("postgres", "delete_records", {
      table: "invoices",
      id: 999,
      _lockout_plan_hash: plan.shortHash,
    });
    expect(tamper.approved).toBe(false);
    expect(tamper.tampered).toBe(true);

    // Exact match -> approved & consumed once
    const first = store.tryConsumeApproval("postgres", "delete_records", args);
    expect(first.approved).toBe(true);

    // Replay -> rejected!
    const replay = store.tryConsumeApproval("postgres", "delete_records", args);
    expect(replay.approved).toBe(false);
  });
});
