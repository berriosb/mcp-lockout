import { createHmac, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { canonicalJson } from "../utils/canonical.js";
import { withFileLock } from "../utils/file-lock.js";
import { redactValue } from "../security/redactor.js";

export type AuditStatus =
  | "allowed_read"
  | "dry_run_native"
  | "preflight_locked"
  | "approved_execute"
  | "permissive_execute"
  | "plan_approved"
  | "plan_rejected"
  | "blocked_readonly"
  | "blocked_policy"
  | "blocked_path"
  | "blocked_secret"
  | "blocked_tamper"
  | "blocked_rug_pull"
  | "blocked_elicitation_declined"
  | "blocked_blast_radius"
  | "upstream_error";

export interface AuditEntry {
  seq: number;
  ts: string;
  actor: string;
  client: string;
  server: string;
  tool: string;
  effect: "read" | "mutate" | "governance";
  status: AuditStatus;
  planHash?: string;
  reason?: string;
  argsRedacted?: unknown;
  prevHmac: string;
  hmac: string;
}

export interface AuditVerifyResult {
  valid: boolean;
  entries: number;
  brokenAtSeq?: number;
  reason?: string;
}

const GENESIS_HMAC = "GENESIS";

export function resolveActor(): string {
  const explicit = process.env.MCP_LOCKOUT_ACTOR?.trim();
  if (explicit) return explicit;
  try {
    return `local:${os.userInfo().username}`;
  } catch {
    return `local:${process.env.USER ?? "unknown"}`;
  }
}

export function resolveOrCreateHmacKey(stateDir: string, envVarName: string): string {
  const fromEnv = process.env[envVarName]?.trim();
  if (fromEnv) return fromEnv;

  const keyFile = path.join(stateDir, "audit.key");
  return withFileLock(keyFile, () => {
    if (fs.existsSync(keyFile)) {
      return fs.readFileSync(keyFile, "utf8").trim();
    }
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const generated = randomBytes(32).toString("hex");
    fs.writeFileSync(keyFile, `${generated}\n`, { encoding: "utf8", mode: 0o600 });
    return generated;
  });
}

function computeEntryHmac(
  key: string,
  prevHmac: string,
  body: Omit<AuditEntry, "hmac">,
): string {
  return createHmac("sha256", key)
    .update(`${prevHmac}|${canonicalJson(body)}`, "utf8")
    .digest("hex");
}

export class HmacAuditLog {
  private readonly logPath: string;
  private readonly key: string;
  private readonly failClosed: boolean;
  private readonly extraRedactKeys: readonly string[];

  constructor(options: {
    logPath: string;
    stateDir: string;
    hmacKeyEnv: string;
    failClosed: boolean;
    extraRedactKeys?: readonly string[];
  }) {
    this.logPath = options.logPath;
    this.failClosed = options.failClosed;
    this.extraRedactKeys = options.extraRedactKeys ?? [];
    this.key = resolveOrCreateHmacKey(options.stateDir, options.hmacKeyEnv);
  }

  private readLastLink(): { seq: number; prevHmac: string } {
    if (!fs.existsSync(this.logPath)) {
      return { seq: 0, prevHmac: GENESIS_HMAC };
    }
    const raw = fs.readFileSync(this.logPath, "utf8").trim();
    if (!raw) {
      return { seq: 0, prevHmac: GENESIS_HMAC };
    }
    const lines = raw.split("\n");
    const lastLine = lines[lines.length - 1];
    if (!lastLine) return { seq: 0, prevHmac: GENESIS_HMAC };
    const last = JSON.parse(lastLine) as AuditEntry;
    return { seq: last.seq, prevHmac: last.hmac };
  }

  record(input: {
    actor?: string;
    client: string;
    server: string;
    tool: string;
    effect: "read" | "mutate" | "governance";
    status: AuditStatus;
    planHash?: string;
    reason?: string;
    args?: unknown;
  }): AuditEntry | null {
    try {
      return withFileLock(this.logPath, () => {
        fs.mkdirSync(path.dirname(this.logPath), { recursive: true, mode: 0o700 });
        const { seq, prevHmac } = this.readLastLink();
        const body: Omit<AuditEntry, "hmac"> = {
          seq: seq + 1,
          ts: new Date().toISOString(),
          actor: input.actor ?? resolveActor(),
          client: input.client,
          server: input.server,
          tool: input.tool,
          effect: input.effect,
          status: input.status,
          ...(input.planHash ? { planHash: input.planHash } : {}),
          ...(input.reason ? { reason: input.reason } : {}),
          ...(input.args !== undefined
            ? { argsRedacted: redactValue(input.args, this.extraRedactKeys) }
            : {}),
          prevHmac,
        };
        const hmac = computeEntryHmac(this.key, prevHmac, body);
        const entry: AuditEntry = { ...body, hmac };
        fs.appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, {
          encoding: "utf8",
          mode: 0o600,
        });
        return entry;
      });
    } catch (err) {
      if (this.failClosed) {
        throw new Error(
          `Audit log write failed under fail-closed policy (${this.logPath}): ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
      return null;
    }
  }

  verify(): AuditVerifyResult {
    return verifyAuditLog(this.logPath, this.key);
  }
}

export function verifyAuditLog(logPath: string, key: string): AuditVerifyResult {
  if (!fs.existsSync(logPath)) {
    return { valid: true, entries: 0 };
  }
  const raw = fs.readFileSync(logPath, "utf8").trim();
  if (!raw) {
    return { valid: true, entries: 0 };
  }
  const lines = raw.split("\n");
  let expectedPrev = GENESIS_HMAC;
  let expectedSeq = 1;

  for (const line of lines) {
    let parsed: AuditEntry;
    try {
      parsed = JSON.parse(line) as AuditEntry;
    } catch {
      return {
        valid: false,
        entries: expectedSeq - 1,
        brokenAtSeq: expectedSeq,
        reason: `Malformed JSON at line ${expectedSeq}`,
      };
    }
    if (parsed.seq !== expectedSeq) {
      return {
        valid: false,
        entries: lines.length,
        brokenAtSeq: expectedSeq,
        reason: `Sequence gap: expected seq ${expectedSeq}, got ${parsed.seq}`,
      };
    }
    if (parsed.prevHmac !== expectedPrev) {
      return {
        valid: false,
        entries: lines.length,
        brokenAtSeq: parsed.seq,
        reason: `Broken chain link at seq ${parsed.seq}`,
      };
    }
    const { hmac, ...body } = parsed;
    const expectedHmac = computeEntryHmac(key, expectedPrev, body);
    if (hmac !== expectedHmac) {
      return {
        valid: false,
        entries: lines.length,
        brokenAtSeq: parsed.seq,
        reason: `HMAC signature mismatch at seq ${parsed.seq} (entry was tampered)`,
      };
    }
    expectedPrev = hmac;
    expectedSeq += 1;
  }

  return { valid: true, entries: lines.length };
}

export function tailAuditLog(logPath: string, limit = 20): AuditEntry[] {
  if (!fs.existsSync(logPath)) return [];
  const raw = fs.readFileSync(logPath, "utf8").trim();
  if (!raw) return [];
  const lines = raw.split("\n");
  return lines.slice(-limit).map((l) => JSON.parse(l) as AuditEntry);
}
