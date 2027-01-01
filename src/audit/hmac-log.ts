import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { StringDecoder } from "node:string_decoder";
import { canonicalJson } from "../utils/canonical.js";
import { withFileLock, writeFileAtomic } from "../utils/file-lock.js";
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
  | "blocked_taint"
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
  traceparent?: string;
  reason?: string;
  argsRedacted?: unknown;
  prevHmac: string;
  hmac: string;
}

export interface AuditStatusCounts {
  total: number;
  blocked: number;
  preflight: number;
  approved: number;
  read: number;
}

export interface AuditVerifyResult {
  valid: boolean;
  entries: number;
  brokenAtSeq?: number;
  reason?: string;
  totals?: AuditStatusCounts;
}

export interface AuditCheckpoint {
  version: 1;
  logPath: string;
  seq: number;
  hmac: string;
  entries: number;
  updatedAt: string;
  signature: string;
}

export interface AuditCheckpointVerifyResult {
  valid: boolean;
  reason?: string;
  expectedSeq?: number;
  actualSeq?: number;
}

export type HmacKeySource = "env" | "local-file";

const GENESIS_HMAC = "GENESIS";

function classifyStatusBucket(status: string): keyof Omit<AuditStatusCounts, "total"> {
  if (status.startsWith("blocked_")) return "blocked";
  if (status === "preflight_locked" || status === "dry_run_native") return "preflight";
  if (status === "approved_execute" || status === "plan_approved" || status === "permissive_execute") {
    return "approved";
  }
  return "read";
}

export function resolveActor(): string {
  const explicit = process.env.MCP_LOCKOUT_ACTOR?.trim();
  if (explicit) return explicit;
  try {
    return `local:${os.userInfo().username}`;
  } catch {
    return `local:${process.env.USER ?? "unknown"}`;
  }
}

export function getHmacKeyInfo(stateDir: string, envVarName: string): {
  key: string;
  source: HmacKeySource;
} {
  const fromEnv = process.env[envVarName]?.trim();
  if (fromEnv) return { key: fromEnv, source: "env" };

  const keyFile = path.join(stateDir, "audit.key");
  const key = withFileLock(keyFile, () => {
    if (fs.existsSync(keyFile)) {
      return fs.readFileSync(keyFile, "utf8").trim();
    }
    const generated = randomBytes(32).toString("hex");
    writeFileAtomic(keyFile, `${generated}\n`, 0o600);
    return generated;
  });
  return { key, source: "local-file" };
}

export function resolveOrCreateHmacKey(stateDir: string, envVarName: string): string {
  return getHmacKeyInfo(stateDir, envVarName).key;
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

function safeHexEqual(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Reads only the final `limit` non-empty lines of a potentially large JSONL file
 * by scanning backwards in 64 KB chunks (bounded memory/IO).
 */
function readLastJsonLines(filePath: string, limit: number): string[] {
  if (limit <= 0) return [];
  const stat = fs.statSync(filePath);
  if (stat.size === 0) return [];

  const chunkSize = 64 * 1024;
  const fd = fs.openSync(filePath, "r");
  try {
    let pos = stat.size;
    let carry: Buffer = Buffer.alloc(0);
    const collected: string[] = [];

    while (pos > 0 && collected.length < limit) {
      const readLen = Math.min(chunkSize, pos);
      pos -= readLen;
      const buf = Buffer.alloc(readLen);
      fs.readSync(fd, buf, 0, readLen, pos);
      const combined = carry.length > 0 ? Buffer.concat([buf, carry]) : buf;

      let lineEnd = combined.length;
      for (let i = combined.length - 1; i >= 0 && collected.length < limit; i -= 1) {
        if (combined[i] === 0x0a) {
          const lineBuf = combined.subarray(i + 1, lineEnd);
          lineEnd = i;
          const line = lineBuf.toString("utf8").trim();
          if (line) collected.push(line);
        }
      }
      carry = combined.subarray(0, lineEnd);
    }

    if (carry.length > 0 && collected.length < limit) {
      const line = carry.toString("utf8").trim();
      if (line) collected.push(line);
    }

    return collected.reverse();
  } finally {
    fs.closeSync(fd);
  }
}

export class HmacAuditLog {
  private readonly logPath: string;
  private readonly key: string;
  readonly keySource: HmacKeySource;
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
    const info = getHmacKeyInfo(options.stateDir, options.hmacKeyEnv);
    this.key = info.key;
    this.keySource = info.source;
  }

  private readLastLink(): { seq: number; prevHmac: string } {
    if (!fs.existsSync(this.logPath)) {
      return { seq: 0, prevHmac: GENESIS_HMAC };
    }
    const lastLines = readLastJsonLines(this.logPath, 1);
    const lastLine = lastLines[0];
    if (!lastLine) {
      return { seq: 0, prevHmac: GENESIS_HMAC };
    }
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
    traceparent?: string;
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
          ...(input.traceparent ? { traceparent: input.traceparent } : {}),
          ...(input.reason ? { reason: input.reason } : {}),
          ...(input.args !== undefined
            ? { argsRedacted: redactValue(input.args, this.extraRedactKeys) }
            : {}),
          prevHmac,
        };
        const hmac = computeEntryHmac(this.key, prevHmac, body);
        const entry: AuditEntry = { ...body, hmac };
        const fd = fs.openSync(this.logPath, "a", 0o600);
        try {
          fs.writeFileSync(fd, `${JSON.stringify(entry)}\n`, "utf8");
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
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

interface StreamAuditOutcome {
  result: AuditVerifyResult;
  lastSeq: number;
  lastHmac: string;
  anchorHmac: string | null;
}

function streamAuditLog(logPath: string, key: string, anchorSeq?: number): StreamAuditOutcome {
  const emptyTotals: AuditStatusCounts = {
    total: 0,
    blocked: 0,
    preflight: 0,
    approved: 0,
    read: 0,
  };
  if (!fs.existsSync(logPath)) {
    return {
      result: { valid: true, entries: 0, totals: emptyTotals },
      lastSeq: 0,
      lastHmac: GENESIS_HMAC,
      anchorHmac: null,
    };
  }

  const stat = fs.statSync(logPath);
  if (stat.size === 0) {
    return {
      result: { valid: true, entries: 0, totals: emptyTotals },
      lastSeq: 0,
      lastHmac: GENESIS_HMAC,
      anchorHmac: null,
    };
  }

  const chunkSize = 64 * 1024;
  const buf = Buffer.alloc(chunkSize);
  const fd = fs.openSync(logPath, "r");
  let expectedPrev = GENESIS_HMAC;
  let expectedSeq = 1;
  let entriesCount = 0;
  let offset = 0;
  let leftover = "";
  let anchorHmac: string | null = null;
  const totals: AuditStatusCounts = { ...emptyTotals };

  const verifyLine = (rawLine: string): AuditVerifyResult | null => {
    const line = rawLine.trim();
    if (!line) return null;

    let parsed: AuditEntry;
    try {
      parsed = JSON.parse(line) as AuditEntry;
    } catch {
      return {
        valid: false,
        entries: entriesCount,
        brokenAtSeq: expectedSeq,
        reason: `Malformed JSON at line ${expectedSeq}`,
        totals,
      };
    }
    if (parsed.seq !== expectedSeq) {
      return {
        valid: false,
        entries: entriesCount,
        brokenAtSeq: expectedSeq,
        reason: `Sequence gap: expected seq ${expectedSeq}, got ${parsed.seq}`,
        totals,
      };
    }
    if (parsed.prevHmac !== expectedPrev) {
      return {
        valid: false,
        entries: entriesCount,
        brokenAtSeq: parsed.seq,
        reason: `Broken chain link at seq ${parsed.seq}`,
        totals,
      };
    }
    const { hmac, ...body } = parsed;
    const expectedHmac = computeEntryHmac(key, expectedPrev, body);
    if (!safeHexEqual(hmac, expectedHmac)) {
      return {
        valid: false,
        entries: entriesCount,
        brokenAtSeq: parsed.seq,
        reason: `HMAC signature mismatch at seq ${parsed.seq} (entry was tampered)`,
        totals,
      };
    }

    if (anchorSeq !== undefined && parsed.seq === anchorSeq) {
      anchorHmac = hmac;
    }

    expectedPrev = hmac;
    expectedSeq += 1;
    entriesCount += 1;
    totals.total += 1;
    totals[classifyStatusBucket(parsed.status)] += 1;
    return null;
  };

  const decoder = new StringDecoder("utf8");
  try {
    while (offset < stat.size) {
      const toRead = Math.min(chunkSize, stat.size - offset);
      const bytesRead = fs.readSync(fd, buf, 0, toRead, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;

      const chunk = leftover + decoder.write(buf.subarray(0, bytesRead));
      const lines = chunk.split(/\r?\n/);
      leftover = lines.pop() ?? "";

      for (const line of lines) {
        const failure = verifyLine(line);
        if (failure) {
          return {
            result: failure,
            lastSeq: entriesCount,
            lastHmac: expectedPrev,
            anchorHmac,
          };
        }
      }
    }

    const tail = leftover + decoder.end();
    if (tail.trim()) {
      const failure = verifyLine(tail);
      if (failure) {
        return {
          result: failure,
          lastSeq: entriesCount,
          lastHmac: expectedPrev,
          anchorHmac,
        };
      }
    }
  } finally {
    fs.closeSync(fd);
  }

  return {
    result: { valid: true, entries: entriesCount, totals },
    lastSeq: entriesCount,
    lastHmac: expectedPrev,
    anchorHmac,
  };
}

/**
 * Verifies the entire HMAC-SHA256 audit chain in bounded memory using chunked reads,
 * and returns aggregate status counts for accurate dossier KPIs even when displayed rows are truncated.
 */
export function verifyAuditLog(logPath: string, key: string): AuditVerifyResult {
  return streamAuditLog(logPath, key).result;
}

export function tailAuditLog(logPath: string, limit = 20): AuditEntry[] {
  if (!fs.existsSync(logPath)) return [];
  const safeLimit = Math.max(0, Math.floor(limit));
  return readLastJsonLines(logPath, safeLimit).map((l) => JSON.parse(l) as AuditEntry);
}

function signCheckpointBody(key: string, body: Omit<AuditCheckpoint, "signature">): string {
  return createHmac("sha256", key).update(`CHECKPOINT|${canonicalJson(body)}`, "utf8").digest("hex");
}

/**
 * Writes an HMAC-signed checkpoint of the audit log head (`seq` + `hmac`) atomically under
 * the audit log advisory lock to protect against races, truncation, deletion, or rewrite-from-GENESIS.
 */
export function writeAuditCheckpoint(
  logPath: string,
  checkpointPath: string,
  key: string,
): AuditCheckpoint {
  const absLog = path.resolve(logPath);
  const absCp = path.resolve(checkpointPath);
  return withFileLock(absLog, () => {
    const streamed = streamAuditLog(absLog, key);
    if (!streamed.result.valid) {
      throw new Error(`Refusing to checkpoint tampered audit log: ${streamed.result.reason}`);
    }
    const body: Omit<AuditCheckpoint, "signature"> = {
      version: 1,
      logPath: absLog,
      seq: streamed.lastSeq,
      hmac: streamed.lastHmac,
      entries: streamed.result.entries,
      updatedAt: new Date().toISOString(),
    };
    const checkpoint: AuditCheckpoint = {
      ...body,
      signature: signCheckpointBody(key, body),
    };
    writeFileAtomic(absCp, `${JSON.stringify(checkpoint, null, 2)}\n`, 0o600);
    return checkpoint;
  });
}

/**
 * Verifies an audit log against a previously saved HMAC-signed checkpoint in a single streaming pass.
 * Fails if the checkpoint structure/signature is invalid, the log was truncated below checkpoint seq,
 * or the entry at checkpoint seq has a different HMAC (rewrite-from-GENESIS).
 */
export function verifyAuditCheckpoint(
  logPath: string,
  checkpointPath: string,
  key: string,
): AuditCheckpointVerifyResult {
  const absCp = path.resolve(checkpointPath);
  if (!fs.existsSync(absCp)) {
    return { valid: false, reason: `Checkpoint file not found: ${absCp}` };
  }
  let rawCp: unknown;
  try {
    rawCp = JSON.parse(fs.readFileSync(absCp, "utf8"));
  } catch (err) {
    return {
      valid: false,
      reason: `Malformed checkpoint file: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!rawCp || typeof rawCp !== "object" || Array.isArray(rawCp)) {
    return { valid: false, reason: "Invalid checkpoint format: expected JSON object." };
  }
  const cp = rawCp as Partial<AuditCheckpoint>;
  if (
    cp.version !== 1 ||
    typeof cp.logPath !== "string" ||
    typeof cp.seq !== "number" ||
    !Number.isInteger(cp.seq) ||
    cp.seq < 0 ||
    typeof cp.hmac !== "string" ||
    typeof cp.entries !== "number" ||
    typeof cp.updatedAt !== "string" ||
    typeof cp.signature !== "string"
  ) {
    return { valid: false, reason: "Invalid checkpoint schema or missing required fields." };
  }

  const { signature, ...body } = cp as AuditCheckpoint;
  const expectedSig = signCheckpointBody(key, body);
  if (!safeHexEqual(signature, expectedSig)) {
    return { valid: false, reason: "Checkpoint signature mismatch (checkpoint was tampered)." };
  }

  const streamed = streamAuditLog(logPath, key, cp.seq > 0 ? cp.seq : undefined);
  if (!streamed.result.valid) {
    return {
      valid: false,
      expectedSeq: cp.seq,
      actualSeq: streamed.result.entries,
      reason: `Audit chain invalid: ${streamed.result.reason}`,
    };
  }
  if (streamed.result.entries < cp.seq) {
    return {
      valid: false,
      expectedSeq: cp.seq,
      actualSeq: streamed.result.entries,
      reason: `Audit log truncated or reset: checkpoint expects >= ${cp.seq} entries, found ${streamed.result.entries}.`,
    };
  }
  if (cp.seq === 0) {
    return { valid: true, expectedSeq: 0, actualSeq: streamed.result.entries };
  }
  if (!streamed.anchorHmac) {
    return {
      valid: false,
      expectedSeq: cp.seq,
      actualSeq: streamed.result.entries,
      reason: `Checkpoint anchor seq #${cp.seq} not found in audit log.`,
    };
  }
  if (!safeHexEqual(streamed.anchorHmac, cp.hmac)) {
    return {
      valid: false,
      expectedSeq: cp.seq,
      actualSeq: streamed.result.entries,
      reason: `Checkpoint anchor mismatch at seq #${cp.seq}: audit log was rewritten from an earlier point or GENESIS.`,
    };
  }
  return { valid: true, expectedSeq: cp.seq, actualSeq: streamed.result.entries };
}
