import fs from "node:fs";
import path from "node:path";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { withFileLock, writeFileAtomic } from "../utils/file-lock.js";
import { redactValue } from "../security/redactor.js";

export type PlanStatus = "pending" | "approved" | "consumed" | "rejected";

export interface LockoutPlan {
  planHash: string;
  shortHash: string;
  server: string;
  tool: string;
  argsRedacted: unknown;
  risk: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  summary: string;
  status: PlanStatus;
  createdAt: string;
  expiresAt: string;
  approvedAt?: string;
  approvedBy?: string;
  consumedAt?: string;
  rejectedAt?: string;
}

interface PlansFile {
  version: 1;
  plans: Record<string, LockoutPlan>;
}

export const LOCKOUT_HASH_ARG = "_lockout_plan_hash";

export function stripMetaArgs(args: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (k === LOCKOUT_HASH_ARG) continue;
    clean[k] = v;
  }
  return clean;
}

export function computePlanHash(
  server: string,
  tool: string,
  args: Record<string, unknown>,
): string {
  const cleanArgs = stripMetaArgs(args);
  return sha256Hex(canonicalJson({ server, tool, args: cleanArgs }));
}

export class PlanStore {
  private readonly filePath: string;
  private readonly ttlSeconds: number;
  private readonly extraRedactKeys: readonly string[];

  constructor(options: {
    stateDir: string;
    ttlSeconds: number;
    extraRedactKeys?: readonly string[];
  }) {
    this.filePath = path.join(options.stateDir, "plans.json");
    this.ttlSeconds = options.ttlSeconds;
    this.extraRedactKeys = options.extraRedactKeys ?? [];
  }

  private load(): PlansFile {
    if (!fs.existsSync(this.filePath)) {
      return { version: 1, plans: {} };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
    } catch (err) {
      throw new Error(
        `Refusing to continue with corrupt plans store "${this.filePath}": ${err instanceof Error ? err.message : String(err)}. Inspect or remove it explicitly before approving or executing plans.`,
      );
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      typeof (parsed as { plans?: unknown }).plans !== "object" ||
      (parsed as { plans?: unknown }).plans === null ||
      Array.isArray((parsed as { plans?: unknown }).plans)
    ) {
      throw new Error(
        `Refusing to continue with invalid plans store structure in "${this.filePath}".`,
      );
    }
    return parsed as PlansFile;
  }

  private save(data: PlansFile): void {
    writeFileAtomic(this.filePath, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  }

  private isExpired(plan: LockoutPlan, nowMs = Date.now()): boolean {
    return Date.parse(plan.expiresAt) <= nowMs;
  }

  private normalizePrefix(prefix: string): { ok: true; value: string } | { ok: false; reason: string } {
    const clean = prefix.trim().toLowerCase();
    if (!/^[a-f0-9]+$/.test(clean) || clean.length < 6) {
      return {
        ok: false,
        reason: `Plan hash prefix "${prefix}" must be at least 6 hexadecimal characters.`,
      };
    }
    return { ok: true, value: clean };
  }

  registerPending(input: {
    server: string;
    tool: string;
    args: Record<string, unknown>;
    risk: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
    summary: string;
  }): LockoutPlan {
    return withFileLock(this.filePath, () => {
      const data = this.load();
      const planHash = computePlanHash(input.server, input.tool, input.args);
      const now = Date.now();
      const existing = data.plans[planHash];
      if (existing) {
        if (existing.status === "rejected") {
          return existing;
        }
        if (existing.status === "approved" && !this.isExpired(existing, now)) {
          return existing;
        }
      }
      const plan: LockoutPlan = {
        planHash,
        shortHash: planHash.slice(0, 12),
        server: input.server,
        tool: input.tool,
        argsRedacted: redactValue(stripMetaArgs(input.args), this.extraRedactKeys),
        risk: input.risk,
        summary: input.summary,
        status: "pending",
        createdAt: new Date(now).toISOString(),
        expiresAt: new Date(now + this.ttlSeconds * 1000).toISOString(),
      };
      data.plans[planHash] = plan;
      this.save(data);
      return plan;
    });
  }

  findByPrefix(prefix: string): LockoutPlan | null {
    const normalized = this.normalizePrefix(prefix);
    if (!normalized.ok) return null;
    const data = this.load();
    const matches = Object.values(data.plans).filter((p) =>
      p.planHash.toLowerCase().startsWith(normalized.value),
    );
    if (matches.length !== 1) return null;
    return matches[0] ?? null;
  }

  approve(prefix: string, actor: string): { ok: boolean; plan?: LockoutPlan; reason?: string } {
    const normalized = this.normalizePrefix(prefix);
    if (!normalized.ok) return { ok: false, reason: normalized.reason };

    return withFileLock(this.filePath, () => {
      const data = this.load();
      const matches = Object.values(data.plans).filter((p) =>
        p.planHash.toLowerCase().startsWith(normalized.value),
      );
      if (matches.length === 0) {
        return { ok: false, reason: `No plan found matching "${prefix}".` };
      }
      if (matches.length > 1) {
        return { ok: false, reason: `Ambiguous prefix "${prefix}" (${matches.length} matches). Provide more characters.` };
      }
      const plan = matches[0]!;
      if (plan.status === "consumed") {
        return { ok: false, reason: `Plan ${plan.shortHash} was already consumed.` };
      }
      if (plan.status === "rejected") {
        return { ok: false, reason: `Plan ${plan.shortHash} was rejected.` };
      }
      if (this.isExpired(plan)) {
        return { ok: false, reason: `Plan ${plan.shortHash} has expired.` };
      }
      plan.status = "approved";
      plan.approvedAt = new Date().toISOString();
      plan.approvedBy = actor;
      plan.expiresAt = new Date(Date.now() + this.ttlSeconds * 1000).toISOString();
      data.plans[plan.planHash] = plan;
      this.save(data);
      return { ok: true, plan };
    });
  }

  reject(prefix: string): { ok: boolean; plan?: LockoutPlan; reason?: string } {
    const normalized = this.normalizePrefix(prefix);
    if (!normalized.ok) return { ok: false, reason: normalized.reason };

    return withFileLock(this.filePath, () => {
      const data = this.load();
      const matches = Object.values(data.plans).filter((p) =>
        p.planHash.toLowerCase().startsWith(normalized.value),
      );
      if (matches.length !== 1) {
        return { ok: false, reason: `Expected 1 plan for "${prefix}", found ${matches.length}.` };
      }
      const plan = matches[0]!;
      if (plan.status === "consumed") {
        return { ok: false, reason: `Plan ${plan.shortHash} was already consumed and cannot be rejected.` };
      }
      plan.status = "rejected";
      plan.rejectedAt = new Date().toISOString();
      data.plans[plan.planHash] = plan;
      this.save(data);
      return { ok: true, plan };
    });
  }

  /**
   * Attempts to consume a single-use human approval matching the EXACT {server, tool, args} hash.
   * If the caller passed an explicit `_lockout_plan_hash` that does not match the recomputed payload hash,
   * returns `tampered: true` so the proxy logs and blocks a potential prompt-injection parameter swap.
   */
  tryConsumeApproval(
    server: string,
    tool: string,
    args: Record<string, unknown>,
  ): {
    approved: boolean;
    tampered?: boolean;
    plan?: LockoutPlan;
    reason?: string;
  } {
    return withFileLock(this.filePath, () => {
      const expectedHash = computePlanHash(server, tool, args);
      const providedHash =
        typeof args[LOCKOUT_HASH_ARG] === "string"
          ? args[LOCKOUT_HASH_ARG].trim().toLowerCase()
          : undefined;

      if (providedHash) {
        const normalized = this.normalizePrefix(providedHash);
        if (!normalized.ok || !expectedHash.startsWith(normalized.value)) {
          return {
            approved: false,
            tampered: true,
            reason: `Provided _lockout_plan_hash (${providedHash}) does not match actual payload hash (${expectedHash.slice(0, 12)}). Parameters changed after preflight.`,
          };
        }
      }

      const data = this.load();
      const plan = data.plans[expectedHash];
      if (!plan) {
        return { approved: false };
      }
      if (plan.status !== "approved") {
        return {
          approved: false,
          plan,
          reason:
            plan.status === "consumed"
              ? `Plan ${plan.shortHash} was already executed (single-use lockout tag).`
              : `Plan ${plan.shortHash} is currently "${plan.status}", not approved.`,
        };
      }
      if (this.isExpired(plan)) {
        return {
          approved: false,
          plan,
          reason: `Approval for plan ${plan.shortHash} expired at ${plan.expiresAt}.`,
        };
      }

      plan.status = "consumed";
      plan.consumedAt = new Date().toISOString();
      data.plans[expectedHash] = plan;
      this.save(data);
      return { approved: true, plan };
    });
  }

  /**
   * Removes expired pending/approved plans (and optionally settled plans older than maxSettledAgeMs).
   */
  pruneExpired(nowMs = Date.now(), maxSettledAgeMs?: number): number {
    if (!fs.existsSync(this.filePath)) return 0;
    return withFileLock(this.filePath, () => {
      const data = this.load();
      let removed = 0;
      for (const [hash, plan] of Object.entries(data.plans)) {
        const isExpiredOpen =
          (plan.status === "pending" || plan.status === "approved") && this.isExpired(plan, nowMs);
        const settledAt = Date.parse(plan.consumedAt ?? plan.rejectedAt ?? plan.createdAt);
        const isOldSettled =
          maxSettledAgeMs !== undefined &&
          (plan.status === "consumed" || plan.status === "rejected") &&
          nowMs - settledAt > maxSettledAgeMs;
        if (isExpiredOpen || isOldSettled) {
          delete data.plans[hash];
          removed += 1;
        }
      }
      if (removed > 0) {
        this.save(data);
      }
      return removed;
    });
  }

  list(statuses?: readonly PlanStatus[]): LockoutPlan[] {
    const data = this.load();
    const now = Date.now();
    return Object.values(data.plans)
      .filter((p) => {
        if (statuses && !statuses.includes(p.status)) return false;
        if ((p.status === "pending" || p.status === "approved") && this.isExpired(p, now)) {
          return false;
        }
        return true;
      })
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }
}
