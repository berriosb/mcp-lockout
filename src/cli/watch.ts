import readline from "node:readline";
import { PlanStore, type LockoutPlan } from "../policy/plan-gate.js";
import { HmacAuditLog, resolveActor } from "../audit/hmac-log.js";
import type { ResolvedRuntimePolicy } from "../policy/schema.js";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
};

function riskColor(risk: LockoutPlan["risk"]): string {
  if (risk === "CRITICAL" || risk === "HIGH") return ANSI.red;
  if (risk === "MEDIUM") return ANSI.yellow;
  return ANSI.cyan;
}

export async function runWatchConsole(policy: ResolvedRuntimePolicy): Promise<void> {
  const store = new PlanStore({
    stateDir: policy.stateDir,
    ttlSeconds: policy.config.planTtlSeconds,
    extraRedactKeys: policy.config.redactKeys,
  });
  const audit = new HmacAuditLog({
    logPath: policy.auditPath,
    stateDir: policy.stateDir,
    hmacKeyEnv: policy.config.audit.hmacKeyEnv,
    failClosed: policy.config.audit.failClosed,
    extraRedactKeys: policy.config.redactKeys,
  });
  const actor = resolveActor();

  if (!process.stdin.isTTY) {
    const pending = store.list(["pending"]);
    process.stdout.write(
      `[mcp-lockout watch] Non-TTY mode detected. Pending plans: ${pending.length}\n`,
    );
    for (const p of pending) {
      process.stdout.write(`  ${p.shortHash} [${p.risk}] ${p.server}.${p.tool} — ${p.summary}\n`);
    }
    return;
  }

  let cursor = 0;
  let lastRenderKey = "";

  const render = (force = false): LockoutPlan | null => {
    const pending = store.list(["pending"]);
    if (cursor >= pending.length) cursor = 0;
    const current = pending[cursor] ?? null;
    const renderKey = `${pending.length}:${current?.planHash ?? "none"}:${cursor}`;
    if (!force && renderKey === lastRenderKey) return current;
    lastRenderKey = renderKey;

    process.stdout.write("\x1b[2J\x1b[H");
    process.stdout.write(
      `${ANSI.bold}mcp-lockout watch${ANSI.reset} ${ANSI.dim}(operator=${actor} · mode=${policy.effectiveMode} · workspace=${policy.workspaceRoot})${ANSI.reset}\n`,
    );
    process.stdout.write(`${ANSI.dim}${"─".repeat(78)}${ANSI.reset}\n`);

    if (!current) {
      process.stdout.write(
        `\n${ANSI.green}No pending lockout plans.${ANSI.reset} Waiting for agents to trigger preflight...\n\n`,
      );
      process.stdout.write(`${ANSI.dim}Keys: [q] quit${ANSI.reset}\n`);
      return null;
    }

    process.stdout.write(
      `Pending queue: ${cursor + 1}/${pending.length}   Plan: ${ANSI.bold}${current.shortHash}${ANSI.reset}   Risk: ${riskColor(current.risk)}${ANSI.bold}${current.risk}${ANSI.reset}\n`,
    );
    process.stdout.write(`Target:  ${ANSI.cyan}${current.server}.${current.tool}${ANSI.reset}\n`);
    process.stdout.write(`Summary: ${current.summary}\n`);
    process.stdout.write(`Expires: ${ANSI.dim}${current.expiresAt}${ANSI.reset}\n\n`);
    process.stdout.write(`${ANSI.bold}Redacted Arguments:${ANSI.reset}\n`);
    process.stdout.write(`${JSON.stringify(current.argsRedacted, null, 2)}\n\n`);
    process.stdout.write(
      `${ANSI.green}[a] Approve (single-use)${ANSI.reset}   ${ANSI.red}[r] Reject${ANSI.reset}   ${ANSI.yellow}[n] Next${ANSI.reset}   ${ANSI.dim}[q] Quit${ANSI.reset}\n`,
    );
    return current;
  };

  readline.emitKeypressEvents(process.stdin);
  process.stdin.setRawMode(true);
  render(true);

  const timer = setInterval(() => {
    render(false);
  }, 500);

  await new Promise<void>((resolve) => {
    const cleanup = (): void => {
      clearInterval(timer);
      if (process.stdin.isTTY) process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stdout.write("\n");
      resolve();
    };

    process.stdin.on("keypress", (_str, key: { name?: string; ctrl?: boolean }) => {
      if ((key.ctrl && key.name === "c") || key.name === "q") {
        cleanup();
        return;
      }
      const pending = store.list(["pending"]);
      const current = pending[cursor];
      if (!current) return;

      if (key.name === "n") {
        cursor = (cursor + 1) % pending.length;
        render(true);
      } else if (key.name === "a") {
        const res = store.approve(current.shortHash, actor);
        if (res.ok && res.plan) {
          audit.record({
            actor,
            client: "mcp-lockout-watch",
            server: res.plan.server,
            tool: res.plan.tool,
            effect: "governance",
            status: "plan_approved",
            planHash: res.plan.planHash,
            reason: `Approved via interactive watch console by ${actor}`,
          });
        }
        render(true);
      } else if (key.name === "r") {
        const res = store.reject(current.shortHash);
        if (res.ok && res.plan) {
          audit.record({
            actor,
            client: "mcp-lockout-watch",
            server: res.plan.server,
            tool: res.plan.tool,
            effect: "governance",
            status: "plan_rejected",
            planHash: res.plan.planHash,
            reason: `Rejected via interactive watch console by ${actor}`,
          });
        }
        render(true);
      }
    });
  });
}
