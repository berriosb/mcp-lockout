#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  loadConfigFile,
  resolveRuntimePolicy,
} from "./policy/schema.js";
import { PlanStore } from "./policy/plan-gate.js";
import {
  HmacAuditLog,
  resolveActor,
  resolveOrCreateHmacKey,
  tailAuditLog,
  verifyAuditLog,
} from "./audit/hmac-log.js";
import { writeAuditReport } from "./audit/html-report.js";
import { SchemaPinStore } from "./security/pinning.js";
import { StdioLockoutProxy } from "./proxy/stdio-proxy.js";
import {
  buildStarterYaml,
  discoverServers,
  getDefaultAgentTargets,
  syncAgentConfigs,
  unwrapAgentConfigs,
} from "./agents/sync.js";
import { runWatchConsole } from "./cli/watch.js";
import { runInteractiveDemo } from "./cli/demo.js";

const HELP = `mcp-lockout — Industrial Lockout/Tagout (LOTO) proxy & multi-agent MCP router

Usage:
  mcp-lockout wrap [--config <file>] [--server <name>] [--readonly] -- <cmd> [args...]
  mcp-lockout wrap --url <https://...> [--auth-env <ENV_VAR>] [--config <file>] [--server <name>] [--readonly]
  mcp-lockout demo [--report <audit-report.html>]
  mcp-lockout watch [--config <file>]
  mcp-lockout init [--out mcp-lockout.yaml] [--apply]
  mcp-lockout sync [--config mcp-lockout.yaml] [--bin <mcp-lockout|npx>] [--include-remote] [--apply]
  mcp-lockout unwrap [--apply]
  mcp-lockout pending [--config <file>]
  mcp-lockout approve <plan-hash-prefix> [--config <file>]
  mcp-lockout reject <plan-hash-prefix> [--config <file>]
  mcp-lockout pin <list|reset> [server] [--config <file>]
  mcp-lockout audit <verify|tail|report> [--limit 20] [--out <file.html>] [--config <file>]
  mcp-lockout status [--config <file>]

Environment:
  MCP_LOCKOUT_READONLY=1    Deployment-level kill switch (blocks ALL mutations)
  MCP_LOCKOUT_HMAC_KEY      HMAC signing key for tamper-evident audit chain
  MCP_LOCKOUT_ACTOR         Override actor attribution in audit logs
`;

function parseFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const cmd = argv[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    process.stdout.write(HELP);
    process.exit(0);
  }

  if (cmd === "demo") {
    const reportOut = parseFlagValue(argv.slice(1), "--report");
    await runInteractiveDemo({ reportOut });
    return;
  }

  if (cmd === "watch") {
    const configPath = parseFlagValue(argv.slice(1), "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "watch");
    await runWatchConsole(policy);
    return;
  }

  if (cmd === "wrap") {
    const sep = argv.indexOf("--");
    const ownArgs = sep === -1 ? argv.slice(1) : argv.slice(1, sep);
    const upstreamUrl = parseFlagValue(ownArgs, "--url");
    const authEnv = parseFlagValue(ownArgs, "--auth-env");
    const configPath = parseFlagValue(ownArgs, "--config");
    const readonlyFlag = hasFlag(ownArgs, "--readonly");

    if (upstreamUrl) {
      let defaultName = "remote-mcp";
      try {
        defaultName = new URL(upstreamUrl).hostname.replace(/[^a-zA-Z0-9_-]/g, "-");
      } catch {
        // fallback
      }
      const serverName = parseFlagValue(ownArgs, "--server") ?? defaultName;
      const config = loadConfigFile(configPath);
      const policy = resolveRuntimePolicy(config, serverName, { readonlyFlag });
      const proxy = new StdioLockoutProxy({
        policy,
        upstreamUrl,
        upstreamAuthEnv: authEnv,
      });
      const exitCode = await proxy.start();
      process.exit(exitCode);
    }

    if (sep === -1 || sep + 1 >= argv.length) {
      process.stderr.write(
        "Error: `mcp-lockout wrap` requires either `--url <https://...>` or `-- <upstream-command> [args...]`\n",
      );
      process.exit(2);
    }
    const upstreamCmd = argv[sep + 1]!;
    const upstreamArgs = argv.slice(sep + 2);
    const serverName = parseFlagValue(ownArgs, "--server") ?? path.basename(upstreamCmd);

    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, serverName, { readonlyFlag });

    const proxy = new StdioLockoutProxy({
      policy,
      upstreamCommand: upstreamCmd,
      upstreamArgs,
    });
    const exitCode = await proxy.start();
    process.exit(exitCode);
  }

  if (cmd === "init") {
    const subArgs = argv.slice(1);
    const outPath = path.resolve(parseFlagValue(subArgs, "--out") ?? "mcp-lockout.yaml");
    const apply = hasFlag(subArgs, "--apply");
    const targets = getDefaultAgentTargets();
    const discovered = discoverServers(targets);
    const yamlText = buildStarterYaml(discovered);

    if (!apply) {
      process.stdout.write(
        `[DRY-RUN] Discovered ${discovered.length} MCP server(s) across ${targets.filter((t) => t.exists).length} detected agent config(s).\n`,
      );
      process.stdout.write(`Would write policy to: ${outPath}\n\n${yamlText}\n`);
      process.stdout.write(`Re-run with \`mcp-lockout init --apply\` to write this file.\n`);
      return;
    }

    fs.writeFileSync(outPath, yamlText, "utf8");
    process.stdout.write(`Wrote ${outPath} (${discovered.length} discovered server(s)).\n`);
    return;
  }

  if (cmd === "sync") {
    const subArgs = argv.slice(1);
    const configPath = parseFlagValue(subArgs, "--config") ?? "mcp-lockout.yaml";
    const bin = parseFlagValue(subArgs, "--bin") ?? "npx";
    const includeRemote = hasFlag(subArgs, "--include-remote");
    const apply = hasFlag(subArgs, "--apply");
    const targets = getDefaultAgentTargets();
    const changes = syncAgentConfigs({
      targets,
      lockoutConfigPath: configPath,
      lockoutBin: bin,
      includeRemote,
      apply,
    });

    if (changes.length === 0) {
      process.stdout.write("No local MCP agent configurations found to sync.\n");
      return;
    }

    const modeTag = apply ? "[APPLIED]" : "[DRY-RUN]";
    for (const c of changes) {
      process.stdout.write(`${modeTag} ${c.agentId} :: ${c.serverName} -> ${c.action}\n`);
      if (c.before) process.stdout.write(`  - before: ${c.before}\n`);
      if (c.after) process.stdout.write(`  + after:  ${c.after}\n`);
    }
    if (!apply) {
      process.stdout.write("\nNo files modified. Re-run with `--apply` to wrap agent configs (backups saved as *.lockout.bak).\n");
    }
    return;
  }

  if (cmd === "unwrap") {
    const subArgs = argv.slice(1);
    const apply = hasFlag(subArgs, "--apply");
    const targets = getDefaultAgentTargets();
    const changes = unwrapAgentConfigs({ targets, apply });
    const modeTag = apply ? "[APPLIED]" : "[DRY-RUN]";
    if (changes.length === 0) {
      process.stdout.write("No wrapped MCP entries found.\n");
      return;
    }
    for (const c of changes) {
      process.stdout.write(`${modeTag} ${c.agentId} :: ${c.serverName} -> restored\n`);
      if (c.after) process.stdout.write(`  + ${c.after}\n`);
    }
    if (!apply) {
      process.stdout.write("\nNo files modified. Re-run with `--apply` to restore original agent configs.\n");
    }
    return;
  }

  if (cmd === "pin") {
    const sub = argv[1];
    const subArgs = argv.slice(2);
    const configPath = parseFlagValue(subArgs, "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli");
    const pinStore = new SchemaPinStore(policy.stateDir);

    if (sub === "list") {
      const pins = pinStore.listPins();
      const servers = Object.keys(pins);
      if (servers.length === 0) {
        process.stdout.write("No tool schemas pinned yet.\n");
        return;
      }
      for (const srv of servers) {
        const tools = pins[srv] ?? {};
        process.stdout.write(`[${srv}] (${Object.keys(tools).length} pinned tools)\n`);
        for (const [tool, rec] of Object.entries(tools)) {
          process.stdout.write(`  ${tool}  sha256=${rec.sha256.slice(0, 12)}  pinnedAt=${rec.pinnedAt}\n`);
        }
      }
      return;
    }

    if (sub === "reset") {
      const targetServer = subArgs[0] && !subArgs[0].startsWith("-") ? subArgs[0] : undefined;
      const cleared = pinStore.resetServer(targetServer);
      process.stdout.write(
        targetServer
          ? `Cleared ${cleared} schema pin(s) for server "${targetServer}".\n`
          : `Cleared ${cleared} schema pin(s) across all servers.\n`,
      );
      return;
    }

    process.stderr.write("Usage: mcp-lockout pin <list|reset> [server]\n");
    process.exit(2);
  }

  if (cmd === "pending") {
    const configPath = parseFlagValue(argv.slice(1), "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli");
    const store = new PlanStore({
      stateDir: policy.stateDir,
      ttlSeconds: config.planTtlSeconds,
      extraRedactKeys: config.redactKeys,
    });
    const list = store.list(["pending", "approved"]);
    if (list.length === 0) {
      process.stdout.write("No pending or approved lockout plans.\n");
      return;
    }
    for (const p of list) {
      process.stdout.write(
        `${p.shortHash}  [${p.status.toUpperCase()}]  [${p.risk}]  ${p.server}.${p.tool}\n  ${p.summary}\n  expires: ${p.expiresAt}\n`,
      );
    }
    return;
  }

  if (cmd === "approve" || cmd === "reject") {
    const prefix = argv[1];
    if (!prefix || prefix.startsWith("-")) {
      process.stderr.write(`Usage: mcp-lockout ${cmd} <plan-hash-prefix>\n`);
      process.exit(2);
    }
    const configPath = parseFlagValue(argv.slice(2), "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli");
    const store = new PlanStore({
      stateDir: policy.stateDir,
      ttlSeconds: config.planTtlSeconds,
      extraRedactKeys: config.redactKeys,
    });
    const audit = new HmacAuditLog({
      logPath: policy.auditPath,
      stateDir: policy.stateDir,
      hmacKeyEnv: config.audit.hmacKeyEnv,
      failClosed: config.audit.failClosed,
      extraRedactKeys: config.redactKeys,
    });
    const actor = resolveActor();

    const res = cmd === "approve" ? store.approve(prefix, actor) : store.reject(prefix);
    if (!res.ok || !res.plan) {
      process.stderr.write(`Error: ${res.reason}\n`);
      process.exit(1);
    }

    audit.record({
      actor,
      client: "mcp-lockout-cli",
      server: res.plan.server,
      tool: res.plan.tool,
      effect: "governance",
      status: cmd === "approve" ? "plan_approved" : "plan_rejected",
      planHash: res.plan.planHash,
      reason: `Operator ${actor} ${cmd}d plan ${res.plan.shortHash}`,
    });

    process.stdout.write(
      cmd === "approve"
        ? `LOCKOUT RELEASED (single-use): ${res.plan.shortHash} for ${res.plan.server}.${res.plan.tool}\nAgent may now retry the EXACT same tool call before ${res.plan.expiresAt}.\n`
        : `PLAN REJECTED: ${res.plan.shortHash} (${res.plan.server}.${res.plan.tool})\n`,
    );
    return;
  }

  if (cmd === "audit") {
    const sub = argv[1];
    const subArgs = argv.slice(2);
    const configPath = parseFlagValue(subArgs, "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli");

    if (sub === "verify") {
      const key = resolveOrCreateHmacKey(policy.stateDir, config.audit.hmacKeyEnv);
      const res = verifyAuditLog(policy.auditPath, key);
      if (res.valid) {
        process.stdout.write(`AUDIT CHAIN OK (${res.entries} entries verified in ${policy.auditPath})\n`);
        return;
      }
      process.stderr.write(`AUDIT CHAIN TAMPERED: ${res.reason}\n`);
      process.exit(1);
    }

    if (sub === "tail") {
      const limit = Number(parseFlagValue(subArgs, "--limit") ?? "20");
      const entries = tailAuditLog(policy.auditPath, Number.isFinite(limit) ? limit : 20);
      if (entries.length === 0) {
        process.stdout.write("Audit log is empty.\n");
        return;
      }
      for (const e of entries) {
        process.stdout.write(
          `#${e.seq} ${e.ts} [${e.status}] ${e.actor} (${e.client}) -> ${e.server}.${e.tool}${
            e.planHash ? ` plan=${e.planHash.slice(0, 12)}` : ""
          }\n`,
        );
      }
      return;
    }

    if (sub === "report") {
      const outPath = parseFlagValue(subArgs, "--out") ?? "mcp-lockout-audit.html";
      const key = resolveOrCreateHmacKey(policy.stateDir, config.audit.hmacKeyEnv);
      const verifyResult = verifyAuditLog(policy.auditPath, key);
      const entries = tailAuditLog(policy.auditPath, 5000);
      const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: config.planTtlSeconds });
      const pins = new SchemaPinStore(policy.stateDir).listPins();
      const abs = writeAuditReport(outPath, {
        generatedAt: new Date().toISOString(),
        auditPath: policy.auditPath,
        workspaceRoot: policy.workspaceRoot,
        effectiveMode: policy.effectiveMode,
        verifyResult,
        entries,
        pendingPlans: store.list(["pending"]),
        pins,
      });
      process.stdout.write(`Audit dossier written to ${abs} (${entries.length} events, chain=${verifyResult.valid ? "VALID" : "TAMPERED"})\n`);
      return;
    }

    process.stderr.write("Usage: mcp-lockout audit <verify|tail|report>\n");
    process.exit(2);
  }

  if (cmd === "status") {
    const configPath = parseFlagValue(argv.slice(1), "--config");
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "default");
    const key = resolveOrCreateHmacKey(policy.stateDir, config.audit.hmacKeyEnv);
    const auditRes = verifyAuditLog(policy.auditPath, key);
    const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: config.planTtlSeconds });
    const pins = new SchemaPinStore(policy.stateDir).listPins();
    const totalPins = Object.values(pins).reduce((acc, s) => acc + Object.keys(s).length, 0);
    const targets = getDefaultAgentTargets();
    const discovered = discoverServers(targets);

    process.stdout.write(
      JSON.stringify(
        {
          effectiveMode: policy.effectiveMode,
          deploymentReadonly: policy.deploymentReadonly,
          workspaceRoot: policy.workspaceRoot,
          auditPath: policy.auditPath,
          auditFailClosed: config.audit.failClosed,
          auditChainValid: auditRes.valid,
          auditEntries: auditRes.entries,
          pinnedToolSchemas: totalPins,
          pendingPlans: store.list(["pending"]).length,
          approvedPlans: store.list(["approved"]).length,
          detectedAgentConfigs: targets.filter((t) => t.exists).map((t) => ({ id: t.id, path: t.configPath })),
          discoveredMcpServers: discovered.length,
        },
        null,
        2,
      ) + "\n",
    );
    return;
  }

  process.stderr.write(`Unknown command: ${cmd}\n\n${HELP}`);
  process.exit(2);
}

main().catch((err) => {
  process.stderr.write(`[mcp-lockout] Fatal: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
