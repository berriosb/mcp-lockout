#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import {
  loadConfigFile,
  resolveRuntimePolicy,
} from "./policy/schema.js";
import { PlanStore } from "./policy/plan-gate.js";
import {
  getHmacKeyInfo,
  HmacAuditLog,
  resolveActor,
  tailAuditLog,
  verifyAuditCheckpoint,
  verifyAuditLog,
  writeAuditCheckpoint,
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
  mcp-lockout wrap --url <https://...> [--auth-env <ENV_VAR>] [--allow-insecure-http] [--config <file>] [--server <name>] [--readonly]
  mcp-lockout doctor [--json] [--config <file>]
  mcp-lockout demo [--report <audit-report.html>]
  mcp-lockout watch [--config <file>]
  mcp-lockout init [--out mcp-lockout.yaml] [--apply]
  mcp-lockout sync [--config mcp-lockout.yaml] [--bin <mcp-lockout|npx>] [--include-remote] [--apply]
  mcp-lockout unwrap [--apply]
  mcp-lockout pending [--config <file>]
  mcp-lockout approve <plan-hash-prefix> [--config <file>]
  mcp-lockout reject <plan-hash-prefix> [--config <file>]
  mcp-lockout pin <list|reset> [server] [--config <file>]
  mcp-lockout audit <verify|tail|report|checkpoint> [--limit 20] [--out <file>] [--verify <file>] [--config <file>]
  mcp-lockout status [--config <file>]

Global Options:
  --config <file>           Path to mcp-lockout.yaml (accepted before or after subcommand)

Environment:
  MCP_LOCKOUT_READONLY=1    Deployment-level kill switch (blocks ALL mutations)
  MCP_LOCKOUT_HMAC_KEY      HMAC signing key for tamper-evident audit chain
  MCP_LOCKOUT_ACTOR         Override actor attribution in audit logs
`;

interface DoctorCheck {
  id: string;
  status: "pass" | "warn" | "fail";
  message: string;
}

function parseFlagValue(args: string[], flag: string): string | undefined {
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i]!;
    if (token === flag) {
      return i + 1 < args.length ? args[i + 1] : undefined;
    }
    if (token.startsWith(`${flag}=`)) {
      return token.slice(flag.length + 1);
    }
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function assertKnownFlags(
  args: string[],
  valueFlags: readonly string[],
  booleanFlags: readonly string[],
): void {
  const valueSet = new Set(valueFlags);
  const boolSet = new Set(booleanFlags);
  for (let i = 0; i < args.length; i += 1) {
    const token = args[i]!;
    if (!token.startsWith("-")) continue;
    const eqIdx = token.indexOf("=");
    if (eqIdx !== -1) {
      const name = token.slice(0, eqIdx);
      if (!valueSet.has(name)) {
        throw new Error(`Unknown flag "${name}". Run \`mcp-lockout --help\` for valid options.`);
      }
      continue;
    }
    if (valueSet.has(token)) {
      if (i + 1 >= args.length) {
        throw new Error(`Flag "${token}" requires a value.`);
      }
      i += 1;
      continue;
    }
    if (boolSet.has(token)) {
      continue;
    }
    throw new Error(`Unknown flag "${token}". Run \`mcp-lockout --help\` for valid options.`);
  }
}

function readExistingHmacKeyInfo(
  stateDir: string,
  envVarName: string,
): { key: string | null; source: "env" | "local-file" | "missing" } {
  const fromEnv = process.env[envVarName]?.trim();
  if (fromEnv) return { key: fromEnv, source: "env" };
  const keyFile = path.join(stateDir, "audit.key");
  if (fs.existsSync(keyFile)) {
    return { key: fs.readFileSync(keyFile, "utf8").trim(), source: "local-file" };
  }
  return { key: null, source: "missing" };
}

function extractGlobalConfig(rawArgv: string[]): { argv: string[]; globalConfig?: string } {
  const sep = rawArgv.indexOf("--");
  const head = sep === -1 ? rawArgv : rawArgv.slice(0, sep);
  const tail = sep === -1 ? [] : rawArgv.slice(sep);

  // Check for `--config <file>` or `--config=<file>` placed before the subcommand
  if (head[0] === "--config" && head.length >= 2) {
    return {
      globalConfig: head[1],
      argv: [...head.slice(2), ...tail],
    };
  }
  if (head[0]?.startsWith("--config=")) {
    return {
      globalConfig: head[0].slice("--config=".length),
      argv: [...head.slice(1), ...tail],
    };
  }
  return { argv: rawArgv };
}

async function checkNodeSqliteAvailable(): Promise<boolean> {
  try {
    const modName = "node:sqlite";
    const mod = (await import(modName)) as unknown as { DatabaseSync?: unknown };
    return typeof mod.DatabaseSync === "function";
  } catch {
    return false;
  }
}

async function runDoctor(configPath?: string, asJson = false): Promise<number> {
  const checks: DoctorCheck[] = [];
  const nodeMajor = Number(process.versions.node.split(".")[0] ?? "0");
  const hasSqlite = await checkNodeSqliteAvailable();

  checks.push({
    id: "runtime.node",
    status: nodeMajor >= 20 ? "pass" : "fail",
    message: `Node.js ${process.versions.node} (${nodeMajor >= 20 ? "supported" : "requires >= 20"})`,
  });
  checks.push({
    id: "simulator.node-sqlite",
    status: hasSqlite ? "pass" : "warn",
    message: hasSqlite
      ? "Built-in node:sqlite available (Level 3c live BEGIN...ROLLBACK simulation enabled)"
      : "node:sqlite unavailable on this Node version (Level 3b static SQL preview active; upgrade to Node >= 22 for live rollback counts)",
  });

  const resolvedConfigPath = configPath ? path.resolve(configPath) : path.resolve(process.cwd(), "mcp-lockout.yaml");
  let config;
  try {
    config = loadConfigFile(configPath);
    checks.push({
      id: "policy.config",
      status: fs.existsSync(resolvedConfigPath) ? "pass" : "warn",
      message: fs.existsSync(resolvedConfigPath)
        ? `Valid policy loaded from ${resolvedConfigPath} (mode=${config.mode})`
        : `No ${resolvedConfigPath} found; using built-in fail-closed defaults (run \`mcp-lockout init --apply\`)`,
    });
  } catch (err) {
    checks.push({
      id: "policy.config",
      status: "fail",
      message: `Invalid policy file ${resolvedConfigPath}: ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  let effectiveMode = "lockout";
  let auditEntries = 0;
  let auditValid = true;
  let keySource: "env" | "local-file" | "missing" | "unknown" = "unknown";
  let pinnedCount = 0;
  let pendingCount = 0;
  let unprotectedCount = 0;

  if (config) {
    const policy = resolveRuntimePolicy(config, "doctor", { configPath });
    effectiveMode = policy.effectiveMode;

    try {
      const keyInfo = readExistingHmacKeyInfo(policy.stateDir, config.audit.hmacKeyEnv);
      keySource = keyInfo.source;
      checks.push({
        id: "audit.hmac-key",
        status: keyInfo.source === "env" ? "pass" : "warn",
        message:
          keyInfo.source === "env"
            ? `HMAC key loaded from environment variable ${config.audit.hmacKeyEnv}`
            : keyInfo.source === "local-file"
              ? `HMAC key stored in local file (${path.join(policy.stateDir, "audit.key")}); set ${config.audit.hmacKeyEnv} for stronger tamper-evidence`
              : `No HMAC key initialized yet (will be created on first proxy run, or set ${config.audit.hmacKeyEnv})`,
      });

      if (keyInfo.key !== null) {
        const verifyRes = verifyAuditLog(policy.auditPath, keyInfo.key);
        auditEntries = verifyRes.entries;
        auditValid = verifyRes.valid;
        checks.push({
          id: "audit.chain",
          status: verifyRes.valid ? "pass" : "fail",
          message: verifyRes.valid
            ? `HMAC audit chain OK (${verifyRes.entries} entries in ${policy.auditPath})`
            : `HMAC audit chain TAMPERED at seq #${verifyRes.brokenAtSeq ?? "?"}: ${verifyRes.reason}`,
        });
      } else {
        const hasLog = fs.existsSync(policy.auditPath) && fs.statSync(policy.auditPath).size > 0;
        auditValid = !hasLog;
        checks.push({
          id: "audit.chain",
          status: hasLog ? "fail" : "pass",
          message: hasLog
            ? `Audit log exists at ${policy.auditPath} but no HMAC key is available to verify it`
            : `No audit entries recorded yet (${policy.auditPath})`,
        });
      }
    } catch (err) {
      checks.push({
        id: "audit.chain",
        status: "fail",
        message: `Audit check failed: ${err instanceof Error ? err.message : String(err)}`,
      });
    }

    try {
      const pins = new SchemaPinStore(policy.stateDir).listPins();
      pinnedCount = Object.values(pins).reduce((acc, s) => acc + Object.keys(s).length, 0);
      checks.push({
        id: "security.pins",
        status: "pass",
        message: `Schema lock store healthy (${pinnedCount} pinned tool schema(s))`,
      });
    } catch (err) {
      checks.push({
        id: "security.pins",
        status: "fail",
        message: err instanceof Error ? err.message : String(err),
      });
    }

    try {
      const planStore = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: config.planTtlSeconds });
      pendingCount = planStore.list(["pending"]).length;
      const approvedCount = planStore.list(["approved"]).length;
      checks.push({
        id: "policy.plans",
        status: "pass",
        message: `Plans store healthy (${pendingCount} pending, ${approvedCount} approved)`,
      });
    } catch (err) {
      checks.push({
        id: "policy.plans",
        status: "fail",
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const targets = getDefaultAgentTargets();
  const warnings: string[] = [];
  const discovered = discoverServers(targets, warnings);
  const unprotected = discovered.filter((s) => !s.alreadyWrapped);
  unprotectedCount = unprotected.length;

  for (const w of warnings) {
    checks.push({ id: "agents.parse", status: "warn", message: w });
  }

  checks.push({
    id: "agents.coverage",
    status: unprotected.length === 0 ? "pass" : "warn",
    message:
      discovered.length === 0
        ? "No local MCP agent entries discovered on this machine"
        : unprotected.length === 0
          ? `All ${discovered.length} discovered MCP server(s) are wrapped by mcp-lockout`
          : `${unprotected.length} of ${discovered.length} discovered MCP server(s) are unprotected (${unprotected.map((u) => `${u.agentId}:${u.serverName}`).join(", ")})`,
  });

  const failed = checks.filter((c) => c.status === "fail").length;
  const warned = checks.filter((c) => c.status === "warn").length;
  const overall = failed > 0 ? "fail" : warned > 0 ? "warn" : "pass";

  if (asJson) {
    process.stdout.write(
      `${JSON.stringify(
        {
          overall,
          effectiveMode,
          hmacKeySource: keySource,
          auditChainValid: auditValid,
          auditEntries,
          pinnedToolSchemas: pinnedCount,
          pendingPlans: pendingCount,
          unprotectedMcpServers: unprotectedCount,
          checks,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    process.stdout.write(`mcp-lockout doctor — overall: ${overall.toUpperCase()}\n`);
    for (const c of checks) {
      const badge = c.status === "pass" ? "[PASS]" : c.status === "warn" ? "[WARN]" : "[FAIL]";
      process.stdout.write(`  ${badge} ${c.id}: ${c.message}\n`);
    }
  }
  return failed > 0 ? 1 : 0;
}

async function main(): Promise<void> {
  const { argv, globalConfig } = extractGlobalConfig(process.argv.slice(2));
  const cmd = argv[0];

  if (!cmd || cmd === "-h" || cmd === "--help") {
    process.stdout.write(HELP);
    process.exit(0);
  }

  if (cmd === "doctor") {
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, ["--config"], ["--json"]);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const asJson = hasFlag(subArgs, "--json");
    const code = await runDoctor(configPath, asJson);
    if (code !== 0) process.exit(code);
    return;
  }

  if (cmd === "demo") {
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, ["--report"], []);
    const reportOut = parseFlagValue(subArgs, "--report");
    await runInteractiveDemo({ reportOut });
    return;
  }

  if (cmd === "watch") {
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, ["--config"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "watch", { configPath });
    await runWatchConsole(policy);
    return;
  }

  if (cmd === "wrap") {
    const sep = argv.indexOf("--");
    const ownArgs = sep === -1 ? argv.slice(1) : argv.slice(1, sep);
    assertKnownFlags(ownArgs, ["--url", "--auth-env", "--config", "--server"], [
      "--allow-insecure-http",
      "--readonly",
    ]);
    const upstreamUrl = parseFlagValue(ownArgs, "--url");
    const authEnv = parseFlagValue(ownArgs, "--auth-env");
    const allowInsecureHttp = hasFlag(ownArgs, "--allow-insecure-http");
    const configPath = parseFlagValue(ownArgs, "--config") ?? globalConfig;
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
      const policy = resolveRuntimePolicy(config, serverName, { readonlyFlag, configPath });
      const proxy = new StdioLockoutProxy({
        policy,
        upstreamUrl,
        upstreamAuthEnv: authEnv,
        allowInsecureHttp,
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
    const policy = resolveRuntimePolicy(config, serverName, { readonlyFlag, configPath });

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
    assertKnownFlags(subArgs, ["--out"], ["--apply"]);
    const outPath = path.resolve(parseFlagValue(subArgs, "--out") ?? "mcp-lockout.yaml");
    const apply = hasFlag(subArgs, "--apply");
    const targets = getDefaultAgentTargets();
    const warnings: string[] = [];
    const discovered = discoverServers(targets, warnings);
    const yamlText = buildStarterYaml(discovered);

    for (const w of warnings) {
      process.stderr.write(`[WARN] ${w}\n`);
    }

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
    assertKnownFlags(subArgs, ["--config", "--bin"], ["--include-remote", "--apply"]);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig ?? "mcp-lockout.yaml";
    const bin = parseFlagValue(subArgs, "--bin") ?? "npx";
    const includeRemote = hasFlag(subArgs, "--include-remote");
    const apply = hasFlag(subArgs, "--apply");

    if (apply && !fs.existsSync(path.resolve(configPath))) {
      process.stderr.write(
        `[WARN] Policy file "${path.resolve(configPath)}" does not exist yet. Wrapped servers will run with built-in fail-closed defaults until you run \`mcp-lockout init --apply\`.\n`,
      );
    }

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
      if (c.note) process.stdout.write(`  ! note:   ${c.note}\n`);
    }
    if (!apply) {
      process.stdout.write("\nNo files modified. Re-run with `--apply` to wrap agent configs (backups saved as *.lockout.bak).\n");
    }
    return;
  }

  if (cmd === "unwrap") {
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, [], ["--apply"]);
    const apply = hasFlag(subArgs, "--apply");
    const targets = getDefaultAgentTargets();
    const changes = unwrapAgentConfigs({ targets, apply });
    const modeTag = apply ? "[APPLIED]" : "[DRY-RUN]";
    if (changes.length === 0) {
      process.stdout.write("No wrapped MCP entries found.\n");
      return;
    }
    for (const c of changes) {
      process.stdout.write(`${modeTag} ${c.agentId} :: ${c.serverName} -> ${c.action}\n`);
      if (c.after) process.stdout.write(`  + ${c.after}\n`);
      if (c.note) process.stdout.write(`  ! note: ${c.note}\n`);
    }
    if (!apply) {
      process.stdout.write("\nNo files modified. Re-run with `--apply` to restore original agent configs.\n");
    }
    return;
  }

  if (cmd === "pin") {
    const sub = argv[1];
    const subArgs = argv.slice(2);
    assertKnownFlags(subArgs, ["--config"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli", { configPath });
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
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, ["--config"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli", { configPath });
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
    const subArgs = argv.slice(2);
    assertKnownFlags(subArgs, ["--config"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli", { configPath });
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
    assertKnownFlags(subArgs, ["--config", "--limit", "--out", "--verify"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "cli", { configPath });

    if (sub === "verify") {
      const keyInfo = getHmacKeyInfo(policy.stateDir, config.audit.hmacKeyEnv);
      const res = verifyAuditLog(policy.auditPath, keyInfo.key);
      if (res.valid) {
        process.stdout.write(
          `AUDIT CHAIN OK (${res.entries} entries verified in ${policy.auditPath}, keySource=${keyInfo.source})\n`,
        );
        return;
      }
      process.stderr.write(`AUDIT CHAIN TAMPERED: ${res.reason}\n`);
      process.exit(1);
    }

    if (sub === "checkpoint") {
      const keyInfo = getHmacKeyInfo(policy.stateDir, config.audit.hmacKeyEnv);
      const verifyPath = parseFlagValue(subArgs, "--verify");
      if (verifyPath) {
        const res = verifyAuditCheckpoint(policy.auditPath, verifyPath, keyInfo.key);
        if (res.valid) {
          process.stdout.write(
            `CHECKPOINT OK (anchor seq #${res.expectedSeq} intact, current entries=${res.actualSeq})\n`,
          );
          return;
        }
        process.stderr.write(`CHECKPOINT FAILED: ${res.reason}\n`);
        process.exit(1);
      }
      const outPath =
        parseFlagValue(subArgs, "--out") ??
        path.join(policy.stateDir, "audit.checkpoint.json");
      const cp = writeAuditCheckpoint(policy.auditPath, outPath, keyInfo.key);
      process.stdout.write(
        `CHECKPOINT WRITTEN: ${path.resolve(outPath)} (seq=${cp.seq}, hmac=${cp.hmac.slice(0, 12)}…)\n`,
      );
      return;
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
      const keyInfo = getHmacKeyInfo(policy.stateDir, config.audit.hmacKeyEnv);
      const verifyResult = verifyAuditLog(policy.auditPath, keyInfo.key);
      const entries = tailAuditLog(policy.auditPath, 5000);
      const truncatedFromTotal =
        verifyResult.entries > entries.length ? verifyResult.entries : undefined;
      const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: config.planTtlSeconds });
      const pins = new SchemaPinStore(policy.stateDir).listPins();
      const abs = writeAuditReport(outPath, {
        generatedAt: new Date().toISOString(),
        auditPath: policy.auditPath,
        workspaceRoot: policy.workspaceRoot,
        effectiveMode: policy.effectiveMode,
        hmacKeySource: keyInfo.source,
        truncatedFromTotal,
        verifyResult,
        entries,
        pendingPlans: store.list(["pending"]),
        pins,
      });
      if (truncatedFromTotal) {
        process.stderr.write(
          `[WARN] Audit log has ${truncatedFromTotal} total entries; dossier shows latest ${entries.length}.\n`,
        );
      }
      process.stdout.write(`Audit dossier written to ${abs} (${entries.length} events, chain=${verifyResult.valid ? "VALID" : "TAMPERED"})\n`);
      return;
    }

    process.stderr.write("Usage: mcp-lockout audit <verify|tail|report|checkpoint>\n");
    process.exit(2);
  }

  if (cmd === "status") {
    const subArgs = argv.slice(1);
    assertKnownFlags(subArgs, ["--config"], []);
    const configPath = parseFlagValue(subArgs, "--config") ?? globalConfig;
    const config = loadConfigFile(configPath);
    const policy = resolveRuntimePolicy(config, "default", { configPath });
    const keyInfo = readExistingHmacKeyInfo(policy.stateDir, config.audit.hmacKeyEnv);
    const hasLog = fs.existsSync(policy.auditPath) && fs.statSync(policy.auditPath).size > 0;
    const auditRes =
      keyInfo.key !== null
        ? verifyAuditLog(policy.auditPath, keyInfo.key)
        : { valid: !hasLog, entries: 0 };
    const store = new PlanStore({ stateDir: policy.stateDir, ttlSeconds: config.planTtlSeconds });
    const pins = new SchemaPinStore(policy.stateDir).listPins();
    const totalPins = Object.values(pins).reduce((acc, s) => acc + Object.keys(s).length, 0);
    const targets = getDefaultAgentTargets();
    const warnings: string[] = [];
    const discovered = discoverServers(targets, warnings);

    process.stdout.write(
      JSON.stringify(
        {
          effectiveMode: policy.effectiveMode,
          deploymentReadonly: policy.deploymentReadonly,
          workspaceRoot: policy.workspaceRoot,
          auditPath: policy.auditPath,
          auditFailClosed: config.audit.failClosed,
          hmacKeySource: keyInfo.source,
          auditChainValid: auditRes.valid,
          auditEntries: auditRes.entries,
          pinnedToolSchemas: totalPins,
          pendingPlans: store.list(["pending"]).length,
          approvedPlans: store.list(["approved"]).length,
          detectedAgentConfigs: targets.filter((t) => t.exists).map((t) => ({ id: t.id, path: t.configPath })),
          discoveredMcpServers: discovered.length,
          ...(warnings.length > 0 ? { configWarnings: warnings } : {}),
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
