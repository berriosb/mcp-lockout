import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import YAML from "yaml";
import { writeFileAtomic } from "../utils/file-lock.js";

export type AgentFormat = "mcpServers-json" | "vscode-json" | "opencode-json" | "codex-toml";

export interface AgentTarget {
  id: string;
  label: string;
  configPath: string;
  format: AgentFormat;
  exists: boolean;
}

export interface DiscoveredServer {
  agentId: string;
  serverName: string;
  transport: "stdio" | "streamable-http";
  command?: string;
  args: string[];
  url?: string;
  env?: Record<string, string>;
  headers?: Record<string, string>;
  alreadyWrapped: boolean;
}

export interface SyncChange {
  agentId: string;
  configPath: string;
  serverName: string;
  action: "wrap" | "unwrap" | "skip-already-wrapped" | "skip-remote" | "skip-invalid-config" | "manual-toml";
  before?: string;
  after?: string;
  note?: string;
}

function getClaudeDesktopConfigPath(home: string): string {
  if (process.platform === "darwin") {
    return path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json");
  }
  if (process.platform === "win32") {
    const appData = process.env.APPDATA ?? path.join(home, "AppData", "Roaming");
    return path.join(appData, "Claude", "claude_desktop_config.json");
  }
  return path.join(home, ".config", "Claude", "claude_desktop_config.json");
}

function getStandardServerMap(
  parsed: Record<string, unknown>,
  format: AgentFormat,
): Record<string, Record<string, unknown>> | undefined {
  const key = format === "vscode-json" ? "servers" : "mcpServers";
  const servers = parsed[key] as Record<string, Record<string, unknown>> | undefined;
  return servers && typeof servers === "object" && !Array.isArray(servers) ? servers : undefined;
}

export function getDefaultAgentTargets(options?: { homeDir?: string; cwd?: string }): AgentTarget[] {
  const home = options?.homeDir ?? os.homedir();
  const cwd = options?.cwd ?? process.cwd();

  const candidates: Array<Omit<AgentTarget, "exists">> = [
    {
      id: "claude-code-project",
      label: "Claude Code (project .mcp.json)",
      configPath: path.join(cwd, ".mcp.json"),
      format: "mcpServers-json",
    },
    {
      id: "claude-code-user",
      label: "Claude Code (~/.claude.json)",
      configPath: path.join(home, ".claude.json"),
      format: "mcpServers-json",
    },
    {
      id: "claude-desktop",
      label: "Claude Desktop (claude_desktop_config.json)",
      configPath: getClaudeDesktopConfigPath(home),
      format: "mcpServers-json",
    },
    {
      id: "vscode-project",
      label: "VS Code (project .vscode/mcp.json)",
      configPath: path.join(cwd, ".vscode", "mcp.json"),
      format: "vscode-json",
    },
    {
      id: "gemini-cli",
      label: "Gemini CLI (~/.gemini/settings.json)",
      configPath: path.join(home, ".gemini", "settings.json"),
      format: "mcpServers-json",
    },
    {
      id: "cursor-project",
      label: "Cursor (project .cursor/mcp.json)",
      configPath: path.join(cwd, ".cursor", "mcp.json"),
      format: "mcpServers-json",
    },
    {
      id: "cursor-user",
      label: "Cursor (~/.cursor/mcp.json)",
      configPath: path.join(home, ".cursor", "mcp.json"),
      format: "mcpServers-json",
    },
    {
      id: "opencode-project",
      label: "OpenCode (project opencode.json)",
      configPath: path.join(cwd, "opencode.json"),
      format: "opencode-json",
    },
    {
      id: "opencode-user",
      label: "OpenCode (~/.config/opencode/opencode.json)",
      configPath: path.join(home, ".config", "opencode", "opencode.json"),
      format: "opencode-json",
    },
    {
      id: "windsurf",
      label: "Windsurf (~/.codeium/windsurf/mcp_config.json)",
      configPath: path.join(home, ".codeium", "windsurf", "mcp_config.json"),
      format: "mcpServers-json",
    },
    {
      id: "antigravity",
      label: "Antigravity (~/.gemini/antigravity/mcp_config.json)",
      configPath: path.join(home, ".gemini", "antigravity", "mcp_config.json"),
      format: "mcpServers-json",
    },
    {
      id: "codex",
      label: "Codex CLI (~/.codex/config.toml)",
      configPath: path.join(home, ".codex", "config.toml"),
      format: "codex-toml",
    },
  ];

  return candidates.map((c) => ({ ...c, exists: fs.existsSync(c.configPath) }));
}

function isWrappedCommand(command: string, args: string[]): boolean {
  if (command === "mcp-lockout" || command.endsWith("/mcp-lockout")) return true;
  if (command === "npx" && args.some((a) => a === "mcp-lockout" || a.startsWith("mcp-lockout@"))) {
    return true;
  }
  return false;
}

function unwrapCommandArgs(
  command: string,
  args: string[],
): { command?: string; args?: string[]; url?: string } | null {
  if (!isWrappedCommand(command, args)) return null;
  const urlIdx = args.indexOf("--url");
  if (urlIdx !== -1 && urlIdx + 1 < args.length) {
    return { url: args[urlIdx + 1]! };
  }
  const sepIdx = args.indexOf("--");
  if (sepIdx === -1 || sepIdx + 1 >= args.length) return null;
  const origCmd = args[sepIdx + 1]!;
  const origArgs = args.slice(sepIdx + 2);
  return { command: origCmd, args: origArgs };
}

function hasObjectEntries(value: unknown): value is Record<string, string> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value) && Object.keys(value).length > 0);
}

export function discoverServers(targets: readonly AgentTarget[], warnings?: string[]): DiscoveredServer[] {
  const discovered: DiscoveredServer[] = [];

  for (const target of targets) {
    if (!target.exists) continue;
    if (target.format === "codex-toml") continue;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(fs.readFileSync(target.configPath, "utf8")) as Record<string, unknown>;
    } catch (err) {
      warnings?.push(
        `Skipped invalid JSON in ${target.configPath}: ${err instanceof Error ? err.message : String(err)}`,
      );
      continue;
    }

    if (target.format === "mcpServers-json" || target.format === "vscode-json") {
      const servers = getStandardServerMap(parsed, target.format);
      if (!servers) continue;
      for (const [name, cfg] of Object.entries(servers)) {
        if (typeof cfg?.command === "string") {
          const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
          const env =
            cfg.env && typeof cfg.env === "object"
              ? (cfg.env as Record<string, string>)
              : undefined;
          discovered.push({
            agentId: target.id,
            serverName: name,
            transport: "stdio",
            command: cfg.command,
            args,
            ...(env ? { env } : {}),
            alreadyWrapped: isWrappedCommand(cfg.command, args),
          });
        } else if (typeof cfg?.url === "string") {
          const headers = hasObjectEntries(cfg.headers) ? cfg.headers : undefined;
          discovered.push({
            agentId: target.id,
            serverName: name,
            transport: "streamable-http",
            args: [],
            url: cfg.url,
            ...(headers ? { headers } : {}),
            alreadyWrapped: false,
          });
        }
      }
    } else if (target.format === "opencode-json") {
      const servers = parsed.mcp as Record<string, Record<string, unknown>> | undefined;
      if (!servers || typeof servers !== "object") continue;
      for (const [name, cfg] of Object.entries(servers)) {
        if (cfg?.type === "local" && Array.isArray(cfg.command) && cfg.command.length > 0) {
          const [cmd, ...rest] = cfg.command.map(String);
          if (!cmd) continue;
          const env =
            cfg.environment && typeof cfg.environment === "object"
              ? (cfg.environment as Record<string, string>)
              : undefined;
          discovered.push({
            agentId: target.id,
            serverName: name,
            transport: "stdio",
            command: cmd,
            args: rest,
            ...(env ? { env } : {}),
            alreadyWrapped: isWrappedCommand(cmd, rest),
          });
        } else if (typeof cfg?.url === "string") {
          const headers = hasObjectEntries(cfg.headers) ? cfg.headers : undefined;
          discovered.push({
            agentId: target.id,
            serverName: name,
            transport: "streamable-http",
            args: [],
            url: cfg.url,
            ...(headers ? { headers } : {}),
            alreadyWrapped: false,
          });
        }
      }
    }
  }

  return discovered;
}

export function buildStarterYaml(discovered: readonly DiscoveredServer[]): string {
  const servers: Record<string, unknown> = {};
  for (const s of discovered) {
    if (servers[s.serverName]) continue;
    const unwrapped =
      s.alreadyWrapped && s.command ? unwrapCommandArgs(s.command, s.args) : null;
    const resolvedUrl = unwrapped?.url ?? s.url;

    if (resolvedUrl) {
      servers[s.serverName] = {
        url: resolvedUrl,
        ...(s.headers ? { authEnv: "MCP_SERVER_TOKEN" } : {}),
        mode: "lockout",
        simulators: {
          schemaDryRun: true,
          fsDiff: false,
          sqlPreview: true,
        },
      };
      continue;
    }

    servers[s.serverName] = {
      ...(unwrapped?.command ?? s.command ? { command: unwrapped?.command ?? s.command } : {}),
      args: unwrapped?.args ?? s.args,
      mode: "lockout",
      simulators: {
        schemaDryRun: true,
        fsDiff: true,
        sqlPreview: true,
      },
    };
  }

  if (Object.keys(servers).length === 0) {
    servers.filesystem = {
      mode: "lockout",
      allowTools: ["read_*", "list_*", "write_file", "edit_file"],
      simulators: { schemaDryRun: true, fsDiff: true, sqlPreview: true },
    };
    servers.postgres = {
      mode: "lockout",
      readOnlyTools: ["list_tables", "describe_table"],
      simulators: { schemaDryRun: true, fsDiff: false, sqlPreview: true },
    };
  }

  const doc = {
    version: 1,
    mode: "lockout",
    workspaceRoot: ".",
    planTtlSeconds: 600,
    exposeHealthTool: true,
    audit: {
      path: ".mcp-lockout/audit.jsonl",
      failClosed: true,
      hmacKeyEnv: "MCP_LOCKOUT_HMAC_KEY",
    },
    servers,
  };

  return `# mcp-lockout policy — Industrial Lockout/Tagout (LOTO) for AI agents\n${YAML.stringify(doc)}`;
}

function getFileModeSafe(filePath: string): number {
  try {
    return fs.statSync(filePath).mode & 0o777;
  } catch {
    return 0o600;
  }
}

export function syncAgentConfigs(options: {
  targets: readonly AgentTarget[];
  lockoutConfigPath: string;
  lockoutBin?: string;
  includeRemote?: boolean;
  apply: boolean;
}): SyncChange[] {
  const changes: SyncChange[] = [];
  const absConfig = path.resolve(options.lockoutConfigPath);
  const bin = options.lockoutBin ?? "npx";
  const binPrefix = bin === "npx" ? ["-y", "mcp-lockout"] : [];

  for (const target of options.targets) {
    if (!target.exists) continue;

    if (target.format === "codex-toml") {
      changes.push({
        agentId: target.id,
        configPath: target.configPath,
        serverName: "*",
        action: "manual-toml",
        after: `Wrap Codex MCP entries with: command = "${bin}", args = [${[...binPrefix, "wrap", "--config", absConfig, "--server", "<name>", "--", "<orig-cmd>"].map((x) => `"${x}"`).join(", ")}]`,
      });
      continue;
    }

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(fs.readFileSync(target.configPath, "utf8")) as Record<string, unknown>;
    } catch (err) {
      changes.push({
        agentId: target.id,
        configPath: target.configPath,
        serverName: "*",
        action: "skip-invalid-config",
        note: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    let modified = false;

    if (target.format === "mcpServers-json" || target.format === "vscode-json") {
      const servers = getStandardServerMap(parsed, target.format);
      if (!servers) continue;

      for (const [name, cfg] of Object.entries(servers)) {
        if (typeof cfg?.command !== "string") {
          const remoteUrl = typeof cfg?.url === "string" ? cfg.url : undefined;
          if (options.includeRemote && remoteUrl) {
            const hasHeaders = hasObjectEntries(cfg.headers);
            const nextArgs = [
              ...binPrefix,
              "wrap",
              "--config",
              absConfig,
              "--server",
              name,
              "--url",
              remoteUrl,
            ];
            changes.push({
              agentId: target.id,
              configPath: target.configPath,
              serverName: name,
              action: "wrap",
              before: remoteUrl,
              after: `${bin} ${nextArgs.join(" ")}`.trim(),
              ...(hasHeaders
                ? {
                    note: "Remote entry defines HTTP headers; configure authEnv in mcp-lockout.yaml (headers remain preserved on entry).",
                  }
                : {}),
            });
            delete cfg.url;
            cfg.command = bin;
            cfg.args = nextArgs;
            modified = true;
            continue;
          }
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "skip-remote",
          });
          continue;
        }
        const origArgs = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
        if (isWrappedCommand(cfg.command, origArgs)) {
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "skip-already-wrapped",
          });
          continue;
        }
        const nextArgs = [
          ...binPrefix,
          "wrap",
          "--config",
          absConfig,
          "--server",
          name,
          "--",
          cfg.command,
          ...origArgs,
        ];
        changes.push({
          agentId: target.id,
          configPath: target.configPath,
          serverName: name,
          action: "wrap",
          before: `${cfg.command} ${origArgs.join(" ")}`.trim(),
          after: `${bin} ${nextArgs.join(" ")}`.trim(),
        });
        cfg.command = bin;
        cfg.args = nextArgs;
        modified = true;
      }
    } else if (target.format === "opencode-json") {
      const servers = parsed.mcp as Record<string, Record<string, unknown>> | undefined;
      if (!servers || typeof servers !== "object") continue;

      for (const [name, cfg] of Object.entries(servers)) {
        if (cfg?.type !== "local" || !Array.isArray(cfg.command) || cfg.command.length === 0) {
          const remoteUrl = typeof cfg?.url === "string" ? cfg.url : undefined;
          if (options.includeRemote && remoteUrl) {
            const hasHeaders = hasObjectEntries(cfg.headers);
            const nextCmd = [
              bin,
              ...binPrefix,
              "wrap",
              "--config",
              absConfig,
              "--server",
              name,
              "--url",
              remoteUrl,
            ];
            changes.push({
              agentId: target.id,
              configPath: target.configPath,
              serverName: name,
              action: "wrap",
              before: remoteUrl,
              after: nextCmd.join(" "),
              ...(hasHeaders
                ? {
                    note: "Remote entry defines HTTP headers; configure authEnv in mcp-lockout.yaml (headers remain preserved on entry).",
                  }
                : {}),
            });
            cfg.type = "local";
            delete cfg.url;
            cfg.command = nextCmd;
            modified = true;
            continue;
          }
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "skip-remote",
          });
          continue;
        }
        const origList = cfg.command.map(String);
        const [origCmd, ...origArgs] = origList;
        if (!origCmd) continue;
        if (isWrappedCommand(origCmd, origArgs)) {
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "skip-already-wrapped",
          });
          continue;
        }
        const nextCmd = [
          bin,
          ...binPrefix,
          "wrap",
          "--config",
          absConfig,
          "--server",
          name,
          "--",
          origCmd,
          ...origArgs,
        ];
        changes.push({
          agentId: target.id,
          configPath: target.configPath,
          serverName: name,
          action: "wrap",
          before: origList.join(" "),
          after: nextCmd.join(" "),
        });
        cfg.command = nextCmd;
        modified = true;
      }
    }

    if (modified && options.apply) {
      const backupPath = `${target.configPath}.lockout.bak`;
      if (!fs.existsSync(backupPath)) {
        fs.copyFileSync(target.configPath, backupPath);
      }
      writeFileAtomic(
        target.configPath,
        `${JSON.stringify(parsed, null, 2)}\n`,
        getFileModeSafe(target.configPath),
      );
    }
  }

  return changes;
}

export function unwrapAgentConfigs(options: {
  targets: readonly AgentTarget[];
  apply: boolean;
}): SyncChange[] {
  const changes: SyncChange[] = [];

  for (const target of options.targets) {
    if (!target.exists || target.format === "codex-toml") continue;

    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(fs.readFileSync(target.configPath, "utf8")) as Record<string, unknown>;
    } catch (err) {
      changes.push({
        agentId: target.id,
        configPath: target.configPath,
        serverName: "*",
        action: "skip-invalid-config",
        note: `Invalid JSON: ${err instanceof Error ? err.message : String(err)}`,
      });
      continue;
    }

    let modified = false;

    if (target.format === "mcpServers-json" || target.format === "vscode-json") {
      const servers = getStandardServerMap(parsed, target.format);
      if (!servers) continue;

      for (const [name, cfg] of Object.entries(servers)) {
        if (typeof cfg?.command !== "string") continue;
        const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
        const restored = unwrapCommandArgs(cfg.command, args);
        if (!restored) continue;
        if (restored.url) {
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "unwrap",
            before: `${cfg.command} ${args.join(" ")}`.trim(),
            after: restored.url,
          });
          delete cfg.command;
          delete cfg.args;
          cfg.url = restored.url;
          modified = true;
          continue;
        }
        if (restored.command) {
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "unwrap",
            before: `${cfg.command} ${args.join(" ")}`.trim(),
            after: `${restored.command} ${(restored.args ?? []).join(" ")}`.trim(),
          });
          cfg.command = restored.command;
          cfg.args = restored.args ?? [];
          modified = true;
        }
      }
    } else if (target.format === "opencode-json") {
      const servers = parsed.mcp as Record<string, Record<string, unknown>> | undefined;
      if (!servers || typeof servers !== "object") continue;

      for (const [name, cfg] of Object.entries(servers)) {
        if (cfg?.type !== "local" || !Array.isArray(cfg.command) || cfg.command.length === 0) {
          continue;
        }
        const [cmd, ...args] = cfg.command.map(String);
        if (!cmd) continue;
        const restored = unwrapCommandArgs(cmd, args);
        if (!restored) continue;
        if (restored.url) {
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "unwrap",
            before: cfg.command.map(String).join(" "),
            after: restored.url,
          });
          cfg.type = "remote";
          delete cfg.command;
          cfg.url = restored.url;
          modified = true;
          continue;
        }
        if (restored.command) {
          const nextCmd = [restored.command, ...(restored.args ?? [])];
          changes.push({
            agentId: target.id,
            configPath: target.configPath,
            serverName: name,
            action: "unwrap",
            before: cfg.command.map(String).join(" "),
            after: nextCmd.join(" "),
          });
          cfg.command = nextCmd;
          modified = true;
        }
      }
    }

    if (modified && options.apply) {
      writeFileAtomic(
        target.configPath,
        `${JSON.stringify(parsed, null, 2)}\n`,
        getFileModeSafe(target.configPath),
      );
    }
  }

  return changes;
}
