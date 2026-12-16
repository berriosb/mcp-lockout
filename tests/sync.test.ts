import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildStarterYaml,
  discoverServers,
  getDefaultAgentTargets,
  syncAgentConfigs,
  unwrapAgentConfigs,
} from "../src/agents/sync.js";

describe("Multi-Agent Discovery, Sync & Unwrap", () => {
  it("discovers, previews (dry-run), wraps (--apply), stays idempotent, and cleanly unwraps Claude Code + OpenCode", () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), "lockout-home-"));
    const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "lockout-cwd-"));

    const claudeCfg = path.join(cwd, ".mcp.json");
    fs.writeFileSync(
      claudeCfg,
      JSON.stringify(
        {
          mcpServers: {
            postgres: {
              command: "npx",
              args: ["-y", "@modelcontextprotocol/server-postgres", "postgres://localhost/db"],
            },
          },
        },
        null,
        2,
      ),
    );

    const opencodeCfg = path.join(cwd, "opencode.json");
    fs.writeFileSync(
      opencodeCfg,
      JSON.stringify(
        {
          mcp: {
            filesystem: {
              type: "local",
              command: ["npx", "-y", "@modelcontextprotocol/server-filesystem", cwd],
            },
          },
        },
        null,
        2,
      ),
    );

    const targets = getDefaultAgentTargets({ homeDir: home, cwd });
    const discovered = discoverServers(targets);
    expect(discovered.map((d) => d.serverName).sort()).toEqual(["filesystem", "postgres"]);

    const yaml = buildStarterYaml(discovered);
    expect(yaml).toContain("postgres:");
    expect(yaml).toContain("filesystem:");

    const policyPath = path.join(cwd, "mcp-lockout.yaml");
    fs.writeFileSync(policyPath, yaml, "utf8");

    // 1. Dry-run does not modify files
    const dryChanges = syncAgentConfigs({ targets, lockoutConfigPath: policyPath, apply: false });
    expect(dryChanges.filter((c) => c.action === "wrap")).toHaveLength(2);
    expect(fs.readFileSync(claudeCfg, "utf8")).not.toContain("mcp-lockout");

    // 2. Apply wraps both configs and creates backups
    syncAgentConfigs({ targets, lockoutConfigPath: policyPath, apply: true });
    expect(fs.existsSync(`${claudeCfg}.lockout.bak`)).toBe(true);
    expect(fs.readFileSync(claudeCfg, "utf8")).toContain("mcp-lockout");
    expect(fs.readFileSync(opencodeCfg, "utf8")).toContain("mcp-lockout");

    // 3. Re-running sync is idempotent
    const secondRun = syncAgentConfigs({ targets, lockoutConfigPath: policyPath, apply: true });
    expect(secondRun.every((c) => c.action === "skip-already-wrapped")).toBe(true);

    // 4. Unwrap restores original commands cleanly
    const unwrapped = unwrapAgentConfigs({ targets, apply: true });
    expect(unwrapped).toHaveLength(2);
    const claudeRestored = JSON.parse(fs.readFileSync(claudeCfg, "utf8")) as {
      mcpServers: { postgres: { command: string; args: string[] } };
    };
    expect(claudeRestored.mcpServers.postgres.command).toBe("npx");
    expect(claudeRestored.mcpServers.postgres.args[1]).toBe("@modelcontextprotocol/server-postgres");
  });
});
