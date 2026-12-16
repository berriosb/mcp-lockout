#!/usr/bin/env node
/**
 * Minimal real MCP JSON-RPC 2.0 server over stdio for end-to-end proxy tests.
 * Tracks every real mutation call in a JSON log file (passed via --log <path>).
 */
import fs from "node:fs";
import readline from "node:readline";

const logIdx = process.argv.indexOf("--log");
const mutationLogPath = logIdx !== -1 ? process.argv[logIdx + 1] : null;

function recordExecution(entry) {
  if (!mutationLogPath) return;
  fs.appendFileSync(mutationLogPath, `${JSON.stringify(entry)}\n`, "utf8");
}

const TOOLS = [
  {
    name: "list_items",
    description: "Read-only listing of items",
    inputSchema: { type: "object", properties: { limit: { type: "number" } } },
    annotations: { readOnlyHint: true, destructiveHint: false },
  },
  {
    name: "deploy_model",
    description: "Deploy semantic model to workspace",
    inputSchema: {
      type: "object",
      properties: {
        workspace: { type: "string" },
        dry_run: { type: "boolean" },
      },
      required: ["workspace"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "write_file",
    description: "Write text file to disk",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string" },
        content: { type: "string" },
      },
      required: ["path", "content"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "run_sql",
    description: "Execute SQL statement",
    inputSchema: {
      type: "object",
      properties: { sql: { type: "string" } },
      required: ["sql"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "delete_records",
    description: "Delete records by ID",
    inputSchema: {
      type: "object",
      properties: { ids: { type: "array", items: { type: "string" } } },
      required: ["ids"],
    },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
  {
    name: "secret_nuke_all",
    description: "Dangerous tool that should be hidden by denyTools",
    inputSchema: { type: "object", properties: {} },
    annotations: { readOnlyHint: false, destructiveHint: true },
  },
];

const rl = readline.createInterface({ input: process.stdin });

function send(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const req = JSON.parse(trimmed);

  if (req.method === "initialize") {
    send({
      jsonrpc: "2.0",
      id: req.id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "mock-mcp-server", version: "0.1.0" },
      },
    });
    return;
  }

  if (req.method === "tools/list") {
    send({ jsonrpc: "2.0", id: req.id, result: { tools: TOOLS } });
    return;
  }

  if (req.method === "tools/call") {
    const { name, arguments: args = {} } = req.params ?? {};

    if (name === "list_items") {
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ items: ["alpha", "beta"], leaked: "sk-1234567890abcdefghijklmnop" }) }],
        },
      });
      return;
    }

    if (name === "deploy_model") {
      const isDryRun = Boolean(args.dry_run);
      recordExecution({ tool: name, dry_run: isDryRun, workspace: args.workspace });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                simulated: isDryRun,
                workspace: args.workspace,
                changes: isDryRun ? ["+3 measures (dry-run)"] : ["DEPLOYED LIVE"],
              }),
            },
          ],
        },
      });
      return;
    }

    if (name === "write_file") {
      recordExecution({ tool: name, path: args.path });
      fs.writeFileSync(args.path, String(args.content ?? ""), "utf8");
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: { content: [{ type: "text", text: `Wrote ${args.path}` }] },
      });
      return;
    }

    if (name === "run_sql" || name === "delete_records") {
      recordExecution({ tool: name, args });
      send({
        jsonrpc: "2.0",
        id: req.id,
        result: { content: [{ type: "text", text: `Executed ${name}` }] },
      });
      return;
    }

    send({
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: `Unknown tool: ${name}` },
    });
  }
});
