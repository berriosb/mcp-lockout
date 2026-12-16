import fs from "node:fs";
import path from "node:path";
import type { McpToolDefinition } from "../policy/evaluator.js";
import { checkSafePath } from "../security/paths.js";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface PreflightSimulation {
  level: 1 | 2 | 3;
  adapter: "plan-preview" | "schema-dryrun" | "fs-diff" | "sql-preview";
  risk: RiskLevel;
  summary: string;
  details: Record<string, unknown>;
}

const DRY_RUN_PARAM_CANDIDATES = [
  "dry_run",
  "dryRun",
  "dry-run",
  "validate_only",
  "validateOnly",
  "what_if",
  "whatIf",
  "simulate",
  "preview",
];

/**
 * Level 2: Detect whether an upstream tool's JSON Schema declares a native dry-run boolean flag.
 */
export function detectNativeDryRunParam(toolDef?: McpToolDefinition): string | null {
  const props = toolDef?.inputSchema?.properties;
  if (!props || typeof props !== "object") return null;

  for (const candidate of DRY_RUN_PARAM_CANDIDATES) {
    const prop = props[candidate];
    if (prop && (prop.type === "boolean" || prop.type === undefined)) {
      return candidate;
    }
  }
  return null;
}

/**
 * Simple deterministic line-by-line unified diff preview for Level 3 fs-diff adapter.
 */
function buildUnifiedDiff(
  fileLabel: string,
  oldText: string | null,
  newText: string,
  maxLines = 80,
): { diff: string; added: number; removed: number; truncated: boolean } {
  const oldLines = oldText === null ? [] : oldText.split(/\r?\n/);
  const newLines = newText.split(/\r?\n/);
  const out: string[] = [
    `--- ${oldText === null ? "/dev/null" : `a/${fileLabel}`}`,
    `+++ b/${fileLabel}`,
  ];

  // Find common prefix and suffix for compact diff without heavy dependencies
  let prefix = 0;
  while (
    prefix < oldLines.length &&
    prefix < newLines.length &&
    oldLines[prefix] === newLines[prefix]
  ) {
    prefix += 1;
  }
  let suffix = 0;
  while (
    suffix < oldLines.length - prefix &&
    suffix < newLines.length - prefix &&
    oldLines[oldLines.length - 1 - suffix] === newLines[newLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const removedSlice = oldLines.slice(prefix, oldLines.length - suffix);
  const addedSlice = newLines.slice(prefix, newLines.length - suffix);

  out.push(`@@ -${prefix + 1},${removedSlice.length} +${prefix + 1},${addedSlice.length} @@`);
  for (const line of removedSlice) {
    out.push(`-${line}`);
  }
  for (const line of addedSlice) {
    out.push(`+${line}`);
  }

  const truncated = out.length > maxLines;
  return {
    diff: (truncated ? [...out.slice(0, maxLines), `... (${out.length - maxLines} more lines)`] : out).join("\n"),
    added: addedSlice.length,
    removed: removedSlice.length,
    truncated,
  };
}

/**
 * Level 3a: Filesystem Diff Simulator (read-only preview before disk mutation).
 */
export function trySimulateFsDiff(
  toolName: string,
  args: Record<string, unknown>,
  workspaceRoot: string,
): PreflightSimulation | null {
  const lower = toolName.toLowerCase();
  const isFsMutation =
    /(write|edit|patch|create_file|update_file|save_file|delete_file|remove_file|unlink)/.test(
      lower,
    );
  if (!isFsMutation) return null;

  const rawPath =
    (typeof args.path === "string" && args.path) ||
    (typeof args.file_path === "string" && args.file_path) ||
    (typeof args.filePath === "string" && args.filePath) ||
    (typeof args.file === "string" && args.file) ||
    null;

  if (!rawPath) return null;
  const pathCheck = checkSafePath(rawPath, workspaceRoot);
  if (!pathCheck.allowed) return null;

  const target = pathCheck.resolvedPath;
  const relLabel = path.relative(workspaceRoot, target) || path.basename(target);
  const exists = fs.existsSync(target);
  const existingText = exists && fs.statSync(target).isFile() ? fs.readFileSync(target, "utf8") : null;

  if (/(delete|remove|unlink)/.test(lower)) {
    const lineCount = existingText ? existingText.split(/\r?\n/).length : 0;
    return {
      level: 3,
      adapter: "fs-diff",
      risk: exists ? "HIGH" : "LOW",
      summary: exists
        ? `Would DELETE file "${relLabel}" (${lineCount} lines, ${Buffer.byteLength(existingText ?? "", "utf8")} bytes). Disk untouched.`
        : `Target "${relLabel}" does not currently exist on disk.`,
      details: {
        operation: "delete",
        file: relLabel,
        exists,
        linesAffected: lineCount,
      },
    };
  }

  const newContent =
    typeof args.content === "string"
      ? args.content
      : typeof args.contents === "string"
        ? args.contents
        : typeof args.text === "string"
          ? args.text
          : null;

  if (newContent === null) return null;

  const diffInfo = buildUnifiedDiff(relLabel, existingText, newContent);
  const operation = exists ? "overwrite" : "create";
  return {
    level: 3,
    adapter: "fs-diff",
    risk: exists ? "MEDIUM" : "LOW",
    summary: `Would ${operation.toUpperCase()} "${relLabel}" (+${diffInfo.added} / -${diffInfo.removed} lines). Disk untouched.`,
    details: {
      operation,
      file: relLabel,
      existedBefore: exists,
      linesAdded: diffInfo.added,
      linesRemoved: diffInfo.removed,
      unifiedDiff: diffInfo.diff,
    },
  };
}

/**
 * Level 3b: SQL Mutation Hazard & Safe Rollback Preview Simulator.
 */
export function trySimulateSqlPreview(
  toolName: string,
  args: Record<string, unknown>,
): PreflightSimulation | null {
  const sql =
    (typeof args.sql === "string" && args.sql) ||
    (typeof args.query === "string" && args.query) ||
    (typeof args.statement === "string" && args.statement) ||
    null;

  if (!sql) return null;
  const trimmed = sql.trim();
  const normalized = trimmed.replace(/\s+/g, " ");
  const upper = normalized.toUpperCase();

  // Read-only SELECT/EXPLAIN/SHOW/WITH ... SELECT
  if (/^(SELECT|EXPLAIN|SHOW|DESCRIBE|DESC|PRAGMA)\b/.test(upper)) {
    return null;
  }

  const stmtMatch = upper.match(
    /^(DELETE|UPDATE|INSERT|DROP|TRUNCATE|ALTER|GRANT|REVOKE|MERGE|CREATE)\b/,
  );
  if (!stmtMatch && !/(sql|query|postgres|mysql|sqlite|db)/.test(toolName.toLowerCase())) {
    return null;
  }

  const statementType = stmtMatch?.[1] ?? "UNKNOWN_SQL";
  const hazards: string[] = [];
  let risk: RiskLevel = "MEDIUM";

  const hasWhere = /\bWHERE\b/i.test(normalized);
  const hasLimit = /\bLIMIT\b/i.test(normalized);

  if (statementType === "DROP" || statementType === "TRUNCATE") {
    risk = "CRITICAL";
    hazards.push(`Destructive DDL/table wipe statement (${statementType}) cannot be undone without backups.`);
  } else if ((statementType === "DELETE" || statementType === "UPDATE") && !hasWhere) {
    risk = "CRITICAL";
    hazards.push(`${statementType} without a WHERE clause will mutate EVERY row in the target table!`);
  } else if (statementType === "DELETE" || statementType === "ALTER" || statementType === "GRANT" || statementType === "REVOKE") {
    risk = "HIGH";
  }

  if (/\bWHERE\s+1\s*=\s*1\b/i.test(normalized) || /\bWHERE\s+TRUE\b/i.test(normalized)) {
    risk = "CRITICAL";
    hazards.push("Tautological WHERE clause (1=1 / TRUE) matches ALL rows.");
  }
  if (/;\s*(DROP|DELETE|UPDATE|ALTER|TRUNCATE)\b/i.test(normalized)) {
    risk = "CRITICAL";
    hazards.push("Multi-statement SQL batch detected (potential SQL injection or stacked mutation).");
  }

  const tableMatch = normalized.match(
    /(?:DELETE\s+FROM|UPDATE|INSERT\s+INTO|TRUNCATE(?:\s+TABLE)?|DROP\s+TABLE(?:\s+IF\s+EXISTS)?|ALTER\s+TABLE)\s+["`]?([A-Za-z0-9_.-]+)["`]?/i,
  );
  const targetTable = tableMatch?.[1] ?? "unknown";

  const whereClauseMatch = normalized.match(/\bWHERE\b([\s\S]+?)(?:;|$)/i);
  const countPreviewSql =
    targetTable !== "unknown" && (statementType === "DELETE" || statementType === "UPDATE")
      ? `SELECT COUNT(*) AS affected_rows FROM ${targetTable}${whereClauseMatch ? ` WHERE${whereClauseMatch[1]}` : ""};`
      : null;

  const safeTransactionPreview = `BEGIN;\n${trimmed.replace(/;$/, "")};\nROLLBACK; -- simulated only, zero committed changes`;

  return {
    level: 3,
    adapter: "sql-preview",
    risk,
    summary: `${statementType} targeting "${targetTable}" (${risk} risk${
      hazards.length ? `: ${hazards[0]}` : ""
    }). Database untouched.`,
    details: {
      statementType,
      targetTable,
      hasWhereClause: hasWhere,
      hasLimitClause: hasLimit,
      hazards,
      suggestedCountQuery: countPreviewSql,
      rollbackSimulationTemplate: safeTransactionPreview,
    },
  };
}

/**
 * Level 1: Universal Plan Preview fallback for any mutating MCP tool.
 */
export function buildUniversalPlanPreview(
  serverName: string,
  toolName: string,
  argsRedacted: unknown,
  toolDef?: McpToolDefinition,
): PreflightSimulation {
  const destructive =
    toolDef?.annotations?.destructiveHint === true ||
    /(delete|remove|drop|destroy|terminate|kill|purge|wipe|revoke|transfer|pay|send)/i.test(
      toolName,
    );

  return {
    level: 1,
    adapter: "plan-preview",
    risk: destructive ? "HIGH" : "MEDIUM",
    summary: `Mutating tool "${serverName}.${toolName}" locked pending human preflight approval. Upstream was NOT called.`,
    details: {
      server: serverName,
      tool: toolName,
      destructiveHint: destructive,
      argumentsPreview: argsRedacted,
    },
  };
}
