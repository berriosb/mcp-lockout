import fs from "node:fs";
import path from "node:path";
import type { McpToolDefinition } from "../policy/evaluator.js";
import { checkSafePath } from "../security/paths.js";

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface PreflightSimulation {
  level: 1 | 2 | 3;
  adapter: "plan-preview" | "schema-dryrun" | "fs-diff" | "sql-preview" | "sql-live-rollback";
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

const MAX_FS_DIFF_BYTES = 2 * 1024 * 1024;
const RISK_RANK: Record<RiskLevel, number> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
};

function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_RANK[a] >= RISK_RANK[b] ? a : b;
}

function normalizeCandidatePath(raw: string): string {
  if (!raw.startsWith("file://")) return raw;
  try {
    return decodeURIComponent(new URL(raw).pathname);
  } catch {
    return raw;
  }
}

function readTextFileGuarded(
  filePath: string,
): { text: string | null; binary: boolean; tooLarge: boolean; sizeBytes: number } {
  const stat = fs.statSync(filePath);
  if (!stat.isFile()) {
    return { text: null, binary: false, tooLarge: false, sizeBytes: 0 };
  }
  if (stat.size > MAX_FS_DIFF_BYTES) {
    return { text: null, binary: false, tooLarge: true, sizeBytes: stat.size };
  }
  const buf = fs.readFileSync(filePath);
  const probe = buf.subarray(0, Math.min(buf.length, 8192));
  if (probe.includes(0)) {
    return { text: null, binary: true, tooLarge: false, sizeBytes: stat.size };
  }
  return { text: buf.toString("utf8"), binary: false, tooLarge: false, sizeBytes: stat.size };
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

  const rawPathCandidate =
    (typeof args.path === "string" && args.path) ||
    (typeof args.file_path === "string" && args.file_path) ||
    (typeof args.filePath === "string" && args.filePath) ||
    (typeof args.filepath === "string" && args.filepath) ||
    (typeof args.filename === "string" && args.filename) ||
    (typeof args.file_name === "string" && args.file_name) ||
    (typeof args.file === "string" && args.file) ||
    (typeof args.dest === "string" && args.dest) ||
    (typeof args.destination === "string" && args.destination) ||
    (typeof args.target === "string" && args.target) ||
    null;

  if (!rawPathCandidate) return null;
  const rawPath = normalizeCandidatePath(rawPathCandidate);
  const pathCheck = checkSafePath(rawPath, workspaceRoot);
  if (!pathCheck.allowed) return null;

  const target = pathCheck.resolvedPath;
  const relLabel = path.relative(workspaceRoot, target) || path.basename(target);
  const exists = fs.existsSync(target);
  const readResult = exists
    ? readTextFileGuarded(target)
    : { text: null, binary: false, tooLarge: false, sizeBytes: 0 };

  if (/(delete|remove|unlink)/.test(lower)) {
    const lineCount = readResult.text ? readResult.text.split(/\r?\n/).length : 0;
    const sizeBytes = exists ? readResult.sizeBytes : 0;
    return {
      level: 3,
      adapter: "fs-diff",
      risk: exists ? "HIGH" : "LOW",
      summary: !exists
        ? `Target "${relLabel}" does not currently exist on disk.`
        : readResult.binary
          ? `Would DELETE binary file "${relLabel}" (${sizeBytes} bytes). Disk untouched.`
          : readResult.tooLarge
            ? `Would DELETE large file "${relLabel}" (${sizeBytes} bytes; diff skipped). Disk untouched.`
            : `Would DELETE file "${relLabel}" (${lineCount} lines, ${sizeBytes} bytes). Disk untouched.`,
      details: {
        operation: "delete",
        file: relLabel,
        exists,
        sizeBytes,
        binary: readResult.binary,
        diffSkippedTooLarge: readResult.tooLarge,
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

  if (readResult.binary || readResult.tooLarge) {
    return {
      level: 3,
      adapter: "fs-diff",
      risk: "MEDIUM",
      summary: `Would OVERWRITE "${relLabel}" (${readResult.binary ? "binary file" : `${readResult.sizeBytes} bytes > 2 MB`}; text diff skipped). Disk untouched.`,
      details: {
        operation: "overwrite",
        file: relLabel,
        existedBefore: true,
        sizeBytes: readResult.sizeBytes,
        binary: readResult.binary,
        diffSkippedTooLarge: readResult.tooLarge,
        incomingBytes: Buffer.byteLength(newContent, "utf8"),
      },
    };
  }

  const diffInfo = buildUnifiedDiff(relLabel, readResult.text, newContent);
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

function matchDollarQuoteTag(sql: string, index: number): string | null {
  if (sql[index] !== "$") return null;
  const match = sql.slice(index).match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
  return match ? match[0] : null;
}

/**
 * Strip `-- line` and `/* block *\/` SQL comments while preserving single, double, and dollar-quoted literals.
 */
export function stripSqlComments(sql: string): string {
  let out = "";
  let i = 0;
  let inSingle = false;
  let inDouble = false;
  let dollarTag: string | null = null;

  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (dollarTag) {
      if (sql.startsWith(dollarTag, i)) {
        out += dollarTag;
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      out += ch;
      i += 1;
      continue;
    }
    if (inSingle) {
      out += ch;
      if (ch === "\\" && next !== undefined) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'" && next === "'") {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i += 1;
      continue;
    }
    if (inDouble) {
      out += ch;
      if (ch === '"' && next === '"') {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === "$") {
      const tag = matchDollarQuoteTag(sql, i);
      if (tag) {
        dollarTag = tag;
        out += tag;
        i += tag.length;
        continue;
      }
    }
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") i += 1;
      out += " ";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) i += 1;
      i += 2;
      out += " ";
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Replace string literals with empty quotes so keyword checks don't false-positive on data values.
 */
export function stripSqlCommentsAndLiterals(sql: string): string {
  const noComments = stripSqlComments(sql);
  let out = "";
  let i = 0;
  let inSingle = false;
  let dollarTag: string | null = null;

  while (i < noComments.length) {
    const ch = noComments[i]!;
    const next = noComments[i + 1];
    if (dollarTag) {
      if (noComments.startsWith(dollarTag, i)) {
        out += "''";
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      i += 1;
      continue;
    }
    if (inSingle) {
      if (ch === "\\" && next !== undefined) {
        i += 2;
        continue;
      }
      if (ch === "'" && next === "'") {
        i += 2;
        continue;
      }
      if (ch === "'") {
        out += "''";
        inSingle = false;
      }
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i += 1;
      continue;
    }
    if (ch === "$") {
      const tag = matchDollarQuoteTag(noComments, i);
      if (tag) {
        dollarTag = tag;
        i += tag.length;
        continue;
      }
    }
    out += ch;
    i += 1;
  }
  return out;
}

/**
 * Split semicolon-delimited SQL statements while respecting single, double, backslash-escaped, and dollar-quoted literals.
 */
function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let cur = "";
  let inSingle = false;
  let inDouble = false;
  let dollarTag: string | null = null;

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (dollarTag) {
      if (sql.startsWith(dollarTag, i)) {
        cur += dollarTag;
        i += dollarTag.length - 1;
        dollarTag = null;
      } else {
        cur += ch;
      }
      continue;
    }
    if (inSingle) {
      cur += ch;
      if (ch === "\\" && next !== undefined) {
        cur += next;
        i += 1;
      } else if (ch === "'" && next === "'") {
        cur += next;
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      cur += ch;
      if (ch === '"' && next === '"') {
        cur += next;
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      cur += ch;
    } else if (ch === '"') {
      inDouble = true;
      cur += ch;
    } else if (ch === "$") {
      const tag = matchDollarQuoteTag(sql, i);
      if (tag) {
        dollarTag = tag;
        cur += tag;
        i += tag.length - 1;
      } else {
        cur += ch;
      }
    } else if (ch === ";") {
      if (cur.trim()) statements.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) statements.push(cur.trim());
  return statements;
}

const MUTATING_SQL_HEAD =
  /^(DELETE|UPDATE|INSERT|DROP|TRUNCATE|ALTER|GRANT|REVOKE|MERGE|CREATE|REPLACE|CALL|EXEC|EXECUTE|DO|COPY|ATTACH|DETACH|VACUUM|REINDEX|LOAD|IMPORT|SET)\b/i;
const MUTATING_PRAGMA_RE = /^PRAGMA\s+[A-Za-z0-9_."]+\s*=/i;
const WRITABLE_CTE_RE = /^WITH\b[\s\S]*\b(DELETE\s+FROM|UPDATE\s+\S+\s+SET|INSERT\s+INTO)\b/i;
const READONLY_SQL_HEAD = /^(SELECT|EXPLAIN|SHOW|DESCRIBE|DESC|PRAGMA|WITH)\b/i;

/**
 * Level 3b: Hardened SQL Mutation Hazard & Safe Rollback Preview Simulator.
 * Defeats leading comments, dollar-quoting, stacked queries (`SELECT 1; DROP TABLE ...`), mutating PRAGMAs, and writable CTEs.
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
  const cleaned = stripSqlComments(sql);
  const statements = splitSqlStatements(cleaned);
  if (statements.length === 0) return null;

  const mutatingStatements = statements.filter(
    (s) => MUTATING_SQL_HEAD.test(s) || MUTATING_PRAGMA_RE.test(s) || WRITABLE_CTE_RE.test(s),
  );

  // Pure single read-only statement (no stacked queries, no writable CTEs, no PRAGMA assignment)
  if (
    mutatingStatements.length === 0 &&
    statements.length === 1 &&
    READONLY_SQL_HEAD.test(statements[0]!)
  ) {
    return null;
  }

  if (
    mutatingStatements.length === 0 &&
    !/(sql|query|postgres|mysql|sqlite|db)/.test(toolName.toLowerCase())
  ) {
    return null;
  }

  const primary = (mutatingStatements[0] ?? statements[0]!).replace(/\s+/g, " ");
  const isWritableCte = WRITABLE_CTE_RE.test(primary);
  const isMutatingPragma = MUTATING_PRAGMA_RE.test(primary);
  const headMatch = primary.match(MUTATING_SQL_HEAD);
  const cteVerb = isWritableCte
    ? primary.match(/\b(DELETE|UPDATE|INSERT)\b/i)?.[1]?.toUpperCase()
    : undefined;
  const statementType = isMutatingPragma
    ? "PRAGMA_SET"
    : (headMatch?.[1]?.toUpperCase() ?? (cteVerb ? `CTE_${cteVerb}` : "UNKNOWN_SQL"));

  const hazards: string[] = [];
  let risk: RiskLevel = "MEDIUM";

  const hasWhere = /\bWHERE\b/i.test(primary);
  const hasLimit = /\bLIMIT\b/i.test(primary);

  if (statements.length > 1) {
    risk = maxRisk(risk, "CRITICAL");
    hazards.push(
      `Multi-statement SQL batch detected (${statements.length} statements; potential SQL injection or stacked mutation).`,
    );
  }
  if (isWritableCte) {
    risk = maxRisk(risk, "HIGH");
    hazards.push("Data-modifying CTE (WITH ... INSERT/UPDATE/DELETE) mutates rows inside a SELECT wrapper.");
  }
  if (
    statementType === "DROP" ||
    statementType === "TRUNCATE" ||
    statementType === "ATTACH" ||
    statementType === "DETACH" ||
    statementType === "LOAD"
  ) {
    risk = maxRisk(risk, "CRITICAL");
    hazards.push(`Destructive or privileged SQL statement (${statementType}) requires explicit review.`);
  } else if (
    statementType === "DELETE" ||
    statementType === "UPDATE" ||
    statementType === "CTE_DELETE" ||
    statementType === "CTE_UPDATE"
  ) {
    if (!hasWhere) {
      risk = maxRisk(risk, "CRITICAL");
      hazards.push(`${statementType} without a WHERE clause will mutate EVERY row in the target table!`);
    } else if (statementType === "DELETE") {
      risk = maxRisk(risk, "HIGH");
    }
  } else if (
    statementType === "ALTER" ||
    statementType === "GRANT" ||
    statementType === "REVOKE" ||
    statementType === "DO" ||
    statementType === "COPY" ||
    statementType === "PRAGMA_SET" ||
    statementType === "IMPORT"
  ) {
    risk = maxRisk(risk, "HIGH");
  }

  if (/\bWHERE\s+1\s*=\s*1\b/i.test(primary) || /\bWHERE\s+TRUE\b/i.test(primary)) {
    risk = maxRisk(risk, "CRITICAL");
    hazards.push("Tautological WHERE clause (1=1 / TRUE) matches ALL rows.");
  }

  const tableMatch = primary.match(
    /(?:DELETE\s+FROM|UPDATE|INSERT\s+INTO|TRUNCATE(?:\s+TABLE)?|DROP\s+TABLE(?:\s+IF\s+EXISTS)?|ALTER\s+TABLE)\s+["`]?([A-Za-z0-9_.-]+)["`]?/i,
  );
  const targetTable = tableMatch?.[1] ?? "unknown";

  const whereClauseMatch = primary.match(
    /\bWHERE\b([\s\S]+?)(?:\bRETURNING\b|\bORDER\s+BY\b|\bLIMIT\b|\bOFFSET\b|\bFOR\s+UPDATE\b|;|$)/i,
  );
  const wherePredicate = whereClauseMatch?.[1]?.trim();
  const countPreviewSql =
    targetTable !== "unknown" &&
    (statementType === "DELETE" || statementType === "UPDATE" || statementType === "CTE_DELETE" || statementType === "CTE_UPDATE")
      ? `SELECT COUNT(*) AS affected_rows FROM ${targetTable}${wherePredicate ? ` WHERE ${wherePredicate}` : ""};`
      : null;

  const safeTransactionPreview = `BEGIN;\n${sql.trim().replace(/;$/, "")};\nROLLBACK; -- simulated only, zero committed changes`;

  return {
    level: 3,
    adapter: "sql-preview",
    risk,
    summary: `${statementType} targeting "${targetTable}" (${risk} risk${
      hazards.length ? `: ${hazards[0]}` : ""
    }). Database untouched.`,
    details: {
      statementType,
      statementCount: statements.length,
      isWritableCte,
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
