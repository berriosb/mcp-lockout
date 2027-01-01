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
 * Deterministic multi-hunk unified diff using compact LCS DP (bounded matrix for safety)
 * with graceful fallback to a single prefix/suffix hunk on very large files.
 */
function buildUnifiedDiff(
  fileLabel: string,
  oldText: string | null,
  newText: string,
  maxLines = 120,
  contextLines = 3,
): { diff: string; added: number; removed: number; hunks: number; truncated: boolean } {
  const oldLines = oldText === null ? [] : oldText.split(/\r?\n/);
  const newLines = newText.split(/\r?\n/);
  const header = [
    `--- ${oldText === null ? "/dev/null" : `a/${fileLabel}`}`,
    `+++ b/${fileLabel}`,
  ];

  // Fast path: identical content
  if (oldText !== null && oldText === newText) {
    return { diff: header.join("\n"), added: 0, removed: 0, hunks: 0, truncated: false };
  }

  // Trim shared prefix/suffix first to shrink LCS DP dramatically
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

  const midOld = oldLines.slice(prefix, oldLines.length - suffix);
  const midNew = newLines.slice(prefix, newLines.length - suffix);

  type DiffOp = { kind: "eq" | "del" | "add"; line: string; oldLine: number; newLine: number };
  const ops: DiffOp[] = [];
  let added = 0;
  let removed = 0;

  // Fallback for huge middle regions to keep memory/CPU strictly bounded
  if (midOld.length * midNew.length > 200_000) {
    const out = [
      ...header,
      `@@ -${prefix + 1},${midOld.length} +${prefix + 1},${midNew.length} @@`,
      ...midOld.map((l) => `-${l}`),
      ...midNew.map((l) => `+${l}`),
    ];
    const truncated = out.length > maxLines;
    return {
      diff: (truncated ? [...out.slice(0, maxLines), `... (${out.length - maxLines} more lines)`] : out).join("\n"),
      added: midNew.length,
      removed: midOld.length,
      hunks: 1,
      truncated,
    };
  }

  // Compute LCS DP on trimmed middle section
  const m = midOld.length;
  const n = midNew.length;
  const cols = n + 1;
  const dp = new Int32Array((m + 1) * cols);
  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (midOld[i] === midNew[j]) {
        dp[i * cols + j] = dp[(i + 1) * cols + (j + 1)]! + 1;
      } else {
        const down = dp[(i + 1) * cols + j]!;
        const right = dp[i * cols + (j + 1)]!;
        dp[i * cols + j] = down >= right ? down : right;
      }
    }
  }

  // Prefix equal ops (limited to context needed by first hunk)
  const preStart = Math.max(0, prefix - contextLines);
  for (let p = preStart; p < prefix; p += 1) {
    ops.push({ kind: "eq", line: oldLines[p]!, oldLine: p + 1, newLine: p + 1 });
  }

  let i = 0;
  let j = 0;
  let oi = prefix + 1;
  let ni = prefix + 1;
  while (i < m && j < n) {
    if (midOld[i] === midNew[j]) {
      ops.push({ kind: "eq", line: midOld[i]!, oldLine: oi++, newLine: ni++ });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * cols + j]! >= dp[i * cols + (j + 1)]!) {
      ops.push({ kind: "del", line: midOld[i]!, oldLine: oi++, newLine: ni });
      removed += 1;
      i += 1;
    } else {
      ops.push({ kind: "add", line: midNew[j]!, oldLine: oi, newLine: ni++ });
      added += 1;
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ kind: "del", line: midOld[i]!, oldLine: oi++, newLine: ni });
    removed += 1;
    i += 1;
  }
  while (j < n) {
    ops.push({ kind: "add", line: midNew[j]!, oldLine: oi, newLine: ni++ });
    added += 1;
    j += 1;
  }

  const sufEnd = Math.min(suffix, contextLines);
  for (let s = 0; s < sufEnd; s += 1) {
    const idx = oldLines.length - suffix + s;
    ops.push({ kind: "eq", line: oldLines[idx]!, oldLine: oi++, newLine: ni++ });
  }

  // Group changed ops into unified hunks with `contextLines` padding
  const changedIndices: number[] = [];
  for (let k = 0; k < ops.length; k += 1) {
    if (ops[k]!.kind !== "eq") changedIndices.push(k);
  }
  const ranges: Array<[number, number]> = [];
  for (const idx of changedIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(ops.length - 1, idx + contextLines);
    const last = ranges[ranges.length - 1];
    if (last && start <= last[1] + 1) {
      last[1] = Math.max(last[1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  const out: string[] = [...header];
  for (const [start, end] of ranges) {
    const slice = ops.slice(start, end + 1);
    const firstOp = slice[0]!;
    const oldCount = slice.filter((o) => o.kind !== "add").length;
    const newCount = slice.filter((o) => o.kind !== "del").length;
    out.push(`@@ -${firstOp.oldLine},${oldCount} +${firstOp.newLine},${newCount} @@`);
    for (const op of slice) {
      const prefixChar = op.kind === "add" ? "+" : op.kind === "del" ? "-" : " ";
      out.push(`${prefixChar}${op.line}`);
    }
  }

  const truncated = out.length > maxLines;
  return {
    diff: (truncated ? [...out.slice(0, maxLines), `... (${out.length - maxLines} more lines)`] : out).join("\n"),
    added,
    removed,
    hunks: ranges.length,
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

  let newContent: string | null =
    typeof args.content === "string"
      ? args.content
      : typeof args.contents === "string"
        ? args.contents
        : typeof args.text === "string"
          ? args.text
          : null;

  let appliedEdits = 0;
  let skippedEdits = 0;
  if (newContent === null && readResult.text !== null) {
    const oldStr =
      typeof args.old_string === "string"
        ? args.old_string
        : typeof args.oldText === "string"
          ? args.oldText
          : typeof args.old_str === "string"
            ? args.old_str
            : null;
    const newStr =
      typeof args.new_string === "string"
        ? args.new_string
        : typeof args.newText === "string"
          ? args.newText
          : typeof args.new_str === "string"
            ? args.new_str
            : null;
    if (oldStr !== null && newStr !== null && readResult.text.includes(oldStr)) {
      newContent = readResult.text.replace(oldStr, () => newStr);
      appliedEdits = 1;
    } else if (Array.isArray(args.edits)) {
      let draft = readResult.text;
      for (const rawEdit of args.edits) {
        if (!rawEdit || typeof rawEdit !== "object") {
          skippedEdits += 1;
          continue;
        }
        const edit = rawEdit as Record<string, unknown>;
        const from =
          typeof edit.oldText === "string"
            ? edit.oldText
            : typeof edit.old_string === "string"
              ? edit.old_string
              : typeof edit.old_str === "string"
                ? edit.old_str
                : null;
        const to =
          typeof edit.newText === "string"
            ? edit.newText
            : typeof edit.new_string === "string"
              ? edit.new_string
              : typeof edit.new_str === "string"
                ? edit.new_str
                : null;
        if (from !== null && to !== null && draft.includes(from)) {
          draft = draft.replace(from, () => to);
          appliedEdits += 1;
        } else {
          skippedEdits += 1;
        }
      }
      if (appliedEdits > 0) {
        newContent = draft;
      }
    }
  }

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
  const operation = appliedEdits > 0 ? "edit" : exists ? "overwrite" : "create";
  return {
    level: 3,
    adapter: "fs-diff",
    risk: exists ? "MEDIUM" : "LOW",
    summary: `Would ${operation.toUpperCase()} "${relLabel}" (+${diffInfo.added} / -${diffInfo.removed} lines${diffInfo.hunks > 1 ? `, ${diffInfo.hunks} hunks` : ""}${skippedEdits > 0 ? `, ${skippedEdits} edit(s) unmatched` : ""}). Disk untouched.`,
    details: {
      operation,
      file: relLabel,
      existedBefore: exists,
      linesAdded: diffInfo.added,
      linesRemoved: diffInfo.removed,
      hunks: diffInfo.hunks,
      ...(appliedEdits > 0 ? { appliedEdits } : {}),
      ...(skippedEdits > 0 ? { skippedEdits } : {}),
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
export function stripSqlComments(sql: string, options?: { backslashEscapes?: boolean }): string {
  const backslashEscapes = options?.backslashEscapes ?? true;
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
      if (backslashEscapes && ch === "\\" && next !== undefined) {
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
export function stripSqlCommentsAndLiterals(
  sql: string,
  options?: { backslashEscapes?: boolean },
): string {
  const backslashEscapes = options?.backslashEscapes ?? true;
  const noComments = stripSqlComments(sql, options);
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
      if (backslashEscapes && ch === "\\" && next !== undefined) {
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
 * Split semicolon-delimited SQL statements while respecting single, double, optional backslash-escaped, and dollar-quoted literals.
 */
function splitSqlStatements(sql: string, options?: { backslashEscapes?: boolean }): string[] {
  const backslashEscapes = options?.backslashEscapes ?? true;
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
      if (backslashEscapes && ch === "\\" && next !== undefined) {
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
  /^(DELETE|UPDATE|INSERT|DROP|TRUNCATE|ALTER|GRANT|REVOKE|MERGE|CREATE|REPLACE|CALL|EXEC|EXECUTE|DO|COPY|ATTACH|DETACH|VACUUM|REINDEX|LOAD|IMPORT|SET|LOCK|PREPARE|DEALLOCATE|ANALYZE|OPTIMIZE|RENAME|BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i;
const MUTATING_PRAGMA_RE = /^PRAGMA\s+[A-Za-z0-9_."]+\s*=/i;
const WRITABLE_CTE_RE = /^WITH\b[\s\S]*\b(DELETE\s+FROM|UPDATE\s+(?:["`]?[\w.-]+["`]?(?:\s+AS\s+["`]?[\w]+["`]?)?)\s+SET|INSERT\s+INTO|MERGE\s+INTO)\b/i;
const EXPLAIN_ANALYZE_MUTATION_RE =
  /^EXPLAIN\b[\s\S]*\bANALYZE\b[\s\S]*\b(DELETE|UPDATE|INSERT|MERGE|DROP|CREATE|ALTER|TRUNCATE|DO|CALL|EXEC|EXECUTE|WITH\b[\s\S]*\b(?:DELETE|UPDATE|INSERT|MERGE))\b/i;
const DANGEROUS_SQL_BODY_RE =
  /\b(INTO\s+(?:OUTFILE|DUMPFILE)|pg_terminate_backend|pg_cancel_backend|lo_export|lo_import|pg_write_file|pg_read_file)\b/i;
const READONLY_SQL_HEAD = /^(SELECT|EXPLAIN|SHOW|DESCRIBE|DESC|PRAGMA|WITH)\b/i;

function isMutatingStatement(stmt: string): boolean {
  const scrubbed = stripSqlCommentsAndLiterals(stmt, { backslashEscapes: false });
  return (
    MUTATING_SQL_HEAD.test(stmt) ||
    MUTATING_PRAGMA_RE.test(stmt) ||
    WRITABLE_CTE_RE.test(scrubbed) ||
    EXPLAIN_ANALYZE_MUTATION_RE.test(scrubbed) ||
    DANGEROUS_SQL_BODY_RE.test(scrubbed)
  );
}

/**
 * Level 3b: Hardened SQL Mutation Hazard & Safe Rollback Preview Simulator.
 * Defeats leading comments, dollar-quoting, standard vs backslash-escaped quote mismatches,
 * stacked queries (`SELECT 1; DROP TABLE ...`), EXPLAIN ANALYZE DML, mutating PRAGMAs, and writable CTEs.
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
  const cleanedBackslash = stripSqlComments(sql, { backslashEscapes: true });
  const statementsBackslash = splitSqlStatements(cleanedBackslash, { backslashEscapes: true });
  const cleanedStandard = stripSqlComments(sql, { backslashEscapes: false });
  const statementsStandard = splitSqlStatements(cleanedStandard, { backslashEscapes: false });
  if (statementsBackslash.length === 0 && statementsStandard.length === 0) return null;

  // Fail closed across dialects: if standard-SQL quote parsing (SQLite/Postgres) exposes a mutating
  // stacked statement that backslash-escaping hid (e.g. `'x\' ; DROP TABLE users; --`), treat as stacked.
  const stdMutating = statementsStandard.filter(isMutatingStatement);
  const bsMutating = statementsBackslash.filter(isMutatingStatement);
  const useStandardParse =
    statementsStandard.length > statementsBackslash.length && stdMutating.length > bsMutating.length;

  const statements = useStandardParse ? statementsStandard : statementsBackslash;
  const mutatingStatements = useStandardParse ? stdMutating : bsMutating;

  // Pure single read-only statement (no stacked queries, no writable CTEs, no EXPLAIN ANALYZE DML, no PRAGMA assignment)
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
  const primaryScrubbed = stripSqlCommentsAndLiterals(primary, {
    backslashEscapes: !useStandardParse,
  }).replace(/\s+/g, " ");
  const isWritableCte = WRITABLE_CTE_RE.test(primaryScrubbed);
  const isMutatingPragma = MUTATING_PRAGMA_RE.test(primary);
  const isExplainAnalyzeDml = EXPLAIN_ANALYZE_MUTATION_RE.test(primaryScrubbed);
  const dangerousBodyMatch = primaryScrubbed.match(DANGEROUS_SQL_BODY_RE);
  const headMatch = primary.match(MUTATING_SQL_HEAD);
  const cteVerb = isWritableCte
    ? primaryScrubbed.match(/\b(DELETE|UPDATE|INSERT|MERGE)\b/i)?.[1]?.toUpperCase()
    : undefined;
  const statementType = isMutatingPragma
    ? "PRAGMA_SET"
    : isExplainAnalyzeDml
      ? "EXPLAIN_ANALYZE_DML"
      : (headMatch?.[1]?.toUpperCase() ?? (cteVerb ? `CTE_${cteVerb}` : dangerousBodyMatch ? "DANGEROUS_SQL" : "UNKNOWN_SQL"));

  const hazards: string[] = [];
  let risk: RiskLevel = "MEDIUM";

  const hasWhere = /\bWHERE\b/i.test(primaryScrubbed);
  const hasLimit = /\bLIMIT\b/i.test(primaryScrubbed);

  if (statements.length > 1) {
    risk = maxRisk(risk, "CRITICAL");
    hazards.push(
      useStandardParse
        ? `Dialect-ambiguous stacked SQL detected (${statements.length} statements under standard SQL quoting; potential backslash-quote bypass).`
        : `Multi-statement SQL batch detected (${statements.length} statements; potential SQL injection or stacked mutation).`,
    );
  }
  if (isExplainAnalyzeDml) {
    risk = maxRisk(risk, "HIGH");
    hazards.push("EXPLAIN ANALYZE executes data-modifying statements against the database.");
  }
  if (dangerousBodyMatch) {
    risk = maxRisk(risk, "CRITICAL");
    hazards.push(`Privileged or file-writing SQL primitive detected (${dangerousBodyMatch[1]}).`);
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

  if (/\bWHERE\s+1\s*=\s*1\b/i.test(primaryScrubbed) || /\bWHERE\s+TRUE\b/i.test(primaryScrubbed)) {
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
