import fs from "node:fs";
import path from "node:path";
import { checkSafePath } from "../security/paths.js";
import { stripSqlCommentsAndLiterals, type PreflightSimulation, type RiskLevel } from "./preflight.js";

interface SqliteStatement {
  get(...params: unknown[]): Record<string, unknown> | undefined;
  run(...params: unknown[]): { changes: number | bigint };
}

interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface NodeSqliteModule {
  DatabaseSync: new (location: string) => SqliteDatabase;
}

const SAFE_LIVE_DML = new Set([
  "DELETE",
  "UPDATE",
  "INSERT",
  "CTE_DELETE",
  "CTE_UPDATE",
  "CTE_INSERT",
]);

const FORBIDDEN_LIVE_SQL_RE = /\b(load_extension|ATTACH|DETACH|PRAGMA|VACUUM)\b/i;
const ALLOWED_SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
const SAFE_IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

async function loadNodeSqlite(): Promise<NodeSqliteModule | null> {
  try {
    // Dynamic string specifier keeps TypeScript/Node 20 compatible without optional peer deps
    const modName = "node:sqlite";
    const mod = (await import(modName)) as unknown as Partial<NodeSqliteModule>;
    if (typeof mod.DatabaseSync === "function") {
      return mod as NodeSqliteModule;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Level 3c: Live transactional SQLite `BEGIN ... ROLLBACK` simulator (Node >= 22 built-in `node:sqlite`).
 * Executes single DML statements inside an immediately rolled-back transaction to measure exact
 * affected row counts with ZERO committed changes. Gracefully returns null on Node 20 or DDL/stacked SQL.
 * Rejects dangerous SQLite primitives (`load_extension`, `ATTACH`, `DETACH`, `PRAGMA`, `VACUUM`).
 */
export async function tryEnrichSqlWithLiveSqlite(
  args: Record<string, unknown>,
  staticSim: PreflightSimulation,
  workspaceRoot: string,
  configuredDbPath?: string,
): Promise<PreflightSimulation | null> {
  const details = staticSim.details;
  const statementType = String(details.statementType ?? "");
  const statementCount = Number(details.statementCount ?? 1);
  if (statementCount !== 1 || !SAFE_LIVE_DML.has(statementType)) {
    return null;
  }

  const sql =
    (typeof args.sql === "string" && args.sql) ||
    (typeof args.query === "string" && args.query) ||
    (typeof args.statement === "string" && args.statement) ||
    null;
  if (!sql) return null;

  // Reject dangerous SQLite extensions/commands before opening the database
  const scrubbedSql = stripSqlCommentsAndLiterals(sql);
  const forbiddenMatch = scrubbedSql.match(FORBIDDEN_LIVE_SQL_RE);
  if (forbiddenMatch) {
    return {
      ...staticSim,
      risk: "CRITICAL",
      details: {
        ...details,
        liveRollbackAttempted: false,
        liveRollbackError: `Refused live SQLite simulation containing forbidden keyword "${forbiddenMatch[1]}".`,
      },
    };
  }

  const argDbPath =
    (typeof args.db_path === "string" ? args.db_path : undefined) ??
    (typeof args.database === "string" ? args.database : undefined) ??
    (typeof args.sqlite_path === "string" ? args.sqlite_path : undefined);

  const rawDbPath = configuredDbPath ?? argDbPath;
  if (!rawDbPath) return null;

  // When not explicitly pinned in mcp-lockout.yaml, only accept existing .db/.sqlite/.sqlite3 files inside workspace
  if (!configuredDbPath && !ALLOWED_SQLITE_EXT_RE.test(rawDbPath)) {
    return null;
  }

  const safeDb = checkSafePath(rawDbPath, workspaceRoot);
  if (!safeDb.allowed || !fs.existsSync(safeDb.resolvedPath) || !fs.statSync(safeDb.resolvedPath).isFile()) {
    return null;
  }

  const sqlite = await loadNodeSqlite();
  if (!sqlite) return null;

  const targetTable = String(details.targetTable ?? "unknown");
  const cleanTable = targetTable.includes(".") ? targetTable.split(".").pop() ?? "" : targetTable;
  const canCountTable = SAFE_IDENT.test(cleanTable);

  let db: SqliteDatabase | null = null;
  let inTx = false;
  try {
    db = new sqlite.DatabaseSync(safeDb.resolvedPath);
    db.exec("BEGIN IMMEDIATE;");
    inTx = true;

    let totalRowsBefore: number | null = null;
    if (canCountTable) {
      try {
        const row = db.prepare(`SELECT COUNT(*) AS c FROM "${cleanTable}"`).get();
        if (row && typeof row.c === "number") totalRowsBefore = row.c;
      } catch {
        totalRowsBefore = null;
      }
    }

    const res = db.prepare(sql.trim().replace(/;$/, "")).run();
    const affectedRows = Number(res.changes ?? 0);

    let totalRowsAfter: number | null = null;
    if (canCountTable) {
      try {
        const row = db.prepare(`SELECT COUNT(*) AS c FROM "${cleanTable}"`).get();
        if (row && typeof row.c === "number") totalRowsAfter = row.c;
      } catch {
        totalRowsAfter = null;
      }
    }

    db.exec("ROLLBACK;");
    inTx = false;

    const percentAffected =
      totalRowsBefore !== null && totalRowsBefore > 0
        ? Number(((affectedRows / totalRowsBefore) * 100).toFixed(1))
        : null;

    let risk: RiskLevel = staticSim.risk;
    if (
      (statementType === "DELETE" ||
        statementType === "UPDATE" ||
        statementType === "CTE_DELETE" ||
        statementType === "CTE_UPDATE") &&
      totalRowsBefore !== null &&
      totalRowsBefore > 0 &&
      affectedRows / totalRowsBefore >= 0.5
    ) {
      risk = "CRITICAL";
    } else if (affectedRows === 0 && risk === "MEDIUM") {
      risk = "LOW";
    }

    const relDb = path.relative(workspaceRoot, safeDb.resolvedPath) || path.basename(safeDb.resolvedPath);
    const scopeTxt =
      totalRowsBefore !== null
        ? `${affectedRows} of ${totalRowsBefore} rows (${percentAffected}%)`
        : `${affectedRows} rows`;

    return {
      level: 3,
      adapter: "sql-live-rollback",
      risk,
      summary: `Live SQLite ROLLBACK simulation on "${relDb}" (0 committed): ${statementType} would affect ${scopeTxt} in "${targetTable}".`,
      details: {
        ...details,
        liveRollback: true,
        database: relDb,
        affectedRows,
        totalRowsBefore,
        totalRowsAfter,
        percentAffected,
        committedChanges: 0,
      },
    };
  } catch (err) {
    if (db && inTx) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error
      }
    }
    return {
      ...staticSim,
      details: {
        ...details,
        liveRollbackAttempted: true,
        liveRollbackError: err instanceof Error ? err.message : String(err),
      },
    };
  } finally {
    if (db) {
      if (inTx) {
        try {
          db.exec("ROLLBACK;");
        } catch {
          // ignore
        }
      }
      try {
        db.close();
      } catch {
        // ignore
      }
    }
  }
}
