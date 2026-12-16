import fs from "node:fs";
import path from "node:path";

export interface LockOptions {
  timeoutMs?: number;
  staleMs?: number;
  retryDelayMs?: number;
}

function sleepSync(ms: number): void {
  const buf = new SharedArrayBuffer(4);
  const arr = new Int32Array(buf);
  Atomics.wait(arr, 0, 0, ms);
}

/**
 * Zero-dependency advisory file lock using atomic O_CREAT|O_EXCL (`wx`).
 * Prevents TOCTOU races when multiple agent proxies (e.g. Claude Code + OpenCode)
 * concurrently append to audit.jsonl or mutate plans.json.
 */
export function withFileLock<T>(targetPath: string, fn: () => T, options?: LockOptions): T {
  const lockPath = `${targetPath}.lock`;
  const timeoutMs = options?.timeoutMs ?? 5000;
  const staleMs = options?.staleMs ?? 15000;
  const retryDelayMs = options?.retryDelayMs ?? 12;

  fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });

  const deadline = Date.now() + timeoutMs;
  let fd: number | null = null;

  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeFileSync(fd, `${process.pid}:${Date.now()}\n`, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") {
        throw err;
      }
      // Recover stale lock left behind by a hard-killed process
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for lock on ${targetPath} (${timeoutMs}ms)`);
      }
      sleepSync(retryDelayMs);
    }
  }

  try {
    return fn();
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore close error
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore unlink error
    }
  }
}

/**
 * Atomic write via temp file in same directory + renameSync.
 * Ensures readers never observe half-written JSON files.
 */
export function writeFileAtomic(filePath: string, content: string, mode = 0o600): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode });
  fs.renameSync(tmpPath, filePath);
}
