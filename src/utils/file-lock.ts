import { randomBytes } from "node:crypto";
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
 * Zero-dependency advisory file lock using atomic O_CREAT|O_EXCL (`wx`)
 * with unique ownership tokens so stale recovery never unlinks another
 * process's newly acquired lock.
 */
export function withFileLock<T>(targetPath: string, fn: () => T, options?: LockOptions): T {
  const lockPath = `${targetPath}.lock`;
  const timeoutMs = options?.timeoutMs ?? 5000;
  const staleMs = options?.staleMs ?? 15000;
  const retryDelayMs = options?.retryDelayMs ?? 12;
  const ownerToken = `${process.pid}:${Date.now()}:${randomBytes(4).toString("hex")}`;

  fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });

  const deadline = Date.now() + timeoutMs;
  let fd: number | null = null;

  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, "wx", 0o600);
      fs.writeFileSync(fd, `${ownerToken}\n`, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== "EEXIST") {
        throw err;
      }
      // Recover stale lock left behind by a hard-killed process using a short-lived reaper lock
      // so two contenders cannot both detect staleness and unlink a newly acquired lock.
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) {
          const reapPath = `${lockPath}.reap`;
          let reapFd: number | null = null;
          try {
            try {
              reapFd = fs.openSync(reapPath, "wx", 0o600);
            } catch (reapErr) {
              const reapCode = (reapErr as NodeJS.ErrnoException)?.code;
              if (reapCode === "EEXIST") {
                try {
                  const reapStat = fs.statSync(reapPath);
                  if (Date.now() - reapStat.mtimeMs > staleMs) {
                    fs.unlinkSync(reapPath);
                  }
                } catch {
                  // ignore concurrent cleanup
                }
              }
              throw reapErr;
            }
            const recheck = fs.statSync(lockPath);
            if (Date.now() - recheck.mtimeMs > staleMs) {
              fs.unlinkSync(lockPath);
            }
          } catch {
            // Another contender is reaping or the lock was just released
          } finally {
            if (reapFd !== null) {
              try {
                fs.closeSync(reapFd);
              } catch {
                // ignore
              }
              try {
                fs.unlinkSync(reapPath);
              } catch {
                // ignore
              }
            }
          }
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
      // Verify we still own the lock before removing it
      const current = fs.readFileSync(lockPath, "utf8").trim();
      if (current === ownerToken) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // ignore unlink/read error if already cleaned up
    }
  }
}

/**
 * Crash-safe atomic write via unique temp file in same directory + fsync + renameSync.
 * Ensures readers never observe truncated or half-written state/config files.
 */
export function writeFileAtomic(filePath: string, content: string, mode = 0o600): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const nonce = randomBytes(4).toString("hex");
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${nonce}.tmp`;
  const fd = fs.openSync(tmpPath, "w", mode);
  try {
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
  fs.closeSync(fd);
  fs.renameSync(tmpPath, filePath);
}
