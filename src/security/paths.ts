import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface PathCheckResult {
  allowed: boolean;
  resolvedPath: string;
  reason?: string;
}

function getBlockedPrefixes(): string[] {
  const home = os.homedir();
  const base = [
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    path.join(home, ".ssh"),
    path.join(home, ".aws"),
    path.join(home, ".gnupg"),
    path.join(home, ".kube"),
    path.join(home, ".config", "gcloud"),
    path.join(home, ".npmrc"),
    path.join(home, ".netrc"),
  ];
  return base.map((p) => path.resolve(p));
}

function isSubPath(target: string, parent: string): boolean {
  const rel = path.relative(parent, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Resolves symlinks on the deepest existing ancestor so non-existent target files
 * inside symlinked directories cannot escape workspaceRoot.
 */
function realResolve(candidate: string): string {
  const abs = path.resolve(candidate);
  let cur = abs;
  const tail: string[] = [];
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    tail.unshift(path.basename(cur));
    cur = parent;
  }
  let realBase = cur;
  try {
    if (fs.existsSync(cur)) {
      realBase = fs.realpathSync(cur);
    }
  } catch {
    realBase = cur;
  }
  return path.resolve(realBase, ...tail);
}

export function checkSafePath(rawPath: string, workspaceRoot: string): PathCheckResult {
  if (!rawPath || typeof rawPath !== "string") {
    return { allowed: true, resolvedPath: "" };
  }
  if (rawPath.includes("\0")) {
    return { allowed: false, resolvedPath: rawPath, reason: "Null byte in path is forbidden." };
  }

  const expanded = rawPath.startsWith("~/")
    ? path.join(os.homedir(), rawPath.slice(2))
    : rawPath;

  const candidate = path.isAbsolute(expanded)
    ? expanded
    : path.resolve(workspaceRoot, expanded);

  const realRoot = realResolve(workspaceRoot);
  const realTarget = realResolve(candidate);

  const baseName = path.basename(realTarget);
  if (baseName === ".env" || (baseName.startsWith(".env.") && baseName !== ".env.example")) {
    return {
      allowed: false,
      resolvedPath: realTarget,
      reason: `Sensitive environment file blocked: ${baseName}`,
    };
  }

  for (const blocked of getBlockedPrefixes()) {
    const realBlocked = realResolve(blocked);
    if (isSubPath(realTarget, realBlocked)) {
      return {
        allowed: false,
        resolvedPath: realTarget,
        reason: `System/credential directory blocked: ${blocked}`,
      };
    }
  }

  if (!isSubPath(realTarget, realRoot)) {
    return {
      allowed: false,
      resolvedPath: realTarget,
      reason: `Path escapes workspaceRoot (${realRoot}): ${realTarget}`,
    };
  }

  return { allowed: true, resolvedPath: realTarget };
}

export function inspectPathArgs(
  args: Record<string, unknown>,
  pathArgNames: readonly string[],
  workspaceRoot: string,
): { violations: Array<{ arg: string; value: string; reason: string }> } {
  const violations: Array<{ arg: string; value: string; reason: string }> = [];
  const lowerNames = new Set(pathArgNames.map((n) => n.toLowerCase()));

  const walk = (obj: Record<string, unknown>, prefix = ""): void => {
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      if (typeof v === "string" && lowerNames.has(k.toLowerCase())) {
        const res = checkSafePath(v, workspaceRoot);
        if (!res.allowed) {
          violations.push({ arg: full, value: v, reason: res.reason ?? "Blocked path" });
        }
      } else if (Array.isArray(v) && lowerNames.has(k.toLowerCase())) {
        for (const item of v) {
          if (typeof item === "string") {
            const res = checkSafePath(item, workspaceRoot);
            if (!res.allowed) {
              violations.push({ arg: full, value: item, reason: res.reason ?? "Blocked path" });
            }
          }
        }
      } else if (v && typeof v === "object" && !Array.isArray(v)) {
        walk(v as Record<string, unknown>, full);
      }
    }
  };

  walk(args);
  return { violations };
}
