import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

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

const SENSITIVE_VALUE_PATTERNS: readonly RegExp[] = [
  /(?:^|[\s"'=])\/etc\/(?:passwd|shadow|sudoers|ssh\/)/i,
  /(?:^|[\s"'=])\/proc\/self\/environ\b/i,
  /(?:^|[\s"'=])~\/\.ssh\//i,
  /(?:^|[\s"'=])~\/\.aws\/credentials/i,
  /(?:^|[\s"'=])~\/\.gnupg\//i,
  /(?:^|[\s"'=])~\/\.kube\//i,
  /(?:^|[\s"'=])~\/\.npmrc\b/i,
  /(?:^|[\s"'=])~\/\.netrc\b/i,
  /(?:^|[\s"'=])~\/\.config\/gcloud\//i,
  /(?:^|[\\/])\.mcp-lockout[\\/](?:audit\.key|audit\.jsonl|plans\.json|tools\.lock\.json)\b/i,
  /file:\/\/\/etc\//i,
];

const CONTROL_PLANE_FILENAMES = new Set(["mcp-lockout.yaml", "mcp-lockout.yml"]);

function isControlPlanePath(realTarget: string, realRoot: string): string | null {
  const rel = path.relative(realRoot, realTarget);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return null;
  }
  const segments = rel.split(path.sep).filter(Boolean);
  const lowerSegments = segments.map((s) => s.toLowerCase());
  if (lowerSegments.includes(".mcp-lockout")) {
    return "mcp-lockout control-plane state directory (.mcp-lockout) is protected from agent access.";
  }
  if (segments.length === 1 && CONTROL_PLANE_FILENAMES.has(lowerSegments[0]!)) {
    return `mcp-lockout policy file (${segments[0]}) is protected from agent access.`;
  }
  if (
    lowerSegments.length >= 2 &&
    lowerSegments[0] === ".git" &&
    (lowerSegments[1] === "hooks" || lowerSegments[1] === "config")
  ) {
    return `Protected git control path (.git/${segments[1]}) is blocked from agent access.`;
  }
  return null;
}

function normalizeRawPath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (/^file:\/\//i.test(trimmed)) {
    try {
      return fileURLToPath(trimmed);
    } catch {
      return trimmed.replace(/^file:\/\//i, "");
    }
  }
  return trimmed;
}

export function checkSafePath(
  rawPath: string,
  workspaceRoot: string,
  extraBlockedPaths: readonly string[] = [],
): PathCheckResult {
  if (!rawPath || typeof rawPath !== "string") {
    return { allowed: true, resolvedPath: "" };
  }
  if (rawPath.includes("\0")) {
    return { allowed: false, resolvedPath: rawPath, reason: "Null byte in path is forbidden." };
  }

  const normalized = normalizeRawPath(rawPath);
  // Ignore non-file URLs (https://, postgres://, etc.) when inspected via `uri`
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(normalized)) {
    return { allowed: true, resolvedPath: normalized };
  }

  const expanded = normalized.startsWith("~/")
    ? path.join(os.homedir(), normalized.slice(2))
    : normalized;

  const candidate = path.isAbsolute(expanded)
    ? expanded
    : path.resolve(workspaceRoot, expanded);

  const realRoot = realResolve(workspaceRoot);
  const realTarget = realResolve(candidate);

  const baseName = path.basename(realTarget);
  const lowerBase = baseName.toLowerCase();
  if (lowerBase === ".env" || (lowerBase.startsWith(".env.") && lowerBase !== ".env.example")) {
    return {
      allowed: false,
      resolvedPath: realTarget,
      reason: `Sensitive environment file blocked: ${baseName}`,
    };
  }

  const controlPlaneReason = isControlPlanePath(realTarget, realRoot);
  if (controlPlaneReason) {
    return {
      allowed: false,
      resolvedPath: realTarget,
      reason: controlPlaneReason,
    };
  }

  for (const extra of extraBlockedPaths) {
    if (!extra) continue;
    const realExtra = realResolve(extra);
    if (isSubPath(realTarget, realExtra)) {
      return {
        allowed: false,
        resolvedPath: realTarget,
        reason: `Protected mcp-lockout control-plane path blocked: ${extra}`,
      };
    }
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
  extraBlockedPaths: readonly string[] = [],
): { violations: Array<{ arg: string; value: string; reason: string }> } {
  const violations: Array<{ arg: string; value: string; reason: string }> = [];
  const lowerNames = new Set(pathArgNames.map((n) => n.toLowerCase()));

  const walk = (obj: Record<string, unknown>, prefix = ""): void => {
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      if (typeof v === "string") {
        if (lowerNames.has(k.toLowerCase()) || /^file:\/\//i.test(v.trim())) {
          const res = checkSafePath(v, workspaceRoot, extraBlockedPaths);
          if (!res.allowed) {
            violations.push({ arg: full, value: v, reason: res.reason ?? "Blocked path" });
          }
        } else if (SENSITIVE_VALUE_PATTERNS.some((re) => re.test(v))) {
          violations.push({
            arg: full,
            value: v,
            reason: "Sensitive system or credential file path reference blocked.",
          });
        }
      } else if (Array.isArray(v)) {
        const isPathArray = lowerNames.has(k.toLowerCase());
        v.forEach((item, idx) => {
          const itemPath = `${full}[${idx}]`;
          if (typeof item === "string" && isPathArray) {
            const res = checkSafePath(item, workspaceRoot, extraBlockedPaths);
            if (!res.allowed) {
              violations.push({ arg: itemPath, value: item, reason: res.reason ?? "Blocked path" });
            }
          } else if (item && typeof item === "object" && !Array.isArray(item)) {
            walk(item as Record<string, unknown>, itemPath);
          }
        });
      } else if (v && typeof v === "object") {
        walk(v as Record<string, unknown>, full);
      }
    }
  };

  walk(args);
  return { violations };
}
