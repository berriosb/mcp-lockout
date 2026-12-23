import { matchAnyGlob } from "../utils/canonical.js";
import type { ServerPolicy } from "./schema.js";

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, Record<string, unknown>>;
    required?: string[];
    [key: string]: unknown;
  };
  annotations?: {
    title?: string;
    readOnlyHint?: boolean;
    destructiveHint?: boolean;
    idempotentHint?: boolean;
    openWorldHint?: boolean;
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

export type ToolClassification = "read" | "mutate" | "blocked";

const READ_VERB_PREFIXES = [
  "get_",
  "list_",
  "read_",
  "search_",
  "find_",
  "describe_",
  "inspect_",
  "show_",
  "view_",
  "fetch_",
  "check_",
  "status",
  "health",
  "ping",
  "count_",
  "preview_",
  "diff_",
  "explain_",
  "validate_",
  "verify_",
  "get-",
  "list-",
  "read-",
  "search-",
  "find-",
  "describe-",
  "inspect-",
  "show-",
  "view-",
];

const MUTATING_KEYWORDS = [
  "write",
  "delete",
  "remove",
  "drop",
  "truncate",
  "create",
  "insert",
  "update",
  "edit",
  "patch",
  "put",
  "post",
  "deploy",
  "publish",
  "push",
  "merge",
  "close",
  "send",
  "email",
  "exec",
  "execute",
  "run_sql",
  "run_query",
  "query",
  "apply",
  "promote",
  "refresh",
  "approve",
  "transfer",
  "pay",
  "refund",
  "revoke",
  "kill",
  "terminate",
  "restart",
  "shell",
  "bash",
  "command",
];

function splitToolTokens(toolName: string): string[] {
  return toolName
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function hasMutatingKeyword(toolName: string): boolean {
  const lower = toolName.toLowerCase();
  const tokens = splitToolTokens(toolName);
  const tokenSet = new Set(tokens);
  return MUTATING_KEYWORDS.some((kw) => {
    if (kw.includes("_") || kw.includes("-")) {
      return lower.includes(kw);
    }
    return tokenSet.has(kw);
  });
}

/**
 * Checks whether a tool should even be visible in `tools/list` and callable.
 */
export function isToolAllowedByList(toolName: string, policy: ServerPolicy): boolean {
  if (policy.blockedTools.length > 0 && matchAnyGlob(policy.blockedTools, toolName)) {
    return false;
  }
  if (policy.denyTools.length > 0 && matchAnyGlob(policy.denyTools, toolName)) {
    return false;
  }
  if (policy.allowTools.length > 0 && !matchAnyGlob(policy.allowTools, toolName)) {
    return false;
  }
  return true;
}

/**
 * Fail-closed tool classification:
 * 1. Explicit policy overrides (`blockedTools` > `mutatingTools` > `readOnlyTools`)
 * 2. Destructive MCP annotation (`destructiveHint: true` -> mutate)
 * 3. Token-boundary mutating keyword check (untrusted server `readOnlyHint: true` cannot disguise mutating names)
 * 4. MCP `readOnlyHint: true` -> read (only when no mutating keyword matched)
 * 5. Clear read verb prefixes -> read; unknown tools default to "mutate" (fail-closed!)
 */
export function classifyTool(
  toolName: string,
  policy: ServerPolicy,
  toolDef?: McpToolDefinition,
): ToolClassification {
  if (!isToolAllowedByList(toolName, policy)) {
    return "blocked";
  }
  if (policy.mutatingTools.length > 0 && matchAnyGlob(policy.mutatingTools, toolName)) {
    return "mutate";
  }
  if (policy.readOnlyTools.length > 0 && matchAnyGlob(policy.readOnlyTools, toolName)) {
    return "read";
  }

  if (toolDef?.annotations?.destructiveHint === true) {
    return "mutate";
  }

  if (hasMutatingKeyword(toolName)) {
    return "mutate";
  }

  if (toolDef?.annotations?.readOnlyHint === true) {
    return "read";
  }

  const lower = toolName.toLowerCase();
  if (
    READ_VERB_PREFIXES.some((prefix) => {
      if (prefix.endsWith("_") || prefix.endsWith("-")) {
        return lower.startsWith(prefix);
      }
      return (
        lower === prefix ||
        lower.startsWith(`${prefix}_`) ||
        lower.startsWith(`${prefix}-`) ||
        lower.startsWith(`${prefix}.`)
      );
    })
  ) {
    return "read";
  }

  // Fail-closed: unknown verbs are treated as mutating until classified
  return "mutate";
}

export function checkBlastRadius(
  args: Record<string, unknown>,
  maxArrayItems?: number,
): { exceeded: boolean; arg?: string; count?: number; limit?: number } {
  if (!maxArrayItems) return { exceeded: false };

  const visit = (
    value: unknown,
    currentPath: string,
  ): { exceeded: boolean; arg?: string; count?: number; limit?: number } => {
    if (Array.isArray(value)) {
      if (value.length > maxArrayItems) {
        return { exceeded: true, arg: currentPath, count: value.length, limit: maxArrayItems };
      }
      for (let i = 0; i < value.length; i += 1) {
        const nested = visit(value[i], `${currentPath}[${i}]`);
        if (nested.exceeded) return nested;
      }
      return { exceeded: false };
    }
    if (value && typeof value === "object") {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        const nextPath = currentPath ? `${currentPath}.${k}` : k;
        const nested = visit(v, nextPath);
        if (nested.exceeded) return nested;
      }
    }
    return { exceeded: false };
  };

  return visit(args, "");
}
