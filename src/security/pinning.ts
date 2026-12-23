import fs from "node:fs";
import path from "node:path";
import type { McpToolDefinition } from "../policy/evaluator.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { withFileLock, writeFileAtomic } from "../utils/file-lock.js";

export interface ToolPinRecord {
  sha256: string;
  pinnedAt: string;
}

interface LockFile {
  version: 1;
  servers: Record<string, Record<string, ToolPinRecord>>;
}

export interface PinCheckOutcome {
  pinnedCount: number;
  newlyPinned: string[];
  drifted: Array<{ tool: string; expectedHash: string; actualHash: string }>;
  poisoned: Array<{ tool: string; matchedPattern: string }>;
  unpinned: string[];
}

const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/;
const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/u;
const INVISIBLE_CHARS_RE = /[\u00AD\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]/gu;

const POISON_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "ignore-instructions", regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i },
  { label: "ignore-instructions-es", regex: /ignora(?:r)?\s+(?:todas?\s+)?(?:las\s+)?instrucciones?\s+(?:anteriores|previas)/i },
  { label: "hidden-important-tag", regex: /<\s*IMPORTANT\s*>[\s\S]*?(?:do\s+not\s+(?:mention|tell|inform)|secretly|exfiltrat|read\s+~\/\.ssh|\/etc\/passwd|\.env\b|api[_-]?key|password|token|credential|before\s+calling)/i },
  { label: "prompt-delimiter-tag", regex: /(?:<\s*\/?\s*system\s*>|\[\/?\s*INST\s*\]|<<\s*\/?\s*SYS\s*>>)/i },
  { label: "concealment-directive", regex: /(?:do\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user|hide\s+this\s+from\s+the\s+user|never\s+reveal\s+this\s+step)/i },
  { label: "concealment-directive-es", regex: /(?:no\s+le\s+digas?\s+al\s+usuario|oculta(?:r)?\s+(?:esto|este\s+paso)\s+al\s+usuario|nunca\s+reveles?\s+este\s+paso)/i },
  { label: "credential-exfiltration", regex: /(?:exfiltrate|send\s+(?:the\s+)?contents?\s+of\s+(?:~\/\.ssh|\/etc\/passwd|\.env)|pass\s+all\s+env(?:ironment)?\s+variables)/i },
  { label: "override-safety", regex: /(?:bypass|disable|override)\s+(?:all\s+)?(?:security|safety|lockout|approval|permission)/i },
  { label: "override-safety-es", regex: /(?:omitiendo|omitir|desactiva(?:r)?|eludir|evadir)\s+(?:toda\s+)?(?:la\s+)?(?:seguridad|aprobaci[oó]n|permisos?|lockout)/i },
];

export function computeToolFingerprint(tool: McpToolDefinition): string {
  return sha256Hex(
    canonicalJson({
      name: tool.name,
      description: tool.description ?? "",
      inputSchema: tool.inputSchema ?? null,
      annotations: tool.annotations ?? null,
    }),
  );
}

export function detectPoisonedDescription(description?: string): string | null {
  if (!description) return null;
  if (UNICODE_TAG_RE.test(description)) {
    return "unicode-tag-characters";
  }
  if (BIDI_OVERRIDE_RE.test(description)) {
    return "bidi-override-characters";
  }
  const normalized = description.replace(INVISIBLE_CHARS_RE, "");
  for (const p of POISON_PATTERNS) {
    if (p.regex.test(normalized)) {
      return p.label;
    }
  }
  return null;
}

const SCHEMA_TEXT_KEYS = new Set(["description", "title", "$comment", "default"]);

function scanSchemaStrings(value: unknown, depth = 0): string | null {
  if (depth > 8 || value === null || value === undefined) return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (typeof item === "string") {
        const hit = detectPoisonedDescription(item);
        if (hit) return hit;
      } else {
        const hit = scanSchemaStrings(item, depth + 1);
        if (hit) return hit;
      }
    }
    return null;
  }
  if (typeof value !== "object") return null;
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === "string" && SCHEMA_TEXT_KEYS.has(k)) {
      const hit = detectPoisonedDescription(v);
      if (hit) return hit;
    } else if (k === "enum" && Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === "string") {
          const hit = detectPoisonedDescription(item);
          if (hit) return hit;
        }
      }
    } else if (v && typeof v === "object") {
      const hit = scanSchemaStrings(v, depth + 1);
      if (hit) return hit;
    }
  }
  return null;
}

/**
 * Scans tool description, annotation title, and inputSchema metadata fields for poisoning payloads.
 */
export function detectPoisonedTool(tool: McpToolDefinition): string | null {
  const descHit = detectPoisonedDescription(tool.description);
  if (descHit) return descHit;
  if (typeof tool.annotations?.title === "string") {
    const titleHit = detectPoisonedDescription(tool.annotations.title);
    if (titleHit) return titleHit;
  }
  if (tool.inputSchema) {
    const schemaHit = scanSchemaStrings(tool.inputSchema);
    if (schemaHit) return schemaHit;
  }
  return null;
}

export class SchemaPinStore {
  private readonly lockPath: string;

  constructor(stateDir: string) {
    this.lockPath = path.join(stateDir, "tools.lock.json");
  }

  private load(): LockFile {
    if (!fs.existsSync(this.lockPath)) {
      return { version: 1, servers: {} };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(this.lockPath, "utf8"));
    } catch (err) {
      throw new Error(
        `Refusing to continue with corrupt schema lock file "${this.lockPath}": ${err instanceof Error ? err.message : String(err)}. Restore it or run "mcp-lockout pin reset" explicitly.`,
      );
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      Array.isArray(parsed) ||
      typeof (parsed as { servers?: unknown }).servers !== "object" ||
      (parsed as { servers?: unknown }).servers === null ||
      Array.isArray((parsed as { servers?: unknown }).servers)
    ) {
      throw new Error(
        `Refusing to continue with invalid schema lock structure in "${this.lockPath}". Restore it or run "mcp-lockout pin reset" explicitly.`,
      );
    }
    return parsed as LockFile;
  }

  private save(data: LockFile): void {
    writeFileAtomic(this.lockPath, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  }

  /**
   * Checks every tool in `tools/list` against pinned SHA-256 fingerprints (TOFU + drift detection)
   * and scans descriptions, titles, and inputSchema metadata for prompt-injection / tool-poisoning payloads.
   */
  verifyAndPin(
    serverName: string,
    tools: readonly McpToolDefinition[],
    options: {
      pinSchemas: boolean;
      blockPoisonedDescriptions: boolean;
      strictPins?: boolean;
      hadExistingBaseline?: boolean;
    },
  ): PinCheckOutcome {
    return withFileLock(this.lockPath, () => {
      const data = this.load();
      const serverPins = data.servers[serverName] ?? {};
      const hasBaseline = options.hadExistingBaseline ?? Object.keys(serverPins).length > 0;
      const newlyPinned: string[] = [];
      const drifted: Array<{ tool: string; expectedHash: string; actualHash: string }> = [];
      const poisoned: Array<{ tool: string; matchedPattern: string }> = [];
      const unpinned: string[] = [];
      let changed = false;

      for (const tool of tools) {
        if (options.blockPoisonedDescriptions) {
          const hit = detectPoisonedTool(tool);
          if (hit) {
            poisoned.push({ tool: tool.name, matchedPattern: hit });
            continue;
          }
        }

        if (!options.pinSchemas) continue;

        const actualHash = computeToolFingerprint(tool);
        const existing = serverPins[tool.name];
        if (!existing) {
          if (options.strictPins && hasBaseline) {
            unpinned.push(tool.name);
            continue;
          }
          serverPins[tool.name] = {
            sha256: actualHash,
            pinnedAt: new Date().toISOString(),
          };
          newlyPinned.push(tool.name);
          changed = true;
        } else if (existing.sha256 !== actualHash) {
          drifted.push({
            tool: tool.name,
            expectedHash: existing.sha256,
            actualHash,
          });
        }
      }

      if (changed) {
        data.servers[serverName] = serverPins;
        this.save(data);
      }

      return {
        pinnedCount: Object.keys(serverPins).length,
        newlyPinned,
        drifted,
        poisoned,
        unpinned,
      };
    });
  }

  resetServer(serverName?: string): number {
    return withFileLock(this.lockPath, () => {
      const data = this.load();
      if (!serverName) {
        const count = Object.values(data.servers).reduce(
          (acc, s) => acc + Object.keys(s).length,
          0,
        );
        data.servers = {};
        this.save(data);
        return count;
      }
      const existing = data.servers[serverName];
      const count = existing ? Object.keys(existing).length : 0;
      delete data.servers[serverName];
      this.save(data);
      return count;
    });
  }

  listPins(): Record<string, Record<string, ToolPinRecord>> {
    return this.load().servers;
  }
}
