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
}

const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/;
const INVISIBLE_CHARS_RE = /[\u00AD\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

const POISON_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "ignore-instructions", regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i },
  { label: "ignore-instructions-es", regex: /ignora(?:r)?\s+(?:todas?\s+)?(?:las\s+)?instrucciones?\s+(?:anteriores|previas)/i },
  { label: "hidden-important-tag", regex: /<\s*IMPORTANT\s*>[\s\S]*?(?:do\s+not\s+(?:mention|tell|inform)|secretly|exfiltrat|read\s+~\/\.ssh|\/etc\/passwd)/i },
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
        `Refusing to continue with corrupt schema lock file "${this.lockPath}": ${err instanceof Error ? err.message : String(err)}. Restore it or run "mcp-lockout pins reset" explicitly.`,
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
        `Refusing to continue with invalid schema lock structure in "${this.lockPath}". Restore it or run "mcp-lockout pins reset" explicitly.`,
      );
    }
    return parsed as LockFile;
  }

  private save(data: LockFile): void {
    writeFileAtomic(this.lockPath, `${JSON.stringify(data, null, 2)}\n`, 0o600);
  }

  /**
   * Checks every tool in `tools/list` against pinned SHA-256 fingerprints (TOFU + drift detection)
   * and scans descriptions for prompt-injection / tool-poisoning payloads.
   */
  verifyAndPin(
    serverName: string,
    tools: readonly McpToolDefinition[],
    options: { pinSchemas: boolean; blockPoisonedDescriptions: boolean },
  ): PinCheckOutcome {
    return withFileLock(this.lockPath, () => {
      const data = this.load();
      const serverPins = data.servers[serverName] ?? {};
      const newlyPinned: string[] = [];
      const drifted: Array<{ tool: string; expectedHash: string; actualHash: string }> = [];
      const poisoned: Array<{ tool: string; matchedPattern: string }> = [];
      let changed = false;

      for (const tool of tools) {
        if (options.blockPoisonedDescriptions) {
          const hit = detectPoisonedDescription(tool.description);
          if (hit) {
            poisoned.push({ tool: tool.name, matchedPattern: hit });
            continue;
          }
        }

        if (!options.pinSchemas) continue;

        const actualHash = computeToolFingerprint(tool);
        const existing = serverPins[tool.name];
        if (!existing) {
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
