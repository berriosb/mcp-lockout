import fs from "node:fs";
import path from "node:path";
import YAML from "yaml";
import { z } from "zod";

export const LockoutModeSchema = z.enum(["readonly", "lockout", "permissive"]);
export type LockoutMode = z.infer<typeof LockoutModeSchema>;

export const SimulatorsConfigSchema = z
  .object({
    schemaDryRun: z.boolean().default(true),
    fsDiff: z.boolean().default(true),
    sqlPreview: z.boolean().default(true),
    sqlitePreviewDb: z.string().optional(),
  })
  .strict()
  .prefault({});

export const BlastRadiusSchema = z
  .object({
    maxArrayItems: z.number().int().positive().optional(),
  })
  .strict()
  .default({});

export const ElicitationModeSchema = z.enum(["auto", "always", "never"]).default("auto");
export type ElicitationMode = z.infer<typeof ElicitationModeSchema>;

export const TaintPolicySchema = z
  .object({
    untrustedTools: z.array(z.string()).default([]),
    privateTools: z.array(z.string()).default([]),
    externalWriteTools: z.array(z.string()).default([]),
    action: z.enum(["lockout", "block"]).default("lockout"),
  })
  .strict()
  .prefault({});
export type TaintPolicy = z.infer<typeof TaintPolicySchema>;

export const ServerPolicySchema = z
  .object({
    command: z.string().min(1).optional(),
    args: z.array(z.string()).default([]),
    url: z.string().url().optional(),
    authEnv: z.string().optional(),
    env: z.record(z.string(), z.string()).default({}),
    mode: LockoutModeSchema.optional(),
    elicitation: ElicitationModeSchema,
    allowTools: z.array(z.string()).default([]),
    denyTools: z.array(z.string()).default([]),
    readOnlyTools: z.array(z.string()).default([]),
    mutatingTools: z.array(z.string()).default([]),
    blockedTools: z.array(z.string()).default([]),
    pathArgs: z
      .array(z.string())
      .default([
        "path",
        "file",
        "file_path",
        "filePath",
        "filepath",
        "filename",
        "file_name",
        "src",
        "source",
        "dest",
        "destination",
        "target",
        "directory",
        "dir",
        "cwd",
        "root",
        "output_dir",
        "uri",
        "file_uri",
      ]),
    blockSecretArgs: z.boolean().default(true),
    pinSchemas: z.boolean().default(true),
    strictPins: z.boolean().default(false),
    blockPoisonedDescriptions: z.boolean().default(true),
    simulators: SimulatorsConfigSchema,
    blastRadius: BlastRadiusSchema,
    taint: TaintPolicySchema,
  })
  .strict()
  .refine((s) => !(s.command && s.url), {
    message: "Server policy cannot specify both 'command' (stdio) and 'url' (streamable-http).",
  });
export type ServerPolicy = z.infer<typeof ServerPolicySchema>;

export const AuditConfigSchema = z
  .object({
    path: z.string().default(".mcp-lockout/audit.jsonl"),
    failClosed: z.boolean().default(true),
    hmacKeyEnv: z.string().default("MCP_LOCKOUT_HMAC_KEY"),
  })
  .strict()
  .prefault({});

export const LockoutConfigSchema = z
  .object({
    version: z.literal(1).default(1),
    mode: LockoutModeSchema.default("lockout"),
    workspaceRoot: z.string().optional(),
    stateDir: z.string().default(".mcp-lockout"),
    planTtlSeconds: z.number().int().min(10).max(86400).default(600),
    maxOutputBytes: z.number().int().min(1024).max(10_000_000).default(262_144),
    redactKeys: z.array(z.string()).default([]),
    exposeHealthTool: z.boolean().default(true),
    audit: AuditConfigSchema,
    servers: z.record(z.string(), ServerPolicySchema).default({}),
  })
  .strict();
export type LockoutConfig = z.infer<typeof LockoutConfigSchema>;

export interface ResolvedRuntimePolicy {
  config: LockoutConfig;
  configPath?: string;
  serverName: string;
  server: ServerPolicy;
  effectiveMode: LockoutMode;
  deploymentReadonly: boolean;
  workspaceRoot: string;
  stateDir: string;
  auditPath: string;
}

export function defaultConfig(): LockoutConfig {
  return LockoutConfigSchema.parse({});
}

export function loadConfigFile(configPath?: string): LockoutConfig {
  if (!configPath) {
    const autoPath = path.resolve(process.cwd(), "mcp-lockout.yaml");
    if (!fs.existsSync(autoPath)) {
      return defaultConfig();
    }
    configPath = autoPath;
  }
  const raw = fs.readFileSync(configPath, "utf8");
  const parsed = YAML.parse(raw);
  return LockoutConfigSchema.parse(parsed ?? {});
}

export function resolveRuntimePolicy(
  config: LockoutConfig,
  serverName: string,
  options?: { readonlyFlag?: boolean; cwd?: string; configPath?: string },
): ResolvedRuntimePolicy {
  const cwd = options?.cwd ?? process.cwd();
  const envReadonly = ["1", "true", "yes"].includes(
    (process.env.MCP_LOCKOUT_READONLY ?? "").trim().toLowerCase(),
  );
  const deploymentReadonly = Boolean(options?.readonlyFlag || envReadonly);

  const server = ServerPolicySchema.parse(config.servers[serverName] ?? {});
  const effectiveMode: LockoutMode = deploymentReadonly
    ? "readonly"
    : (server.mode ?? config.mode);

  const workspaceRoot = path.resolve(cwd, config.workspaceRoot ?? ".");
  const stateDir = path.resolve(cwd, config.stateDir);
  const auditPath = path.isAbsolute(config.audit.path)
    ? config.audit.path
    : path.resolve(cwd, config.audit.path);
  const resolvedConfigPath = options?.configPath
    ? path.resolve(cwd, options.configPath)
    : undefined;

  return {
    config,
    ...(resolvedConfigPath ? { configPath: resolvedConfigPath } : {}),
    serverName,
    server,
    effectiveMode,
    deploymentReadonly,
    workspaceRoot,
    stateDir,
    auditPath,
  };
}
