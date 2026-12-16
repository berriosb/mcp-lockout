import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";
import type { ResolvedRuntimePolicy } from "../policy/schema.js";
import {
  checkBlastRadius,
  classifyTool,
  isToolAllowedByList,
  type McpToolDefinition,
} from "../policy/evaluator.js";
import { PlanStore, stripMetaArgs } from "../policy/plan-gate.js";
import { HmacAuditLog } from "../audit/hmac-log.js";
import { inspectPathArgs } from "../security/paths.js";
import { findSecretArgKeys, redactString, redactValue } from "../security/redactor.js";
import {
  buildUniversalPlanPreview,
  detectNativeDryRunParam,
  trySimulateFsDiff,
  trySimulateSqlPreview,
  type PreflightSimulation,
} from "../simulators/preflight.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

interface PendingUpstreamCall {
  resolve: (res: JsonRpcResponse) => void;
  reject: (err: Error) => void;
}

const HEALTH_TOOL_NAME = "lockout_health";

export interface StdioProxyOptions {
  policy: ResolvedRuntimePolicy;
  upstreamCommand: string;
  upstreamArgs: string[];
  upstreamEnv?: Record<string, string>;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  errOutput?: NodeJS.WritableStream;
}

export class StdioLockoutProxy {
  private readonly policy: ResolvedRuntimePolicy;
  private readonly audit: HmacAuditLog;
  private readonly plans: PlanStore;
  private readonly upstreamCommand: string;
  private readonly upstreamArgs: string[];
  private readonly upstreamEnv: Record<string, string>;
  private readonly input: NodeJS.ReadableStream;
  private readonly output: NodeJS.WritableStream;
  private readonly errOutput: NodeJS.WritableStream;

  private child: ChildProcessWithoutNullStreams | null = null;
  private clientLabel = "unknown-client";
  private toolCatalog = new Map<string, McpToolDefinition>();
  private internalIdCounter = 1;
  private pendingInternal = new Map<string, PendingUpstreamCall>();
  private clientInterceptedIds = new Map<string, { method: string; originalId: string | number | null }>();

  constructor(options: StdioProxyOptions) {
    this.policy = options.policy;
    this.upstreamCommand = options.upstreamCommand;
    this.upstreamArgs = options.upstreamArgs;
    this.upstreamEnv = options.upstreamEnv ?? {};
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.errOutput = options.errOutput ?? process.stderr;

    this.audit = new HmacAuditLog({
      logPath: this.policy.auditPath,
      stateDir: this.policy.stateDir,
      hmacKeyEnv: this.policy.config.audit.hmacKeyEnv,
      failClosed: this.policy.config.audit.failClosed,
      extraRedactKeys: this.policy.config.redactKeys,
    });
    this.plans = new PlanStore({
      stateDir: this.policy.stateDir,
      ttlSeconds: this.policy.config.planTtlSeconds,
      extraRedactKeys: this.policy.config.redactKeys,
    });
  }

  start(): Promise<number> {
    return new Promise((resolve, reject) => {
      const child = spawn(this.upstreamCommand, this.upstreamArgs, {
        env: { ...process.env, ...this.policy.server.env, ...this.upstreamEnv },
        stdio: ["pipe", "pipe", "pipe"],
      });
      this.child = child;

      child.stderr.on("data", (chunk: Buffer) => {
        this.errOutput.write(chunk);
      });

      child.on("error", (err) => {
        this.errOutput.write(`[mcp-lockout] Failed to spawn upstream "${this.upstreamCommand}": ${err.message}\n`);
        reject(err);
      });

      const upstreamRl = readline.createInterface({ input: child.stdout });
      upstreamRl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        this.handleUpstreamLine(trimmed);
      });

      const clientRl = readline.createInterface({ input: this.input });
      clientRl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        void this.handleClientLine(trimmed);
      });

      clientRl.on("close", () => {
        if (this.child && !this.child.killed) {
          this.child.stdin.end();
          this.child.kill("SIGTERM");
        }
      });

      child.on("exit", (code) => {
        for (const [, pending] of this.pendingInternal) {
          pending.reject(new Error(`Upstream process exited (code ${code ?? "null"})`));
        }
        this.pendingInternal.clear();
        resolve(code ?? 0);
      });
    });
  }

  stop(): void {
    if (this.child && !this.child.killed) {
      this.child.kill("SIGTERM");
    }
  }

  private writeClient(msg: unknown): void {
    this.output.write(`${JSON.stringify(msg)}\n`);
  }

  private writeUpstream(msg: unknown): void {
    if (!this.child || this.child.killed) {
      throw new Error("Upstream MCP server is not running.");
    }
    this.child.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  private callUpstreamInternal(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse> {
    const internalId = `__lockout_${this.internalIdCounter++}`;
    return new Promise((resolve, reject) => {
      this.pendingInternal.set(internalId, { resolve, reject });
      try {
        this.writeUpstream({
          jsonrpc: "2.0",
          id: internalId,
          method,
          ...(params ? { params } : {}),
        });
      } catch (err) {
        this.pendingInternal.delete(internalId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  private handleUpstreamLine(line: string): void {
    let msg: Record<string, unknown>;
    try {
      msg = JSON.parse(line) as Record<string, unknown>;
    } catch {
      return;
    }

    const id = msg.id;
    if (typeof id === "string" && this.pendingInternal.has(id)) {
      const pending = this.pendingInternal.get(id)!;
      this.pendingInternal.delete(id);
      pending.resolve(msg as unknown as JsonRpcResponse);
      return;
    }

    const idKey = id !== undefined && id !== null ? String(id) : null;
    if (idKey && this.clientInterceptedIds.has(idKey)) {
      const intercepted = this.clientInterceptedIds.get(idKey)!;
      this.clientInterceptedIds.delete(idKey);
      if (intercepted.method === "tools/list" && msg.result && typeof msg.result === "object") {
        const res = msg.result as { tools?: McpToolDefinition[]; [k: string]: unknown };
        const filtered = this.filterAndRegisterTools(res.tools ?? []);
        this.writeClient({ ...msg, id: intercepted.originalId, result: { ...res, tools: filtered } });
        return;
      }
    }

    this.writeClient(msg);
  }

  private filterAndRegisterTools(tools: McpToolDefinition[]): McpToolDefinition[] {
    this.toolCatalog.clear();
    const visible: McpToolDefinition[] = [];

    for (const t of tools) {
      this.toolCatalog.set(t.name, t);
      if (!isToolAllowedByList(t.name, this.policy.server)) {
        continue;
      }
      const effect = classifyTool(t.name, this.policy.server, t);
      if (effect === "blocked") continue;

      if (this.policy.effectiveMode === "readonly" && effect === "mutate") {
        // Keep visible with explicit [LOCKED: readonly] marker or hide? Keeping hidden saves tokens & avoids futile calls
        continue;
      }

      const tag =
        effect === "mutate" && this.policy.effectiveMode === "lockout"
          ? "[LOCKOUT: preflight-required] "
          : "";
      visible.push({
        ...t,
        description: `${tag}${t.description ?? ""}`.trim(),
      });
    }

    if (this.policy.config.exposeHealthTool) {
      visible.push({
        name: HEALTH_TOOL_NAME,
        description:
          "Read-only security posture report for mcp-lockout (effective mode, workspace boundary, pending plans, HMAC audit chain integrity).",
        inputSchema: { type: "object", properties: {} },
        annotations: { readOnlyHint: true, destructiveHint: false },
      });
    }

    return visible;
  }

  private async handleClientLine(line: string): Promise<void> {
    let req: JsonRpcRequest;
    try {
      req = JSON.parse(line) as JsonRpcRequest;
    } catch {
      this.writeClient({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    if (req.method === "initialize") {
      const clientInfo = req.params?.clientInfo as { name?: string; version?: string } | undefined;
      if (clientInfo?.name) {
        this.clientLabel = clientInfo.version
          ? `${clientInfo.name}@${clientInfo.version}`
          : clientInfo.name;
      }
      this.writeUpstream(req);
      return;
    }

    if (req.method === "tools/list" && req.id !== undefined) {
      this.clientInterceptedIds.set(String(req.id), { method: "tools/list", originalId: req.id });
      this.writeUpstream(req);
      return;
    }

    if (req.method === "tools/call" && req.id !== undefined) {
      await this.handleToolCall(req);
      return;
    }

    this.writeUpstream(req);
  }

  private buildToolResult(
    id: string | number | null,
    payload: Record<string, unknown>,
    isError = false,
  ): void {
    const rawText = JSON.stringify(payload, null, 2);
    const maxBytes = this.policy.config.maxOutputBytes;
    const text =
      Buffer.byteLength(rawText, "utf8") > maxBytes
        ? `${rawText.slice(0, maxBytes)}\n... [truncated by mcp-lockout maxOutputBytes=${maxBytes}]`
        : rawText;
    this.writeClient({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text }],
        isError,
      },
    });
  }

  private async handleToolCall(req: JsonRpcRequest): Promise<void> {
    const id = req.id ?? null;
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};

    if (toolName === HEALTH_TOOL_NAME && this.policy.config.exposeHealthTool) {
      const auditStatus = this.audit.verify();
      const pendingCount = this.plans.list(["pending"]).length;
      const approvedCount = this.plans.list(["approved"]).length;
      this.buildToolResult(id, {
        status: "ok",
        server: this.policy.serverName,
        effectiveMode: this.policy.effectiveMode,
        deploymentReadonly: this.policy.deploymentReadonly,
        workspaceRoot: this.policy.workspaceRoot,
        auditFailClosed: this.policy.config.audit.failClosed,
        auditChainValid: auditStatus.valid,
        auditEntries: auditStatus.entries,
        pendingPlans: pendingCount,
        approvedPlans: approvedCount,
        simulators: this.policy.server.simulators,
      });
      return;
    }

    const toolDef = this.toolCatalog.get(toolName);
    const classification = classifyTool(toolName, this.policy.server, toolDef);

    // 1. Blocked by allow/deny/blocked policy
    if (classification === "blocked") {
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: "blocked_policy",
        reason: "Tool is denied or not allowlisted by mcp-lockout policy.",
        args,
      });
      this.buildToolResult(
        id,
        {
          lockout: "BLOCKED_POLICY",
          server: this.policy.serverName,
          tool: toolName,
          message: `Tool "${toolName}" is blocked by mcp-lockout policy.`,
        },
        true,
      );
      return;
    }

    // 2. Secret-in-arguments guard
    if (this.policy.server.blockSecretArgs) {
      const secretKeys = findSecretArgKeys(args, this.policy.config.redactKeys);
      if (secretKeys.length > 0) {
        this.audit.record({
          client: this.clientLabel,
          server: this.policy.serverName,
          tool: toolName,
          effect: classification,
          status: "blocked_secret",
          reason: `Secret-like argument keys forbidden: ${secretKeys.join(", ")}`,
          args,
        });
        this.buildToolResult(
          id,
          {
            lockout: "BLOCKED_SECRET_ARG",
            tool: toolName,
            keys: secretKeys,
            message:
              "Passing secrets/tokens/passwords as MCP tool arguments is forbidden. Inject credentials via server environment variables.",
          },
          true,
        );
        return;
      }
    }

    // 3. Workspace path containment (applies to BOTH reads and writes!)
    const pathCheck = inspectPathArgs(args, this.policy.server.pathArgs, this.policy.workspaceRoot);
    if (pathCheck.violations.length > 0) {
      const first = pathCheck.violations[0]!;
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: classification,
        status: "blocked_path",
        reason: first.reason,
        args,
      });
      this.buildToolResult(
        id,
        {
          lockout: "BLOCKED_PATH_BOUNDARY",
          tool: toolName,
          violations: pathCheck.violations,
          workspaceRoot: this.policy.workspaceRoot,
          message: `Path argument violates workspace boundary: ${first.reason}`,
        },
        true,
      );
      return;
    }

    // 4. Read-only tool -> forward cleanly and audit
    if (classification === "read") {
      try {
        const res = await this.callUpstreamInternal("tools/call", {
          name: toolName,
          arguments: stripMetaArgs(args),
        });
        this.audit.record({
          client: this.clientLabel,
          server: this.policy.serverName,
          tool: toolName,
          effect: "read",
          status: res.error ? "upstream_error" : "allowed_read",
          args,
        });
        this.forwardSanitizedResponse(id, res);
      } catch (err) {
        this.buildToolResult(
          id,
          {
            lockout: "UPSTREAM_ERROR",
            message: err instanceof Error ? err.message : String(err),
          },
          true,
        );
      }
      return;
    }

    // 5. Mutating tool under deployment or server READONLY mode
    if (this.policy.effectiveMode === "readonly") {
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: "blocked_readonly",
        reason: this.policy.deploymentReadonly
          ? "Deployment-level MCP_LOCKOUT_READONLY / --readonly is active."
          : `Server "${this.policy.serverName}" is configured in readonly mode.`,
        args,
      });
      this.buildToolResult(
        id,
        {
          lockout: "BLOCKED_READONLY",
          server: this.policy.serverName,
          tool: toolName,
          deploymentReadonly: this.policy.deploymentReadonly,
          message: `Mutating tool "${toolName}" is blocked because readonly lockout is active.`,
        },
        true,
      );
      return;
    }

    // 6. Blast-radius array cap
    const blast = checkBlastRadius(args, this.policy.server.blastRadius.maxArrayItems);
    if (blast.exceeded) {
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: "blocked_blast_radius",
        reason: `Argument "${blast.arg}" has ${blast.count} items (limit ${blast.limit}).`,
        args,
      });
      this.buildToolResult(
        id,
        {
          lockout: "BLOCKED_BLAST_RADIUS",
          tool: toolName,
          arg: blast.arg,
          count: blast.count,
          limit: blast.limit,
          message: `Blast-radius limit exceeded on "${blast.arg}": ${blast.count} > ${blast.limit}.`,
        },
        true,
      );
      return;
    }

    // 7. Permissive mode -> forward directly with audit
    if (this.policy.effectiveMode === "permissive") {
      const res = await this.callUpstreamInternal("tools/call", {
        name: toolName,
        arguments: stripMetaArgs(args),
      });
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: res.error ? "upstream_error" : "permissive_execute",
        args,
      });
      this.forwardSanitizedResponse(id, res);
      return;
    }

    // 8. LOCKOUT mode: check if an exact single-use human approval exists
    const approval = this.plans.tryConsumeApproval(this.policy.serverName, toolName, args);
    if (approval.tampered) {
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: "blocked_tamper",
        reason: approval.reason,
        args,
      });
      this.buildToolResult(
        id,
        {
          lockout: "BLOCKED_PLAN_HASH_MISMATCH",
          tool: toolName,
          message: approval.reason,
        },
        true,
      );
      return;
    }

    if (approval.approved && approval.plan) {
      // Write fail-closed audit BEFORE executing mutation or abort if audit fails
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        tool: toolName,
        effect: "mutate",
        status: "approved_execute",
        planHash: approval.plan.planHash,
        reason: `Released by ${approval.plan.approvedBy ?? "operator"}`,
        args,
      });
      const res = await this.callUpstreamInternal("tools/call", {
        name: toolName,
        arguments: stripMetaArgs(args),
      });
      this.forwardSanitizedResponse(id, res);
      return;
    }

    // 9. No human approval yet -> run 3-level Preflight Simulation and LOCK OUT mutation
    const cleanArgs = stripMetaArgs(args);
    const argsRedacted = redactValue(cleanArgs, this.policy.config.redactKeys);
    let sim: PreflightSimulation | null = null;
    let nativeDryRunOutput: unknown = undefined;

    // Level 3a: Filesystem Diff Simulator
    if (this.policy.server.simulators.fsDiff) {
      sim = trySimulateFsDiff(toolName, cleanArgs, this.policy.workspaceRoot);
    }

    // Level 3b: SQL Mutation Hazard & Rollback Preview
    if (!sim && this.policy.server.simulators.sqlPreview) {
      sim = trySimulateSqlPreview(toolName, cleanArgs);
    }

    // Level 2: Native upstream dry_run flag injection
    if (!sim && this.policy.server.simulators.schemaDryRun) {
      const dryRunParam = detectNativeDryRunParam(toolDef);
      if (dryRunParam) {
        const dryArgs = { ...cleanArgs, [dryRunParam]: true };
        const dryRes = await this.callUpstreamInternal("tools/call", {
          name: toolName,
          arguments: dryArgs,
        });
        nativeDryRunOutput = dryRes.result ?? dryRes.error;
        sim = {
          level: 2,
          adapter: "schema-dryrun",
          risk: toolDef?.annotations?.destructiveHint ? "HIGH" : "MEDIUM",
          summary: `Forced native "${dryRunParam}=true" dry-run on "${this.policy.serverName}.${toolName}". Real execution remains locked.`,
          details: {
            injectedParam: dryRunParam,
            nativeDryRunResult: nativeDryRunOutput,
          },
        };
      }
    }

    // Level 1: Universal Plan Preview fallback
    if (!sim) {
      sim = buildUniversalPlanPreview(this.policy.serverName, toolName, argsRedacted, toolDef);
    }

    const plan = this.plans.registerPending({
      server: this.policy.serverName,
      tool: toolName,
      args: cleanArgs,
      risk: sim.risk,
      summary: sim.summary,
    });

    this.audit.record({
      client: this.clientLabel,
      server: this.policy.serverName,
      tool: toolName,
      effect: "mutate",
      status: sim.adapter === "schema-dryrun" ? "dry_run_native" : "preflight_locked",
      planHash: plan.planHash,
      reason: sim.summary,
      args: cleanArgs,
    });

    this.buildToolResult(
      id,
      {
        lockout: "PREFLIGHT_LOCKED",
        executedUpstreamMutation: false,
        simulationLevel: sim.level,
        simulator: sim.adapter,
        risk: sim.risk,
        summary: sim.summary,
        planHash: plan.planHash,
        shortHash: plan.shortHash,
        expiresAt: plan.expiresAt,
        howToRelease: `Human operator must inspect this preflight and run: mcp-lockout approve ${plan.shortHash}`,
        noteForAgent:
          "Do NOT attempt to alter arguments to bypass lockout. Present the simulated impact and shortHash to the human operator, and retry the EXACT same call after approval.",
        preflight: sim.details,
      },
      false,
    );
  }

  private forwardSanitizedResponse(id: string | number | null, res: JsonRpcResponse): void {
    if (res.error) {
      this.writeClient({ ...res, id });
      return;
    }
    const maxBytes = this.policy.config.maxOutputBytes;
    const result = res.result as
      | { content?: Array<{ type: string; text?: string; [k: string]: unknown }>; [k: string]: unknown }
      | undefined;

    if (result && Array.isArray(result.content)) {
      const sanitizedContent = result.content.map((block) => {
        if (block.type === "text" && typeof block.text === "string") {
          let text = redactString(block.text);
          if (Buffer.byteLength(text, "utf8") > maxBytes) {
            text = `${text.slice(0, maxBytes)}\n... [truncated by mcp-lockout maxOutputBytes=${maxBytes}]`;
          }
          return { ...block, text };
        }
        return block;
      });
      this.writeClient({ jsonrpc: "2.0", id, result: { ...result, content: sanitizedContent } });
      return;
    }

    this.writeClient({ ...res, id });
  }
}
