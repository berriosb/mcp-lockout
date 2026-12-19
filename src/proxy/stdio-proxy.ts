import readline from "node:readline";
import type { ResolvedRuntimePolicy } from "../policy/schema.js";
import {
  checkBlastRadius,
  classifyTool,
  isToolAllowedByList,
  type McpToolDefinition,
} from "../policy/evaluator.js";
import { PlanStore, stripMetaArgs } from "../policy/plan-gate.js";
import { HmacAuditLog, resolveActor, type AuditStatus } from "../audit/hmac-log.js";
import { inspectPathArgs } from "../security/paths.js";
import { findSecretArgKeys, redactString, redactValue } from "../security/redactor.js";
import { SchemaPinStore } from "../security/pinning.js";
import {
  buildUniversalPlanPreview,
  detectNativeDryRunParam,
  trySimulateFsDiff,
  trySimulateSqlPreview,
  type PreflightSimulation,
} from "../simulators/preflight.js";
import { tryEnrichSqlWithLiveSqlite } from "../simulators/sqlite-live.js";
import {
  StdioUpstreamBridge,
  StreamableHttpUpstreamBridge,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type UpstreamBridge,
} from "./upstream.js";

interface PendingCall {
  resolve: (res: JsonRpcResponse) => void;
  reject: (err: Error) => void;
}

const HEALTH_TOOL_NAME = "lockout_health";

export function truncateUtf8(text: string, maxBytes: number): string {
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) return text;
  let end = Math.max(0, maxBytes);
  // Walk back over UTF-8 continuation bytes (10xxxxxx) so we never split a multi-byte character
  while (end > 0 && (buf[end]! & 0xc0) === 0x80) {
    end -= 1;
  }
  return `${buf.subarray(0, end).toString("utf8")}\n... [truncated by mcp-lockout maxOutputBytes=${maxBytes}]`;
}

export interface StdioProxyOptions {
  policy: ResolvedRuntimePolicy;
  upstreamCommand?: string;
  upstreamArgs?: string[];
  upstreamEnv?: Record<string, string>;
  upstreamUrl?: string;
  upstreamAuthEnv?: string;
  upstreamHeaders?: Record<string, string>;
  allowInsecureHttp?: boolean;
  upstreamTimeoutMs?: number;
  elicitationTimeoutMs?: number;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  errOutput?: NodeJS.WritableStream;
}

export class StdioLockoutProxy {
  private readonly policy: ResolvedRuntimePolicy;
  private readonly audit: HmacAuditLog;
  private readonly plans: PlanStore;
  private readonly pins: SchemaPinStore;
  private readonly bridge: UpstreamBridge;
  private readonly upstreamTimeoutMs: number;
  private readonly elicitationTimeoutMs: number;
  private readonly input: NodeJS.ReadableStream;
  private readonly output: NodeJS.WritableStream;
  private readonly errOutput: NodeJS.WritableStream;

  private clientLabel = "unknown-client";
  private clientInitialized = false;
  private clientSupportsElicitation = false;
  private protocolVersion = "2025-11-25";
  private toolCatalog = new Map<string, McpToolDefinition>();
  private quarantinedTools = new Map<string, string>();
  private catalogLoaded = false;
  private internalIdCounter = 1;
  private clientReqIdCounter = 1;
  private pendingUpstream = new Map<string, PendingCall>();
  private pendingClientRequests = new Map<string, PendingCall>();
  private clientInterceptedIds = new Map<string, { method: string; originalId: string | number | null }>();

  constructor(options: StdioProxyOptions) {
    this.policy = options.policy;
    this.upstreamTimeoutMs = options.upstreamTimeoutMs ?? 30_000;
    this.elicitationTimeoutMs = options.elicitationTimeoutMs ?? 60_000;
    this.input = options.input ?? process.stdin;
    this.output = options.output ?? process.stdout;
    this.errOutput = options.errOutput ?? process.stderr;

    const remoteUrl = options.upstreamUrl ?? this.policy.server.url;
    if (remoteUrl) {
      this.bridge = new StreamableHttpUpstreamBridge(
        remoteUrl,
        options.upstreamAuthEnv ?? this.policy.server.authEnv,
        options.upstreamHeaders,
        {
          allowInsecureHttp: options.allowInsecureHttp,
          timeoutMs: this.upstreamTimeoutMs,
        },
      );
    } else if (options.upstreamCommand) {
      this.bridge = new StdioUpstreamBridge(
        options.upstreamCommand,
        options.upstreamArgs ?? [],
        { ...this.policy.server.env, ...(options.upstreamEnv ?? {}) },
        this.errOutput,
      );
    } else {
      throw new Error("StdioLockoutProxy requires either upstreamCommand or upstreamUrl.");
    }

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
    this.pins = new SchemaPinStore(this.policy.stateDir);
  }

  private rejectAllPending(reason: string): void {
    const err = new Error(reason);
    for (const [, pending] of this.pendingUpstream) {
      pending.reject(err);
    }
    this.pendingUpstream.clear();
    for (const [, pending] of this.pendingClientRequests) {
      pending.reject(err);
    }
    this.pendingClientRequests.clear();
    this.clientInterceptedIds.clear();
  }

  start(): Promise<number> {
    return new Promise((resolve) => {
      this.bridge.start(
        (msg) => this.handleUpstreamMessage(msg),
        (code) => {
          this.rejectAllPending(`Upstream bridge exited (code ${code})`);
          resolve(code);
        },
      );

      const clientRl = readline.createInterface({ input: this.input });
      clientRl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        void this.handleClientLine(trimmed);
      });

      clientRl.on("close", () => {
        this.rejectAllPending("Client disconnected");
        this.bridge.stop();
      });
    });
  }

  stop(): void {
    this.rejectAllPending("Proxy stopped");
    this.bridge.stop();
  }

  private writeClient(msg: unknown): void {
    this.output.write(`${JSON.stringify(msg)}\n`);
  }

  private sendUpstream(msg: Record<string, unknown>): void {
    void this.bridge.send(msg).catch((err) => {
      this.errOutput.write(
        `[mcp-lockout] Upstream send error: ${err instanceof Error ? err.message : String(err)}\n`,
      );
    });
  }

  private callUpstreamInternal(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse> {
    const internalId = `__lockout_${this.internalIdCounter++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingUpstream.delete(internalId);
        reject(new Error(`Upstream "${method}" timed out after ${this.upstreamTimeoutMs}ms`));
      }, this.upstreamTimeoutMs);
      timer.unref();

      this.pendingUpstream.set(internalId, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      void this.bridge
        .send({
          jsonrpc: "2.0",
          id: internalId,
          method,
          ...(params ? { params } : {}),
        })
        .catch((err) => {
          clearTimeout(timer);
          this.pendingUpstream.delete(internalId);
          reject(err instanceof Error ? err : new Error(String(err)));
        });
    });
  }

  /**
   * Sends a server-initiated JSON-RPC request to the MCP client (used for MCP Elicitation).
   */
  private callClientElicitation(params: Record<string, unknown>): Promise<JsonRpcResponse> {
    const reqId = `__lockout_elicit_${this.clientReqIdCounter++}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingClientRequests.delete(reqId);
        reject(new Error(`MCP Elicitation timed out after ${this.elicitationTimeoutMs}ms`));
      }, this.elicitationTimeoutMs);
      timer.unref();

      this.pendingClientRequests.set(reqId, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });

      this.writeClient({
        jsonrpc: "2.0",
        id: reqId,
        method: "elicitation/create",
        params,
      });
    });
  }

  private recordAuditSafe(
    id: string | number | null,
    input: {
      tool: string;
      effect: "read" | "mutate" | "governance";
      status: AuditStatus;
      planHash?: string;
      reason?: string;
      args?: unknown;
    },
  ): boolean {
    try {
      this.audit.record({
        client: this.clientLabel,
        server: this.policy.serverName,
        ...input,
      });
      return true;
    } catch (err) {
      this.buildToolResult(
        id,
        {
          lockout: "LOCKOUT_AUDIT_FAILURE",
          tool: input.tool,
          message:
            err instanceof Error
              ? err.message
              : "Fail-closed audit log write failed; operation aborted.",
        },
        true,
      );
      return false;
    }
  }

  private handleUpstreamMessage(msg: Record<string, unknown>): void {
    if (msg.method === "notifications/tools/list_changed") {
      this.catalogLoaded = false;
    }

    const id = msg.id;
    if (typeof id === "string" && this.pendingUpstream.has(id)) {
      const pending = this.pendingUpstream.get(id)!;
      this.pendingUpstream.delete(id);
      pending.resolve(msg as unknown as JsonRpcResponse);
      return;
    }

    const idKey = id !== undefined && id !== null ? String(id) : null;
    if (idKey && this.clientInterceptedIds.has(idKey)) {
      const intercepted = this.clientInterceptedIds.get(idKey)!;
      this.clientInterceptedIds.delete(idKey);
      if (intercepted.method === "tools/list" && msg.result && typeof msg.result === "object") {
        const res = msg.result as { tools?: McpToolDefinition[]; [k: string]: unknown };
        try {
          const filtered = this.filterAndRegisterTools(res.tools ?? []);
          this.writeClient({ ...msg, id: intercepted.originalId, result: { ...res, tools: filtered } });
        } catch (err) {
          this.writeClient({
            jsonrpc: "2.0",
            id: intercepted.originalId,
            error: {
              code: -32000,
              message: err instanceof Error ? err.message : String(err),
            },
          });
        }
        return;
      }
    }

    this.writeClient(msg);
  }

  private filterAndRegisterTools(tools: McpToolDefinition[]): McpToolDefinition[] {
    this.toolCatalog.clear();
    this.quarantinedTools.clear();
    this.catalogLoaded = true;

    const pinResult = this.pins.verifyAndPin(this.policy.serverName, tools, {
      pinSchemas: this.policy.server.pinSchemas,
      blockPoisonedDescriptions: this.policy.server.blockPoisonedDescriptions,
    });

    for (const d of pinResult.drifted) {
      const reason = `Schema drift / rug-pull detected for "${d.tool}" (pinned ${d.expectedHash.slice(0, 12)} != actual ${d.actualHash.slice(0, 12)}). Run \`mcp-lockout pin reset ${this.policy.serverName}\` after inspecting upstream.`;
      this.quarantinedTools.set(d.tool, reason);
      try {
        this.audit.record({
          client: this.clientLabel,
          server: this.policy.serverName,
          tool: d.tool,
          effect: "governance",
          status: "blocked_rug_pull",
          reason,
        });
      } catch {
        // Non-fatal during list; enforced fail-closed on tools/call
      }
    }

    for (const p of pinResult.poisoned) {
      const reason = `Tool poisoning pattern "${p.matchedPattern}" detected in description of "${p.tool}".`;
      this.quarantinedTools.set(p.tool, reason);
      try {
        this.audit.record({
          client: this.clientLabel,
          server: this.policy.serverName,
          tool: p.tool,
          effect: "governance",
          status: "blocked_rug_pull",
          reason,
        });
      } catch {
        // Non-fatal during list
      }
    }

    const visible: McpToolDefinition[] = [];

    for (const t of tools) {
      this.toolCatalog.set(t.name, t);
      if (this.quarantinedTools.has(t.name)) continue;
      if (!isToolAllowedByList(t.name, this.policy.server)) continue;

      const effect = classifyTool(t.name, this.policy.server, t);
      if (effect === "blocked") continue;
      if (this.policy.effectiveMode === "readonly" && effect === "mutate") continue;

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
          "Read-only security posture report for mcp-lockout (effective mode, transport, elicitation support, workspace boundary, HMAC key source, schema pins, pending plans, HMAC audit chain integrity).",
        inputSchema: { type: "object", properties: {} },
        annotations: { readOnlyHint: true, destructiveHint: false },
      });
    }

    return visible;
  }

  private async ensureCatalogLoaded(): Promise<void> {
    if (this.catalogLoaded) return;
    try {
      const res = await this.callUpstreamInternal("tools/list");
      const tools = (res.result as { tools?: McpToolDefinition[] } | undefined)?.tools ?? [];
      this.filterAndRegisterTools(tools);
    } catch (err) {
      this.errOutput.write(
        `[mcp-lockout] Catalog refresh warning: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      // Fail-closed: unknown tools default to mutate
    }
  }

  private captureClientMetadata(params?: Record<string, unknown>, fromMeta = false): void {
    if (!params) return;
    if (!fromMeta || !this.clientInitialized) {
      const clientInfo = params.clientInfo as { name?: string; version?: string } | undefined;
      if (clientInfo?.name) {
        this.clientLabel = clientInfo.version
          ? `${clientInfo.name}@${clientInfo.version}`
          : clientInfo.name;
      }
      if (typeof params.protocolVersion === "string" && params.protocolVersion.trim()) {
        this.protocolVersion = params.protocolVersion.trim();
        this.bridge.setProtocolVersion?.(this.protocolVersion);
      }
    }
    const caps = params.capabilities as Record<string, unknown> | undefined;
    if (caps && "elicitation" in caps) {
      this.clientSupportsElicitation = caps.elicitation !== undefined && caps.elicitation !== false && caps.elicitation !== null;
    }
  }

  private async handleClientLine(line: string): Promise<void> {
    let raw: Record<string, unknown>;
    try {
      raw = JSON.parse(line) as Record<string, unknown>;
    } catch {
      this.writeClient({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      });
      return;
    }

    // Check if this is a client RESPONSE to our server-initiated `elicitation/create` request
    if (typeof raw.method !== "string" && typeof raw.id === "string" && this.pendingClientRequests.has(raw.id)) {
      const pending = this.pendingClientRequests.get(raw.id)!;
      this.pendingClientRequests.delete(raw.id);
      pending.resolve(raw as unknown as JsonRpcResponse);
      return;
    }

    const req = raw as unknown as JsonRpcRequest;

    // Support both legacy `initialize` (2025-11-25) and stateless `server/discover` (2026-07-28)
    if (req.method === "initialize" || req.method === "server/discover") {
      this.captureClientMetadata(req.params, false);
      this.clientInitialized = true;
      this.sendUpstream(raw);
      return;
    }

    // 2026-07-28 stateless clients may declare capabilities in _meta on every request
    const meta = req.params?._meta as Record<string, unknown> | undefined;
    if (meta) {
      this.captureClientMetadata(meta, true);
    }

    if (req.method === "tools/list" && req.id !== undefined) {
      this.clientInterceptedIds.set(String(req.id), { method: "tools/list", originalId: req.id });
      this.sendUpstream(raw);
      return;
    }

    if (req.method === "tools/call" && req.id !== undefined) {
      await this.handleToolCall(req);
      return;
    }

    this.sendUpstream(raw);
  }

  private buildToolResult(
    id: string | number | null,
    payload: Record<string, unknown>,
    isError = false,
  ): void {
    const rawText = JSON.stringify(payload, null, 2);
    const maxBytes = this.policy.config.maxOutputBytes;
    const text = truncateUtf8(rawText, maxBytes);
    this.writeClient({
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text }],
        isError,
      },
    });
  }

  private shouldUseElicitation(): boolean {
    const mode = this.policy.server.elicitation;
    if (mode === "never") return false;
    if (mode === "always") return true;
    return this.clientSupportsElicitation;
  }

  private async callAndForwardTool(
    id: string | number | null,
    toolName: string,
    callArgs: Record<string, unknown>,
    onErrorAudit?: () => void,
  ): Promise<void> {
    try {
      const res = await this.callUpstreamInternal("tools/call", {
        name: toolName,
        arguments: callArgs,
      });
      this.forwardSanitizedResponse(id, res);
    } catch (err) {
      onErrorAudit?.();
      this.buildToolResult(
        id,
        {
          lockout: "UPSTREAM_ERROR",
          tool: toolName,
          message: err instanceof Error ? err.message : String(err),
        },
        true,
      );
    }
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
      let pendingCount = 0;
      let approvedCount = 0;
      let pinnedCount = 0;
      const storeErrors: string[] = [];
      try {
        pendingCount = this.plans.list(["pending"]).length;
        approvedCount = this.plans.list(["approved"]).length;
      } catch (err) {
        storeErrors.push(err instanceof Error ? err.message : String(err));
      }
      try {
        const serverPins = this.pins.listPins()[this.policy.serverName] ?? {};
        pinnedCount = Object.keys(serverPins).length;
      } catch (err) {
        storeErrors.push(err instanceof Error ? err.message : String(err));
      }
      this.buildToolResult(id, {
        status: storeErrors.length === 0 ? "ok" : "degraded",
        server: this.policy.serverName,
        transport: this.bridge.transportKind,
        protocolVersion: this.protocolVersion,
        clientSupportsElicitation: this.clientSupportsElicitation,
        elicitationMode: this.policy.server.elicitation,
        effectiveMode: this.policy.effectiveMode,
        deploymentReadonly: this.policy.deploymentReadonly,
        workspaceRoot: this.policy.workspaceRoot,
        auditFailClosed: this.policy.config.audit.failClosed,
        hmacKeySource: this.audit.keySource,
        auditChainValid: auditStatus.valid,
        auditEntries: auditStatus.entries,
        pinnedTools: pinnedCount,
        quarantinedTools: Array.from(this.quarantinedTools.keys()),
        pendingPlans: pendingCount,
        approvedPlans: approvedCount,
        simulators: this.policy.server.simulators,
        ...(storeErrors.length > 0 ? { storeErrors } : {}),
      });
      return;
    }

    await this.ensureCatalogLoaded();
    if (this.catalogLoaded && !this.toolCatalog.has(toolName)) {
      this.catalogLoaded = false;
      await this.ensureCatalogLoaded();
    }

    // 0. Quarantined by rug-pull / tool-poisoning guard
    if (this.quarantinedTools.has(toolName)) {
      const reason = this.quarantinedTools.get(toolName)!;
      if (!this.recordAuditSafe(id, { tool: toolName, effect: "mutate", status: "blocked_rug_pull", reason, args })) {
        return;
      }
      this.buildToolResult(id, { lockout: "BLOCKED_RUG_PULL", server: this.policy.serverName, tool: toolName, message: reason }, true);
      return;
    }

    const toolDef = this.toolCatalog.get(toolName);
    const classification = classifyTool(toolName, this.policy.server, toolDef);

    // 1. Blocked by allow/deny/blocked policy
    if (classification === "blocked") {
      if (!this.recordAuditSafe(id, { tool: toolName, effect: "mutate", status: "blocked_policy", reason: "Tool is denied or not allowlisted by mcp-lockout policy.", args })) {
        return;
      }
      this.buildToolResult(id, { lockout: "BLOCKED_POLICY", server: this.policy.serverName, tool: toolName, message: `Tool "${toolName}" is blocked by mcp-lockout policy.` }, true);
      return;
    }

    // 2. Secret-in-arguments guard
    if (this.policy.server.blockSecretArgs) {
      const secretKeys = findSecretArgKeys(args, this.policy.config.redactKeys);
      if (secretKeys.length > 0) {
        if (!this.recordAuditSafe(id, { tool: toolName, effect: classification, status: "blocked_secret", reason: `Secret-like argument keys forbidden: ${secretKeys.join(", ")}`, args })) {
          return;
        }
        this.buildToolResult(
          id,
          {
            lockout: "BLOCKED_SECRET_ARG",
            tool: toolName,
            keys: secretKeys,
            message: "Passing secrets/tokens/passwords as MCP tool arguments is forbidden. Inject credentials via server environment variables.",
          },
          true,
        );
        return;
      }
    }

    // 3. Workspace path containment
    const pathCheck = inspectPathArgs(args, this.policy.server.pathArgs, this.policy.workspaceRoot);
    if (pathCheck.violations.length > 0) {
      const first = pathCheck.violations[0]!;
      if (!this.recordAuditSafe(id, { tool: toolName, effect: classification, status: "blocked_path", reason: first.reason, args })) {
        return;
      }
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
        if (!this.recordAuditSafe(id, { tool: toolName, effect: "read", status: res.error ? "upstream_error" : "allowed_read", args })) {
          return;
        }
        this.forwardSanitizedResponse(id, res);
      } catch (err) {
        this.recordAuditSafe(id, { tool: toolName, effect: "read", status: "upstream_error", reason: err instanceof Error ? err.message : String(err), args });
        this.buildToolResult(id, { lockout: "UPSTREAM_ERROR", tool: toolName, message: err instanceof Error ? err.message : String(err) }, true);
      }
      return;
    }

    // 5. Mutating tool under deployment or server READONLY mode
    if (this.policy.effectiveMode === "readonly") {
      if (
        !this.recordAuditSafe(id, {
          tool: toolName,
          effect: "mutate",
          status: "blocked_readonly",
          reason: this.policy.deploymentReadonly
            ? "Deployment-level MCP_LOCKOUT_READONLY / --readonly is active."
            : `Server "${this.policy.serverName}" is configured in readonly mode.`,
          args,
        })
      ) {
        return;
      }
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
      if (!this.recordAuditSafe(id, { tool: toolName, effect: "mutate", status: "blocked_blast_radius", reason: `Argument "${blast.arg}" has ${blast.count} items (limit ${blast.limit}).`, args })) {
        return;
      }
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
      if (!this.recordAuditSafe(id, { tool: toolName, effect: "mutate", status: "permissive_execute", args })) {
        return;
      }
      await this.callAndForwardTool(id, toolName, stripMetaArgs(args));
      return;
    }

    // 7b. Explicit native dry-run call (`dry_run: true`) passes straight through
    const cleanArgs = stripMetaArgs(args);
    const nativeDryRunParam = this.policy.server.simulators.schemaDryRun
      ? detectNativeDryRunParam(toolDef)
      : null;
    if (nativeDryRunParam && cleanArgs[nativeDryRunParam] === true) {
      if (
        !this.recordAuditSafe(id, {
          tool: toolName,
          effect: "read",
          status: "dry_run_native",
          reason: `Caller requested explicit native ${nativeDryRunParam}=true dry-run.`,
          args: cleanArgs,
        })
      ) {
        return;
      }
      await this.callAndForwardTool(id, toolName, cleanArgs);
      return;
    }

    // 8. LOCKOUT mode: check existing out-of-band human approval
    let approval: ReturnType<PlanStore["tryConsumeApproval"]>;
    try {
      approval = this.plans.tryConsumeApproval(this.policy.serverName, toolName, args);
    } catch (err) {
      this.buildToolResult(
        id,
        {
          lockout: "LOCKOUT_STORE_ERROR",
          tool: toolName,
          message: err instanceof Error ? err.message : String(err),
        },
        true,
      );
      return;
    }

    if (approval.tampered) {
      if (!this.recordAuditSafe(id, { tool: toolName, effect: "mutate", status: "blocked_tamper", reason: approval.reason, args })) {
        return;
      }
      this.buildToolResult(id, { lockout: "BLOCKED_PLAN_HASH_MISMATCH", tool: toolName, message: approval.reason }, true);
      return;
    }

    if (approval.approved && approval.plan) {
      if (
        !this.recordAuditSafe(id, {
          tool: toolName,
          effect: "mutate",
          status: "approved_execute",
          planHash: approval.plan.planHash,
          reason: `Released by ${approval.plan.approvedBy ?? "operator"}`,
          args,
        })
      ) {
        return;
      }
      await this.callAndForwardTool(id, toolName, cleanArgs, () => {
        try {
          this.audit.record({
            client: this.clientLabel,
            server: this.policy.serverName,
            tool: toolName,
            effect: "mutate",
            status: "upstream_error",
            planHash: approval.plan?.planHash,
            reason: "Upstream call failed after approval release.",
          });
        } catch {
          // Already returning UPSTREAM_ERROR to client; avoid emitting duplicate JSON-RPC responses
        }
      });
      return;
    }

    // 9. No approval yet -> run 3-level Preflight Simulation
    const argsRedacted = redactValue(cleanArgs, this.policy.config.redactKeys);
    let sim: PreflightSimulation | null = null;

    if (this.policy.server.simulators.fsDiff) {
      sim = trySimulateFsDiff(toolName, cleanArgs, this.policy.workspaceRoot);
    }

    if (!sim && this.policy.server.simulators.sqlPreview) {
      const staticSql = trySimulateSqlPreview(toolName, cleanArgs);
      if (staticSql) {
        const liveSql = await tryEnrichSqlWithLiveSqlite(
          cleanArgs,
          staticSql,
          this.policy.workspaceRoot,
          this.policy.server.simulators.sqlitePreviewDb,
        );
        sim = liveSql ?? staticSql;
      }
    }

    if (!sim && nativeDryRunParam) {
      const dryArgs = { ...cleanArgs, [nativeDryRunParam]: true };
      try {
        const dryRes = await this.callUpstreamInternal("tools/call", {
          name: toolName,
          arguments: dryArgs,
        });
        sim = {
          level: 2,
          adapter: "schema-dryrun",
          risk: toolDef?.annotations?.destructiveHint ? "HIGH" : "MEDIUM",
          summary: `Forced native "${nativeDryRunParam}=true" dry-run on "${this.policy.serverName}.${toolName}". Real execution remains locked.`,
          details: {
            injectedParam: nativeDryRunParam,
            nativeDryRunResult: dryRes.result ?? dryRes.error,
          },
        };
      } catch (err) {
        sim = {
          level: 2,
          adapter: "schema-dryrun",
          risk: "HIGH",
          summary: `Native "${nativeDryRunParam}=true" dry-run failed on "${this.policy.serverName}.${toolName}". Real execution remains locked.`,
          details: {
            injectedParam: nativeDryRunParam,
            nativeDryRunError: err instanceof Error ? err.message : String(err),
          },
        };
      }
    }

    if (!sim) {
      sim = buildUniversalPlanPreview(this.policy.serverName, toolName, argsRedacted, toolDef);
    }

    let plan: ReturnType<PlanStore["registerPending"]>;
    try {
      plan = this.plans.registerPending({
        server: this.policy.serverName,
        tool: toolName,
        args: cleanArgs,
        risk: sim.risk,
        summary: sim.summary,
      });
    } catch (err) {
      this.buildToolResult(
        id,
        {
          lockout: "LOCKOUT_STORE_ERROR",
          tool: toolName,
          message: err instanceof Error ? err.message : String(err),
        },
        true,
      );
      return;
    }

    if (
      !this.recordAuditSafe(id, {
        tool: toolName,
        effect: "mutate",
        status: sim.adapter === "schema-dryrun" ? "dry_run_native" : "preflight_locked",
        planHash: plan.planHash,
        reason: sim.summary,
        args: cleanArgs,
      })
    ) {
      return;
    }

    // 10. Optional native MCP Elicitation (in-client 1-click human approval!)
    if (this.shouldUseElicitation()) {
      try {
        const diffExcerpt =
          typeof sim.details.unifiedDiff === "string"
            ? `\n\nDiff preview:\n${sim.details.unifiedDiff.slice(0, 1200)}`
            : "";
        const elicitRes = await this.callClientElicitation({
          message: `[mcp-lockout | ${sim.risk} RISK] ${this.policy.serverName}.${toolName}\n${sim.summary}\nPlan hash: ${plan.shortHash}${diffExcerpt}`,
          requestedSchema: {
            type: "object",
            properties: {
              approve: {
                type: "boolean",
                title: `Release single-use lockout (${plan.shortHash}) and execute?`,
                default: false,
              },
            },
            required: ["approve"],
          },
        });

        if (!elicitRes.error && elicitRes.result && typeof elicitRes.result === "object") {
          const er = elicitRes.result as { action?: string; content?: { approve?: boolean } };
          if (er.action === "accept" && er.content?.approve === true) {
            const operator = `elicitation:${resolveActor()}`;
            const approveRes = this.plans.approve(plan.planHash, operator);
            if (!approveRes.ok) {
              this.buildToolResult(
                id,
                {
                  lockout: "BLOCKED_ELICITATION_APPROVAL_FAILED",
                  planHash: plan.planHash,
                  shortHash: plan.shortHash,
                  message: approveRes.reason ?? "Failed to record elicitation approval.",
                },
                true,
              );
              return;
            }
            const consumed = this.plans.tryConsumeApproval(this.policy.serverName, toolName, cleanArgs);
            if (consumed.approved) {
              if (
                !this.recordAuditSafe(id, {
                  tool: toolName,
                  effect: "governance",
                  status: "plan_approved",
                  planHash: plan.planHash,
                  reason: `Approved in-client via MCP Elicitation by ${operator}`,
                })
              ) {
                return;
              }
              if (
                !this.recordAuditSafe(id, {
                  tool: toolName,
                  effect: "mutate",
                  status: "approved_execute",
                  planHash: plan.planHash,
                  reason: `Released via MCP Elicitation (${operator})`,
                  args: cleanArgs,
                })
              ) {
                return;
              }
              await this.callAndForwardTool(id, toolName, cleanArgs);
              return;
            }
          } else {
            this.plans.reject(plan.planHash);
            if (
              !this.recordAuditSafe(id, {
                tool: toolName,
                effect: "mutate",
                status: "blocked_elicitation_declined",
                planHash: plan.planHash,
                reason: `Human operator declined/cancelled via MCP Elicitation (action=${er.action ?? "unknown"}).`,
                args: cleanArgs,
              })
            ) {
              return;
            }
            this.buildToolResult(
              id,
              {
                lockout: "BLOCKED_ELICITATION_DECLINED",
                executedUpstreamMutation: false,
                planHash: plan.planHash,
                shortHash: plan.shortHash,
                action: er.action ?? "decline",
                message: `Operator declined mutation "${this.policy.serverName}.${toolName}" via MCP Elicitation.`,
              },
              true,
            );
            return;
          }
        }
      } catch {
        // Client does not support elicitation or timed out -> fall back fail-closed to 2-phase plan_hash!
      }
    }

    // 11. Fail-closed 2-phase Lockout/Tagout response (watch / approve CLI)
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
          const text = truncateUtf8(redactString(block.text), maxBytes);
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
