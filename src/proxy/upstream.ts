import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import readline from "node:readline";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface UpstreamBridge {
  readonly transportKind: "stdio" | "streamable-http";
  start(onMessage: (msg: Record<string, unknown>) => void, onExit: (code: number) => void): void;
  send(msg: Record<string, unknown>): Promise<void>;
  setProtocolVersion?(version: string): void;
  stop(): void;
}

/**
 * Local child-process stdio JSON-RPC 2.0 upstream bridge.
 */
export class StdioUpstreamBridge implements UpstreamBridge {
  readonly transportKind = "stdio" as const;
  private child: ChildProcessWithoutNullStreams | null = null;
  private exitReported = false;
  private killTimer: NodeJS.Timeout | null = null;

  constructor(
    private readonly command: string,
    private readonly args: string[],
    private readonly env: Record<string, string>,
    private readonly errOutput: NodeJS.WritableStream,
  ) {}

  start(onMessage: (msg: Record<string, unknown>) => void, onExit: (code: number) => void): void {
    const reportExit = (code: number) => {
      if (this.killTimer) {
        clearTimeout(this.killTimer);
        this.killTimer = null;
      }
      if (this.exitReported) return;
      this.exitReported = true;
      onExit(code);
    };

    const child = spawn(this.command, this.args, {
      env: { ...process.env, ...this.env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.child = child;

    child.stderr.on("data", (chunk: Buffer) => {
      this.errOutput.write(chunk);
    });

    child.on("error", (err) => {
      this.errOutput.write(`[mcp-lockout] Failed to spawn upstream "${this.command}": ${err.message}\n`);
      reportExit(1);
    });

    const rl = readline.createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      try {
        onMessage(JSON.parse(trimmed) as Record<string, unknown>);
      } catch {
        // Ignore non-JSON lines on stdout
      }
    });

    child.on("exit", (code) => {
      reportExit(code ?? 0);
    });
  }

  async send(msg: Record<string, unknown>): Promise<void> {
    if (!this.child || this.child.killed || this.exitReported) {
      throw new Error("Upstream stdio MCP server is not running.");
    }
    this.child.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  stop(): void {
    const child = this.child;
    if (!child || this.exitReported) return;
    try {
      child.stdin.end();
    } catch {
      // ignore closed pipe
    }
    if (!child.killed) {
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      this.killTimer = setTimeout(() => {
        if (!this.exitReported && child.exitCode === null) {
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
      }, 2000);
      this.killTimer.unref();
    }
  }
}

/**
 * Parses `text/event-stream` SSE payloads returned by Streamable HTTP MCP servers.
 */
export function parseSseJsonMessages(body: string): Array<Record<string, unknown>> {
  const results: Array<Record<string, unknown>> = [];
  const blocks = body.split(/\r?\n\r?\n/);
  for (const block of blocks) {
    const dataLines = block
      .split(/\r?\n/)
      .filter((line) => line.startsWith("data:"))
      .map((line) => line.slice(5).trim());
    if (dataLines.length === 0) continue;
    const joined = dataLines.join("\n").trim();
    if (!joined || joined === "[DONE]") continue;
    try {
      const parsed = JSON.parse(joined) as Record<string, unknown>;
      results.push(parsed);
    } catch {
      // Ignore non-JSON SSE comments/keepalives
    }
  }
  return results;
}

export interface StreamableHttpBridgeOptions {
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "::1" || clean === "127.0.0.1" || /^127\.\d+\.\d+\.\d+$/.test(clean);
}

async function readResponseTextCapped(res: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = res.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error(`Remote MCP response exceeds maxResponseBytes (${declared} > ${maxBytes})`);
    }
  }

  if (!res.body) {
    const text = await res.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) {
      throw new Error(`Remote MCP response exceeds maxResponseBytes (${maxBytes})`);
    }
    return text;
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`Remote MCP response exceeds maxResponseBytes (${total} > ${maxBytes})`);
      }
      chunks.push(value);
    }
  }
  return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
}

/**
 * Remote Streamable HTTP (MCP 2025-11-25 & 2026-07-28) upstream bridge.
 * Supports JSON responses, SSE responses, Mcp-Session-Id propagation, Mcp-Protocol-Version,
 * 2026-07-28 Mcp-Method/Mcp-Name headers, HTTPS enforcement for non-loopback hosts, timeouts,
 * bounded response size, and environment-sourced Bearer authentication.
 */
export class StreamableHttpUpstreamBridge implements UpstreamBridge {
  readonly transportKind = "streamable-http" as const;
  private onMessage: ((msg: Record<string, unknown>) => void) | null = null;
  private onExit: ((code: number) => void) | null = null;
  private sessionId: string | null = null;
  private protocolVersion: string | null = null;
  private stopped = false;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly activeControllers = new Set<AbortController>();

  constructor(
    private readonly url: string,
    private readonly authEnv?: string,
    private readonly extraHeaders?: Record<string, string>,
    options?: StreamableHttpBridgeOptions,
  ) {
    const parsed = new URL(url);
    const hasAuthHeader = Object.keys(extraHeaders ?? {}).some(
      (k) => k.toLowerCase() === "authorization",
    );
    const isPlaintextRemote =
      parsed.protocol === "http:" && !isLoopbackHost(parsed.hostname) && !options?.allowInsecureHttp;
    if (isPlaintextRemote) {
      const detail =
        authEnv || hasAuthHeader ? " with authentication credentials" : "";
      throw new Error(
        `Refusing plaintext http:// remote MCP connection${detail} to "${parsed.hostname}". Use https:// or pass allowInsecureHttp/--allow-insecure-http explicitly.`,
      );
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Unsupported remote MCP URL protocol "${parsed.protocol}".`);
    }
    this.timeoutMs = options?.timeoutMs ?? 30_000;
    this.maxResponseBytes = options?.maxResponseBytes ?? 5 * 1024 * 1024;
  }

  start(onMessage: (msg: Record<string, unknown>) => void, onExit: (code: number) => void): void {
    this.onMessage = onMessage;
    this.onExit = onExit;
  }

  setProtocolVersion(version: string): void {
    this.protocolVersion = version;
    if (this.isStatelessProtocol()) {
      this.sessionId = null;
    }
  }

  private isStatelessProtocol(): boolean {
    return Boolean(this.protocolVersion && this.protocolVersion >= "2026-07-28");
  }

  async send(msg: Record<string, unknown>): Promise<void> {
    if (this.stopped) return;
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(this.extraHeaders ?? {}),
    };

    const stateless = this.isStatelessProtocol();
    if (this.sessionId && !stateless) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }
    if (this.protocolVersion) {
      headers["Mcp-Protocol-Version"] = this.protocolVersion;
    }
    if (typeof msg.method === "string") {
      headers["Mcp-Method"] = msg.method;
      const params = msg.params as Record<string, unknown> | undefined;
      if (msg.method === "tools/call" && typeof params?.name === "string") {
        headers["Mcp-Name"] = params.name;
      }
      const meta = params?._meta as Record<string, unknown> | undefined;
      const traceparent = typeof meta?.traceparent === "string" ? meta.traceparent.trim() : "";
      if (/^[0-9a-f]{2}-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/i.test(traceparent)) {
        headers.traceparent = traceparent;
      }
    }
    if (this.authEnv) {
      const token = process.env[this.authEnv]?.trim();
      if (token) {
        headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
      }
    }

    const controller = new AbortController();
    this.activeControllers.add(controller);
    const timer = setTimeout(() => {
      controller.abort(new Error(`Remote MCP request timed out after ${this.timeoutMs}ms`));
    }, this.timeoutMs);
    timer.unref();

    const id = msg.id;
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers,
        body: JSON.stringify(msg),
        redirect: "error",
        signal: controller.signal,
      });

      if (this.stopped) return;

      if (!stateless) {
        const returnedSession = res.headers.get("mcp-session-id");
        if (returnedSession) {
          this.sessionId = returnedSession;
        }
      }

      if (res.status === 202 || res.status === 204) {
        return;
      }

      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      const rawText = await readResponseTextCapped(res, this.maxResponseBytes);

      if (this.stopped) return;

      if (!res.ok) {
        if (id !== undefined) {
          this.onMessage?.({
            jsonrpc: "2.0",
            id,
            error: {
              code: -32000,
              message: `Remote MCP HTTP ${res.status}: ${rawText.slice(0, 300)}`,
            },
          });
        }
        return;
      }

      if (contentType.includes("text/event-stream")) {
        const frames = parseSseJsonMessages(rawText);
        for (const frame of frames) {
          if (this.stopped) return;
          this.onMessage?.(frame);
        }
        return;
      }

      if (rawText.trim()) {
        const parsed = JSON.parse(rawText) as Record<string, unknown>;
        this.onMessage?.(parsed);
      }
    } catch (err) {
      if (this.stopped) return;
      if (id !== undefined) {
        const errMsg =
          err instanceof Error && err.name === "AbortError"
            ? `Remote MCP request timed out after ${this.timeoutMs}ms (${this.url})`
            : `Remote MCP request failed (${this.url}): ${
                err instanceof Error ? err.message : String(err)
              }`;
        this.onMessage?.({
          jsonrpc: "2.0",
          id,
          error: {
            code: -32000,
            message: errMsg,
          },
        });
      }
    } finally {
      clearTimeout(timer);
      this.activeControllers.delete(controller);
    }
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    for (const controller of this.activeControllers) {
      controller.abort();
    }
    this.activeControllers.clear();
    this.onExit?.(0);
  }
}
