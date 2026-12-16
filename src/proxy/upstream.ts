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
  stop(): void;
}

/**
 * Local child-process stdio JSON-RPC 2.0 upstream bridge.
 */
export class StdioUpstreamBridge implements UpstreamBridge {
  readonly transportKind = "stdio" as const;
  private child: ChildProcessWithoutNullStreams | null = null;

  constructor(
    private readonly command: string,
    private readonly args: string[],
    private readonly env: Record<string, string>,
    private readonly errOutput: NodeJS.WritableStream,
  ) {}

  start(onMessage: (msg: Record<string, unknown>) => void, onExit: (code: number) => void): void {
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
      onExit(1);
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
      onExit(code ?? 0);
    });
  }

  async send(msg: Record<string, unknown>): Promise<void> {
    if (!this.child || this.child.killed) {
      throw new Error("Upstream stdio MCP server is not running.");
    }
    this.child.stdin.write(`${JSON.stringify(msg)}\n`);
  }

  stop(): void {
    if (this.child && !this.child.killed) {
      this.child.stdin.end();
      this.child.kill("SIGTERM");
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

/**
 * Remote Streamable HTTP (MCP 2025-11-25 & 2026-07-28) upstream bridge.
 * Supports JSON responses, SSE responses, Mcp-Session-Id propagation, 2026-07-28 Mcp-Method/Mcp-Name
 * headers, and environment-sourced Bearer authentication (never raw tokens in CLI args).
 */
export class StreamableHttpUpstreamBridge implements UpstreamBridge {
  readonly transportKind = "streamable-http" as const;
  private onMessage: ((msg: Record<string, unknown>) => void) | null = null;
  private onExit: ((code: number) => void) | null = null;
  private sessionId: string | null = null;
  private stopped = false;

  constructor(
    private readonly url: string,
    private readonly authEnv?: string,
    private readonly extraHeaders?: Record<string, string>,
  ) {}

  start(onMessage: (msg: Record<string, unknown>) => void, onExit: (code: number) => void): void {
    this.onMessage = onMessage;
    this.onExit = onExit;
  }

  async send(msg: Record<string, unknown>): Promise<void> {
    if (this.stopped) return;
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      ...(this.extraHeaders ?? {}),
    };

    if (this.sessionId) {
      headers["Mcp-Session-Id"] = this.sessionId;
    }
    if (typeof msg.method === "string") {
      headers["Mcp-Method"] = msg.method;
      const params = msg.params as Record<string, unknown> | undefined;
      if (msg.method === "tools/call" && typeof params?.name === "string") {
        headers["Mcp-Name"] = params.name;
      }
    }
    if (this.authEnv) {
      const token = process.env[this.authEnv]?.trim();
      if (token) {
        headers.Authorization = token.startsWith("Bearer ") ? token : `Bearer ${token}`;
      }
    }

    const id = msg.id;
    try {
      const res = await fetch(this.url, {
        method: "POST",
        headers,
        body: JSON.stringify(msg),
      });

      const returnedSession = res.headers.get("mcp-session-id");
      if (returnedSession) {
        this.sessionId = returnedSession;
      }

      if (res.status === 202 || res.status === 204) {
        return;
      }

      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      const rawText = await res.text();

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
          this.onMessage?.(frame);
        }
        return;
      }

      if (rawText.trim()) {
        const parsed = JSON.parse(rawText) as Record<string, unknown>;
        this.onMessage?.(parsed);
      }
    } catch (err) {
      if (id !== undefined) {
        this.onMessage?.({
          jsonrpc: "2.0",
          id,
          error: {
            code: -32000,
            message: `Remote MCP request failed (${this.url}): ${
              err instanceof Error ? err.message : String(err)
            }`,
          },
        });
      }
    }
  }

  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.onExit?.(0);
  }
}
