import type {
  AppConfig,
  ChatResult,
  Health,
  ToolCall,
  ToolDef,
} from "./types";

const DEFAULT_BASE = "http://127.0.0.1:8737";

function baseUrl(): string {
  return (process.env.NEXT_PUBLIC_XEPTA_API_BASE as string) || DEFAULT_BASE;
}

async function jsonFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${baseUrl()}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.error) msg = body.error;
    } catch {
      /* ignore */
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => jsonFetch<Health>("/api/health"),
  tools: () => jsonFetch<ToolDef[]>("/api/tools"),
  config: () => jsonFetch<AppConfig>("/api/config"),
  chat: (message: string, dryrun: boolean) =>
    jsonFetch<ChatResult>("/api/chat", {
      method: "POST",
      body: JSON.stringify({ message, dryrun }),
    }),
  run: (tool: string, target: string, args: string[], dryrun: boolean) =>
    jsonFetch<{ call: ToolCall }>("/api/run", {
      method: "POST",
      body: JSON.stringify({ tool, target, args, dryrun }),
    }),
};