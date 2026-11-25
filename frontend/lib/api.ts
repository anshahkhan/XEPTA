import type {
  AppConfig,
  ChatResult,
  Health,
  StreamEvent,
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
  chatStream: async (
    message: string,
    dryrun: boolean,
    onEvent: (ev: StreamEvent) => void
  ): Promise<ChatResult | null> => {
    const res = await fetch(`${baseUrl()}/api/chat/stream`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, dryrun }),
      cache: "no-store",
    });
    if (!res.ok || !res.body) {
      let msg = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body?.error) msg = body.error;
      } catch {
        /* ignore */
      }
      throw new Error(msg);
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let finishedResult: ChatResult | null = null;

    const processChunk = (frame: string) => {
      const dataLines = frame
        .split("\n")
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).trimStart());
      if (dataLines.length === 0) return;
      const rawJson = dataLines.join("\n");
      try {
        const ev = JSON.parse(rawJson) as StreamEvent;
        onEvent(ev);
        if (ev.type === "finished") {
          finishedResult = { reply: ev.reply, plan: ev.plan };
        }
      } catch {
        /* ignore malformed partial frame */
      }
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
      let sepIdx = buffer.indexOf("\n\n");
      while (sepIdx !== -1) {
        const frame = buffer.slice(0, sepIdx);
        buffer = buffer.slice(sepIdx + 2);
        if (frame.trim()) processChunk(frame);
        sepIdx = buffer.indexOf("\n\n");
      }
    }
    if (buffer.trim()) processChunk(buffer);
    return finishedResult;
  },
  run: (tool: string, target: string, args: string[], dryrun: boolean) =>
    jsonFetch<{ call: ToolCall }>("/api/run", {
      method: "POST",
      body: JSON.stringify({ tool, target, args, dryrun }),
    }),
};