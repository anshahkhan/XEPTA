export interface ToolDef {
  name: string;
  description: string;
  purpose: string;
  allowed: boolean;
  risk: string;
}

export interface ToolCall {
  tool: string;
  target: string;
  args: string[];
  status: string; // pending | running | ok | failed | denied | dryrun
  exit_code: number | null;
  stdout: string;
  stderr: string;
  duration_s?: number | null;
  summary: string;
  command?: string;
}

export interface XAIRecord {
  request: string;
  interpretation: string;
  reasoning: string[];
  alternatives: string[];
  confidence: number;
  risk_notes: string;
  human_review_required: boolean;
  steps_reason?: {
    tool: string;
    target: string;
    what_it_does: string;
    why: string;
    allowed: boolean;
    allow_note: string;
  }[];
}

export interface Plan {
  id: string;
  intent: string;
  steps: ToolCall[];
  xai: XAIRecord | null;
}

export interface ChatResult {
  reply: string;
  plan: Plan;
}

export interface Health {
  status: string;
  version: string;
  agent: string;
  tools: number;
  sandbox_mode: string;
  llm_configured: boolean;
  provider_model: string;
}

export interface AppConfig {
  host: string;
  port: number;
  model: string;
  sandbox_mode: string;
  tool_whitelist: string[];
  api_key_configured: boolean;
  provider_url: string;
}

export interface Toast {
  kind: "error" | "warn" | "ok" | "info";
  text: string;
}