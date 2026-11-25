export interface ToolDef {
  name: string;
  description: string;
  purpose: string;
  allowed: boolean;
  risk: string;
  source?: string;
}

export interface ToolCall {
  tool: string;
  target: string;
  args: string[];
  status: string; // pending | running | ok | failed | denied | dryrun | skipped
  exit_code: number | null;
  stdout: string;
  stderr: string;
  duration_s?: number | null;
  timeout_s?: number | null;
  summary: string;
  command?: string;
  recovery_of?: string | null;
  recovery_reason?: string;
}

export interface RecoveryEvent {
  failed_tool: string;
  error: string;
  action: string;
  thought: string;
  replacement_tools: string[];
}

export interface AIDecisionEntry {
  iteration: number;
  step_index?: number;
  action: string;
  tool?: string;
  target?: string;
  args?: string[];
  timeout_s?: number | null;
  thought: string;
  raw_reasoning?: string;
  recovery?: {
    failed_tool?: string;
    strategy?: string;
    reason?: string;
  } | null;
}

export type StreamEvent =
  | { type: "run_started"; plan_id: string; request: string; dryrun: boolean }
  | {
      type: "ai_decision";
      iteration: number;
      step_index?: number;
      action: string;
      intent: string;
      thought: string;
      raw_reasoning?: string;
      confidence?: number;
      recovery?: { failed_tool?: string; strategy?: string; reason?: string } | null;
      excluded_tools?: { tool: string; reason: string }[];
      next_step?: ToolCall | null;
      final_synthesis?: string;
    }
  | { type: "step_started"; step_index: number; step: ToolCall }
  | {
      type: "step_completed";
      step_index: number;
      step: ToolCall;
      ok_count: number;
      total_count: number;
    }
  | { type: "finished"; reply: string; plan: Plan }
  | { type: "error"; error: string };

export interface XAIRecord {
  request: string;
  interpretation: string;
  reasoning: string[];
  thinking?: string[];
  alternatives: string[];
  confidence: number;
  risk_notes: string;
  human_review_required: boolean;
  raw_reasoning?: string;
  findings_summary?: string;
  recoveries?: RecoveryEvent[];
  steps_reason?: {
    step_num?: number;
    tool: string;
    target: string;
    command?: string;
    flags?: string;
    what_it_does: string;
    why: string;
    risk?: string;
    allowed: boolean;
    timeout_s?: number | null;
    recovery_of?: string | null;
    allow_note: string;
  }[];
  excluded_tools?: {
    tool: string;
    reason: string;
  }[];
  decisions?: AIDecisionEntry[];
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
  wsl_distro?: string;
  execution_runtime?: string;
}

export interface AppConfig {
  host: string;
  port: number;
  model: string;
  sandbox_mode: string;
  tool_whitelist: string[];
  api_key_configured: boolean;
  provider_url: string;
  wsl_distro?: string;
  execution_runtime?: string;
}

export interface Toast {
  kind: "error" | "warn" | "ok" | "info";
  text: string;
}