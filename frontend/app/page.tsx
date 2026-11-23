"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import "./page.css";
import { api } from "@/lib/api";
import type {
  AppConfig,
  Health,
  Plan,
  Toast,
  ToolCall,
  ToolDef,
} from "@/lib/types";

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

function statusColor(status: string): string {
  switch (status.toLowerCase()) {
    case "ok":
      return "var(--green)";
    case "dryrun":
      return "var(--accent-2)";
    case "denied":
      return "var(--red)";
    case "failed":
      return "var(--red)";
    default:
      return "var(--yellow)";
  }
}

function statusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "ok":
      return "SUCCESS";
    case "dryrun":
      return "DRY-RUN";
    case "denied":
      return "DENIED";
    case "failed":
      return "FAILED";
    case "skipped":
      return "SKIPPED";
    case "pending":
      return "PENDING";
    default:
      return status.toUpperCase();
  }
}

/* ------------------------------------------------------------------------ */
/* Component: Raw Terminal Output Viewer                                    */
/* ------------------------------------------------------------------------ */

function TerminalOutputView({
  stdout,
  stderr,
  command,
  exitCode,
  duration,
}: {
  stdout: string;
  stderr?: string;
  command?: string;
  exitCode: number | null;
  duration?: number | null;
}) {
  const [copied, setCopied] = useState(false);

  const combinedOutput = [
    stdout?.trimEnd(),
    stderr?.trim() ? `[stderr]\n${stderr.trimEnd()}` : "",
  ]
    .filter(Boolean)
    .join("\n\n");

  const copyToClipboard = () => {
    navigator.clipboard.writeText(combinedOutput);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const lines = combinedOutput ? combinedOutput.split("\n") : [];

  return (
    <div className="terminal-box">
      <div className="terminal-bar">
        <div className="terminal-dots">
          <span className="dot red" />
          <span className="dot yellow" />
          <span className="dot green" />
          <span className="terminal-title mono">
            {command ? `$ ${command}` : "Console Output"}
          </span>
        </div>
        <div className="terminal-actions">
          {duration !== undefined && duration !== null && (
            <span className="time-badge mono">⏱ {duration}s</span>
          )}
          {exitCode !== null && (
            <span
              className={`exit-badge mono ${
                exitCode === 0 ? "exit-ok" : "exit-err"
              }`}
            >
              exit {exitCode}
            </span>
          )}
          <button
            className="copy-btn"
            onClick={copyToClipboard}
            title="Copy terminal output"
          >
            {copied ? "✓ Copied" : "Copy"}
          </button>
        </div>
      </div>
      <div className="terminal-body mono">
        {lines.length === 0 || (lines.length === 1 && !lines[0]) ? (
          <div className="terminal-line muted">(no output received)</div>
        ) : (
          lines.map((line, idx) => (
            <div key={idx} className="terminal-line">
              <span className="line-num">{idx + 1}</span>
              <span
                className={`line-text ${
                  line.includes("open") || line.includes("NOERROR")
                    ? "line-highlight"
                    : line.includes("error") || line.includes("failed")
                    ? "line-error"
                    : ""
                }`}
              >
                {line || " "}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------------ */
/* Component: Single Tool Call Card                                         */
/* ------------------------------------------------------------------------ */

function ToolResultCard({
  step,
  stepIndex,
  totalSteps,
  forceExpanded,
}: {
  step: ToolCall;
  stepIndex: number;
  totalSteps: number;
  forceExpanded?: boolean | null;
}) {
  const [expanded, setExpanded] = useState(true);
  useEffect(() => {
    if (forceExpanded !== null && forceExpanded !== undefined) {
      setExpanded(forceExpanded);
    }
  }, [forceExpanded]);
  const color = statusColor(step.status);
  const hasOutput = Boolean(step.stdout || step.stderr);
  const fullCommand =
    step.command || `${step.tool} ${step.args.join(" ")} ${step.target}`.trim();

  return (
    <div className={`tool-card ${step.status}`}>
      {/* Header bar */}
      <div className="tool-card-head" onClick={() => setExpanded((v) => !v)}>
        <div className="tool-card-left">
          <span className="step-badge">
            {stepIndex + 1}/{totalSteps}
          </span>
          <span className="status-indicator" style={{ background: color }} />
          <span className="tool-badge mono">{step.tool}</span>
          <span className="tool-target mono">{step.target}</span>
          {step.args.length > 0 && (
            <span className="tool-args mono">{step.args.join(" ")}</span>
          )}
        </div>

        <div className="tool-card-right">
          {step.duration_s !== undefined && step.duration_s !== null && (
            <span className="duration-pill mono">{step.duration_s}s</span>
          )}
          <span
            className="status-pill"
            style={{ color, borderColor: color }}
          >
            {statusLabel(step.status)}
          </span>
          <button className="expand-chevron">{expanded ? "▼" : "▶"}</button>
        </div>
      </div>

      {/* Summary highlight */}
      {step.summary && (
        <div className="tool-card-summary">
          <span className="summary-icon">◈</span>
          <span>{step.summary}</span>
        </div>
      )}

      {/* Stderr callout if any */}
      {step.stderr && (
        <div className="tool-card-stderr">
          <span className="stderr-icon">⚠</span>
          <span className="mono">{step.stderr}</span>
        </div>
      )}

      {/* Command preview pill */}
      <div className="cmd-preview-bar">
        <span className="cmd-prompt mono">$</span>
        <code className="cmd-text mono">{fullCommand}</code>
        <button
          className="cmd-copy-icon"
          onClick={(e) => {
            e.stopPropagation();
            navigator.clipboard.writeText(fullCommand);
          }}
          title="Copy exact command"
        >
          📋
        </button>
      </div>

      {/* Expandable Terminal Output */}
      {expanded && hasOutput && (
        <div className="tool-card-output">
          <TerminalOutputView
            stdout={step.stdout}
            stderr={step.stderr}
            command={fullCommand}
            exitCode={step.exit_code}
            duration={step.duration_s}
          />
        </div>
      )}

      {!expanded && hasOutput && (
        <button
          className="toggle-output-btn"
          onClick={() => setExpanded(true)}
        >
          Inspect full output ({step.stdout.split("\n").length} lines) ▼
        </button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------------ */
/* Component: Explainable AI & Model Thinking Panel                         */
/* ------------------------------------------------------------------------ */

function XaiPanel({ plan }: { plan: Plan }) {
  const xai = plan.xai;
  const conf = xai ? Math.round(xai.confidence * 100) : null;
  const [showRawReasoning, setShowRawReasoning] = useState(true);
  const [showThinking, setShowThinking] = useState(true);
  const [showStepsReason, setShowStepsReason] = useState(true);

  return (
    <div className="xai-container">
      {/* Top Banner */}
      <div className="xai-header">
        <div className="xai-title">
          <span className="xai-sparkle">✦</span>
          <span>EXPLAINABLE AI &amp; REASONING BREAKDOWN</span>
        </div>
        {typeof conf === "number" && (
          <div className="confidence-chip">
            <span className="conf-label">Confidence:</span>
            <div className="conf-track">
              <div
                className="conf-bar-fill"
                style={{
                  width: `${conf}%`,
                  background:
                    conf >= 80
                      ? "var(--green)"
                      : conf >= 50
                      ? "var(--accent-2)"
                      : "var(--yellow)",
                }}
              />
            </div>
            <span className="conf-percent mono">{conf}%</span>
          </div>
        )}
      </div>

      <div className="xai-content">
        {/* Warning if Human Review is required */}
        {xai?.human_review_required && (
          <div className="xai-alert-banner">
            <span className="alert-badge">SCOPE NOTICE</span>
            <span>
              Explicit authorization required. Verify you have written
              permission to test this target before launching active probes.
            </span>
          </div>
        )}

        {/* Model Intent & Interpretation */}
        <div className="xai-section">
          <div className="section-label">🎯 Model Interpretation &amp; Goal</div>
          <div className="section-body intent-box">
            {xai?.interpretation || plan.intent}
          </div>
        </div>

        {/* Native Model Internal Reasoning Stream */}
        {xai?.raw_reasoning && (
          <div className="xai-section">
            <div
              className="section-label clickable"
              onClick={() => setShowRawReasoning((v) => !v)}
            >
              <span>💭 Model Internal Reasoning Stream</span>
              <span className="label-arrow">{showRawReasoning ? "▼" : "▶"}</span>
            </div>
            {showRawReasoning && (
              <div className="raw-reasoning-box mono">
                {xai.raw_reasoning}
              </div>
            )}
          </div>
        )}

        {/* Model Thinking & Chain of Thought */}
        {xai?.thinking && xai.thinking.length > 0 && (
          <div className="xai-section">
            <div
              className="section-label clickable"
              onClick={() => setShowThinking((v) => !v)}
            >
              <span>🧠 Model Chain-of-Thought ({xai.thinking.length} steps)</span>
              <span className="label-arrow">{showThinking ? "▼" : "▶"}</span>
            </div>
            {showThinking && (
              <div className="thinking-chain">
                {xai.thinking.map((step, idx) => (
                  <div key={idx} className="thinking-node">
                    <span className="node-index mono">0{idx + 1}</span>
                    <span className="node-text">{step}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Step-by-Step Tool Choice & Allow-list Rationale */}
        {xai?.steps_reason && xai.steps_reason.length > 0 && (
          <div className="xai-section">
            <div
              className="section-label clickable"
              onClick={() => setShowStepsReason((v) => !v)}
            >
              <span>⚡ Tool Choice &amp; Parameter Justification</span>
              <span className="label-arrow">{showStepsReason ? "▼" : "▶"}</span>
            </div>
            {showStepsReason && (
              <div className="rationale-table">
                {xai.steps_reason.map((r, i) => (
                  <div key={i} className="rationale-card">
                    <div className="rationale-top">
                      <span className="rationale-tool mono">{r.tool}</span>
                      <span className="rationale-target mono">{r.target}</span>
                      <span
                        className={`rationale-status ${
                          r.allowed ? "allow-tag-ok" : "allow-tag-no"
                        }`}
                      >
                        {r.allowed ? "WHITELIST APPROVED" : "NOT WHITELISTED"}
                      </span>
                    </div>
                    <div className="rationale-desc">{r.what_it_does}</div>
                    <div className="rationale-why">
                      <span className="why-tag">Why Chosen:</span> {r.why}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Tools Evaluated & Excluded */}
        {xai?.excluded_tools && xai.excluded_tools.length > 0 && (
          <div className="xai-section">
            <div className="section-label">
              <span>🧭 Tools Omitted by Tester Judgment ({xai.excluded_tools.length})</span>
            </div>
            <div className="excluded-tools-grid">
              {xai.excluded_tools.map((ex, i) => (
                <div key={i} className="excluded-tool-chip">
                  <span className="excluded-tool-name mono">{ex.tool}</span>
                  <span className="excluded-tool-reason">{ex.reason}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Alternatives Considered */}
        {xai?.alternatives && xai.alternatives.length > 0 && (
          <div className="xai-section">
            <div className="section-label">🔄 Strategic Alternatives Evaluated</div>
            <ul className="alternatives-list">
              {xai.alternatives.map((alt, i) => (
                <li key={i}>
                  <span className="alt-bullet">→</span>
                  <span>{alt}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Risk & Safety Assessment */}
        {xai?.risk_notes && (
          <div className="xai-section">
            <div className="section-label">🛡️ Operational Impact &amp; Footprint</div>
            <div className="risk-box">{xai.risk_notes}</div>
          </div>
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------------ */
/* Component: Message View                                                  */
/* ------------------------------------------------------------------------ */

function MessageView({
  role,
  content,
  plan,
}: {
  role: string;
  content: string;
  plan?: Plan | null;
}) {
  const isUser = role === "user";
  const [allExpanded, setAllExpanded] = useState<boolean | null>(true);

  return (
    <div className={`message-row ${isUser ? "user" : "assistant"}`}>
      <div className="message-avatar">
        {isUser ? "🧑" : "🛡️"}
      </div>

      <div className="message-container">
        <div className="message-header-bar">
          <span className="message-sender-name">
            {isUser ? "Security Tester" : "XEPTA Reasoning Agent"}
          </span>
          <span className="message-role-tag">
            {isUser ? "CLIENT" : "ORCHESTRATOR"}
          </span>
        </div>

        <div className="message-bubble">
          {!plan && <div className="message-text">{content}</div>}

          {/* Interactive Plan, Model Reasoning & Tool Execution Pipeline */}
          {plan && (
            <div className="plan-pipeline-wrapper">
              {/* Explainable AI Rationale & Model Thinking FIRST so reasoning is front-and-center */}
              {plan.xai && <XaiPanel plan={plan} />}

              <div className="pipeline-header">
                <div className="pipeline-title">
                  <span className="pipeline-icon">⚡</span>
                  <span>EXECUTION PIPELINE &amp; COMMAND OUTPUTS:</span>
                  <span className="pipeline-intent mono">{plan.intent}</span>
                </div>
                <div className="pipeline-actions">
                  <span className="pipeline-stats mono">
                    {plan.steps.filter((s) => s.status === "ok").length}/
                    {plan.steps.length} SUCCESSFUL
                  </span>
                  {plan.steps.length > 0 && (
                    <button
                      className="copy-btn"
                      onClick={() => setAllExpanded((v) => !v)}
                    >
                      {allExpanded ? "Collapse Outputs" : "Expand Outputs"}
                    </button>
                  )}
                </div>
              </div>

              {/* Individual Tool Call Cards (Expanded by default) */}
              <div className="pipeline-steps">
                {plan.steps.map((step, idx) => (
                  <ToolResultCard
                    key={idx}
                    step={step}
                    stepIndex={idx}
                    totalSteps={plan.steps.length}
                    forceExpanded={allExpanded}
                  />
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------------ */
/* Component: Header Bar                                                    */
/* ------------------------------------------------------------------------ */

function Header({
  health,
  config,
  dryrun,
  onToggleDryrun,
}: {
  health: Health | null;
  config: AppConfig | null;
  dryrun: boolean;
  onToggleDryrun: (val: boolean) => void;
}) {
  return (
    <header className="app-header">
      <div className="brand-group">
        <div className="brand-shield">◈</div>
        <div>
          <div className="brand-title">
            <span>XEPTA</span>
            <span className="brand-version">v1.0-OrbitX</span>
          </div>
          <div className="brand-subtitle">
            Explainable AI Penetration Testing &amp; Target Assistant
          </div>
        </div>
      </div>

      <div className="telemetry-bar">
        {/* Backend Status */}
        <div className="telemetry-chip">
          <span className="telemetry-dot" style={{ background: health ? "var(--green)" : "var(--red)" }} />
          <span className="telemetry-label">Backend:</span>
          <span className="telemetry-value mono">
            {health ? `${health.status} (:8737)` : "offline"}
          </span>
        </div>

        {/* WSL Sandbox */}
        <div className="telemetry-chip">
          <span className="telemetry-dot" style={{ background: health ? "var(--green)" : "var(--yellow)" }} />
          <span className="telemetry-label">WSL Sandbox:</span>
          <span className="telemetry-value mono">
            {config?.wsl_distro || health?.wsl_distro || "Ubuntu"}
          </span>
        </div>

        {/* AI Model */}
        <div className="telemetry-chip">
          <span className="telemetry-label">Model:</span>
          <span className="telemetry-value model-badge mono">
            {config?.model || "deepseek/deepseek-v4-flash"}
          </span>
        </div>

        {/* Mode Switch Button */}
        <button
          className={`execution-mode-btn ${dryrun ? "dryrun" : "live"}`}
          onClick={() => onToggleDryrun(!dryrun)}
          title="Click to toggle between Live WSL Execution and Dry-Run Simulation"
        >
          <span className="mode-symbol">{dryrun ? "🧪" : "⚡"}</span>
          <span>{dryrun ? "DRY-RUN SIMULATION" : "LIVE WSL EXECUTION"}</span>
        </button>
      </div>
    </header>
  );
}

/* ------------------------------------------------------------------------ */
/* Main Application Page                                                    */
/* ------------------------------------------------------------------------ */

interface ChatItem {
  role: string;
  content: string;
  plan?: Plan | null;
}

const QUICK_ACTIONS = [
  "Check WAF, headers, and web stack on scanme.nmap.org",
  "Audit TLS/SSL ciphers and headers on example.com",
  "Discover web directories with gobuster on scanme.nmap.org",
  "Trace route and scan open ports on scanme.nmap.org",
];

export default function Home() {
  const [health, setHealth] = useState<Health | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [dryrun, setDryrun] = useState(false); // Default to LIVE EXECUTION in WSL!
  const [messages, setMessages] = useState<ChatItem[]>([
    {
      role: "assistant",
      content:
        "Welcome to XEPTA. I am connected directly to your local WSL Ubuntu security sandbox. Enter an authorized target to plan and execute reconnaissance, service auditing, and vulnerability scans with full Explainable AI justifications.",
    },
  ]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<Toast | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  const showToast = useCallback((t: Toast) => {
    setToast(t);
    window.setTimeout(() => setToast(null), 5000);
  }, []);

  // Fetch initial telemetry
  useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const [h, c, t] = await Promise.all([
          api.health(),
          api.config(),
          api.tools(),
        ]);
        if (!alive) return;
        setHealth(h);
        setConfig(c);
        setTools(t);
      } catch (e) {
        if (alive)
          showToast({
            kind: "error",
            text: `Cannot reach XEPTA backend on :8737 (${String(e)})`,
          });
      }
    })();
    return () => {
      alive = false;
    };
  }, [showToast]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, busy]);

  const submit = async (text?: string) => {
    const msg = (text ?? input).trim();
    if (!msg || busy) return;
    setInput("");
    setMessages((m) => [...m, { role: "user", content: msg }]);
    setBusy(true);

    try {
      const res = await api.chat(msg, dryrun);
      setMessages((m) => [
        ...m,
        { role: "assistant", content: res.reply, plan: res.plan },
      ]);
    } catch (e) {
      setMessages((m) => [
        ...m,
        { role: "assistant", content: `Execution Error: ${String(e)}` },
      ]);
    } finally {
      setBusy(false);
    }
  };

  const onKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      void submit();
    }
  };

  // Collect aggregated findings across messages
  const collectedPorts: string[] = [];
  messages.forEach((m) => {
    m.plan?.steps.forEach((s) => {
      if (s.tool === "nmap" && s.stdout) {
        const lines = s.stdout.split("\n");
        lines.forEach((l) => {
          if (l.includes("/tcp") || l.includes("/udp")) {
            const trimmed = l.trim();
            if (!collectedPorts.includes(trimmed)) {
              collectedPorts.push(trimmed);
            }
          }
        });
      }
    });
  });

  return (
    <div className="xepta-app">
      <Header
        health={health}
        config={config}
        dryrun={dryrun}
        onToggleDryrun={setDryrun}
      />

      <main className="workbench-main">
        {/* Chat & Execution Flow */}
        <section className="workbench-chat-area">
          <div className="message-thread">
            {messages.map((m, i) => (
              <MessageView
                key={i}
                role={m.role}
                content={m.content}
                plan={m.plan}
              />
            ))}

            {busy && (
              <div className="message-row assistant">
                <div className="message-avatar">🛡️</div>
                <div className="message-container">
                  <div className="message-header-bar">
                    <span className="message-sender-name">
                      XEPTA Reasoning Agent
                    </span>
                    <span className="thinking-pill animate-pulse">
                      FORMULATING PLAN &amp; EXECUTING IN WSL...
                    </span>
                  </div>
                  <div className="message-bubble thinking-bubble">
                    <div className="thinking-indicator">
                      <span className="pulse-dot" />
                      <span className="pulse-dot" />
                      <span className="pulse-dot" />
                      <span className="mono text-xs">
                        {dryrun
                          ? "Simulating command generation & XAI rationale..."
                          : `Executing security tools in WSL (${config?.wsl_distro || "Ubuntu"})...`}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            )}
            <div ref={bottomRef} />
          </div>

          {/* Quick Action Chips */}
          <div className="quick-actions-bar">
            <span className="quick-label">Quick Scenarios:</span>
            {QUICK_ACTIONS.map((actionText) => (
              <button
                key={actionText}
                className="quick-chip"
                onClick={() => void submit(actionText)}
                disabled={busy}
              >
                {actionText}
              </button>
            ))}
          </div>

          {/* Command Prompt Input */}
          <div className="composer-container">
            <div className="composer-wrapper">
              <span className="composer-icon">❯</span>
              <input
                className="composer-field mono"
                value={input}
                placeholder="Describe an authorized target and testing task (e.g., 'do OSINT on oakinza.com')..."
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={onKey}
                disabled={busy}
              />
              <button
                className="composer-submit-btn"
                onClick={() => void submit()}
                disabled={busy || !input.trim()}
              >
                {busy ? "Executing…" : "Execute Plan"}
              </button>
            </div>
          </div>
        </section>

        {/* Sidebar: Findings & Sandbox Controls */}
        <aside className="workbench-sidebar">
          {/* Target Scoping Status */}
          <div className="sidebar-widget">
            <div className="widget-head">
              <span>🎯</span> Active Target Scope
            </div>
            <div className="widget-body">
              <div className="scope-status-box">
                <div className="scope-indicator-row">
                  <span className="scope-dot" />
                  <span className="scope-mode">Sandbox Mode:</span>
                  <span className="scope-tag mono">
                    {config?.sandbox_mode || "restrict"}
                  </span>
                </div>
                <div className="scope-hint">
                  {dryrun
                    ? "Dry-run mode is active: commands will be planned without sending network traffic."
                    : `Live mode is active: commands execute in WSL (${config?.wsl_distro || "Ubuntu"}) against whitelisted tools only.`}
                </div>
              </div>
            </div>
          </div>

          {/* Live Discovered Findings */}
          <div className="sidebar-widget">
            <div className="widget-head">
              <span>🔍</span> Discovered Ports &amp; Services ({collectedPorts.length})
            </div>
            <div className="widget-body">
              {collectedPorts.length === 0 ? (
                <div className="empty-findings muted">
                  No open ports recorded yet. Run an Nmap scan against your target to populate live service telemetry.
                </div>
              ) : (
                <div className="ports-list mono">
                  {collectedPorts.map((p, i) => (
                    <div key={i} className="port-badge-item">
                      <span className="port-dot" />
                      <span>{p}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Installed WSL Security Tools */}
          <div className="sidebar-widget">
            <div className="widget-head">
              <span>🛠️</span> WSL Tool Sandbox Registry ({tools.length})
            </div>
            <div className="widget-body">
              <ul className="tool-registry-list">
                {tools.map((t) => (
                  <li key={t.name} className="tool-registry-item">
                    <div className="tool-name-col">
                      <span className="tool-reg-name mono">{t.name}</span>
                      <span className="tool-reg-desc">{t.description}</span>
                    </div>
                    <span
                      className={`tool-perm-badge ${
                        t.allowed ? "perm-allowed" : "perm-blocked"
                      }`}
                    >
                      {t.allowed ? "APPROVED" : "BLOCKED"}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </aside>
      </main>

      {toast && <div className={`app-toast ${toast.kind}`}>{toast.text}</div>}
    </div>
  );
}
