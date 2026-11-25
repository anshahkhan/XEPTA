"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import "./page.css";
import { api } from "@/lib/api";
import type {
  AIDecisionEntry,
  AppConfig,
  Health,
  Plan,
  StreamEvent,
  Toast,
  ToolCall,
  ToolDef,
} from "@/lib/types";

/* ------------------------------------------------------------------------ */
/* Crisp Inline SVG Icons (Zero Emojis)                                     */
/* ------------------------------------------------------------------------ */

const IconShield = ({ size = 16 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
  </svg>
);

const IconUser = ({ size = 16 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
    <circle cx="12" cy="7" r="4" />
  </svg>
);

const IconBrain = ({ size = 15 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M9.5 2A2.5 2.5 0 0 1 12 4.5v15a2.5 2.5 0 0 1-4.96.44 2.5 2.5 0 0 1-2.96-3.08 3 3 0 0 1-.34-5.58 2.5 2.5 0 0 1 1.32-4.24 2.5 2.5 0 0 1 4.44-2.54z" />
    <path d="M14.5 2A2.5 2.5 0 0 0 12 4.5v15a2.5 2.5 0 0 0 4.96.44 2.5 2.5 0 0 0 2.96-3.08 3 3 0 0 0 .34-5.58 2.5 2.5 0 0 0-1.32-4.24 2.5 2.5 0 0 0-4.44-2.54z" />
  </svg>
);

const IconTerminal = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <polyline points="4 17 10 11 4 5" />
    <line x1="12" y1="19" x2="20" y2="19" />
  </svg>
);

const IconTarget = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" />
    <circle cx="12" cy="12" r="6" />
    <circle cx="12" cy="12" r="2" />
  </svg>
);

const IconRefresh = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <polyline points="23 4 23 10 17 10" />
    <polyline points="1 20 1 14 7 14" />
    <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
  </svg>
);

const IconCopy = ({ size = 13 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
    <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
  </svg>
);

const IconCheck = ({ size = 13 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round">
    <polyline points="20 6 9 17 4 12" />
  </svg>
);

const IconAlert = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
    <line x1="12" y1="9" x2="12" y2="13" />
    <line x1="12" y1="17" x2="12.01" y2="17" />
  </svg>
);

const IconClock = ({ size = 12 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" />
    <polyline points="12 6 12 12 16 14" />
  </svg>
);

const IconWrench = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" />
  </svg>
);

const IconDownload = ({ size = 13 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
    <polyline points="7 10 12 15 17 10" />
    <line x1="12" y1="15" x2="12" y2="3" />
  </svg>
);

const IconCompass = ({ size = 14 }: { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" />
    <polygon points="16.24 7.76 14.12 14.12 7.76 16.24 9.88 9.88 16.24 7.76" />
  </svg>
);

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

function statusColor(status: string): string {
  switch (status.toLowerCase()) {
    case "ok":
      return "var(--green)";
    case "running":
    case "dryrun":
      return "var(--accent-2)";
    case "denied":
    case "failed":
      return "var(--red)";
    case "skipped":
      return "var(--yellow)";
    default:
      return "var(--yellow)";
  }
}

function statusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "ok":
      return "SUCCESS";
    case "running":
      return "RUNNING";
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
  timeoutBudget,
}: {
  stdout: string;
  stderr?: string;
  command?: string;
  exitCode: number | null;
  duration?: number | null;
  timeoutBudget?: number | null;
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
            <span className="time-badge mono">
              <IconClock size={11} />
              <span>
                {duration}s
                {timeoutBudget ? ` / ${timeoutBudget}s budget` : ""}
              </span>
            </span>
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
            {copied ? (
              <>
                <IconCheck size={11} />
                <span>Copied</span>
              </>
            ) : (
              <>
                <IconCopy size={11} />
                <span>Copy</span>
              </>
            )}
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
                  line.includes("open") ||
                  line.includes("NOERROR") ||
                  line.includes("[PASS")
                    ? "line-highlight"
                    : line.includes("error") ||
                      line.includes("failed") ||
                      line.includes("[stderr]")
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
  const [cmdCopied, setCmdCopied] = useState(false);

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
    <div
      className={`tool-card ${step.status} ${
        step.recovery_of ? "is-recovery-step" : ""
      }`}
    >
      {/* Header bar */}
      <div className="tool-card-head" onClick={() => setExpanded((v) => !v)}>
        <div className="tool-card-left">
          <span className="step-badge mono">
            {stepIndex + 1}/{totalSteps}
          </span>
          <span className="status-indicator" style={{ background: color }} />
          <span className="tool-badge mono">{step.tool}</span>
          <span className="tool-target mono">{step.target}</span>
          {step.args.length > 0 && (
            <span className="tool-args mono">{step.args.join(" ")}</span>
          )}
          {step.recovery_of && (
            <span className="recovery-pill mono">
              <IconRefresh size={11} />
              <span>RECOVERED FROM {step.recovery_of}</span>
            </span>
          )}
        </div>

        <div className="tool-card-right">
          {step.duration_s !== undefined && step.duration_s !== null && (
            <span className="duration-pill mono">
              {step.duration_s}s
              {step.timeout_s ? ` / ${step.timeout_s}s` : ""}
            </span>
          )}
          <span
            className="status-pill"
            style={{ color, borderColor: color }}
          >
            {statusLabel(step.status)}
          </span>
          <button
            className="expand-chevron"
            aria-label={expanded ? "Collapse step" : "Expand step"}
          >
            {expanded ? "▾" : "▸"}
          </button>
        </div>
      </div>

      {/* Recovery rationale banner */}
      {step.recovery_reason && (
        <div className="tool-card-recovery">
          <IconRefresh size={13} />
          <span>{step.recovery_reason}</span>
        </div>
      )}

      {/* Summary highlight */}
      {step.summary && (
        <div className="tool-card-summary">
          <span className="summary-icon">
            <IconTarget size={13} />
          </span>
          <span>{step.summary}</span>
        </div>
      )}

      {/* Running status bar when still executing */}
      {step.status === "running" && (
        <div className="tool-card-running">
          <span className="pulse-dot" />
          <span className="mono">
            Executing `{step.tool}` against `{step.target}`
            {step.timeout_s ? ` (timeout budget ${step.timeout_s}s)` : ""}...
          </span>
        </div>
      )}

      {/* Show compact command/stderr preview ONLY when terminal output view is hidden/empty */}
      {!(expanded && hasOutput) && step.stderr && (
        <div className="tool-card-stderr">
          <span className="stderr-icon">
            <IconAlert size={13} />
          </span>
          <span className="mono">{step.stderr}</span>
        </div>
      )}

      {!(expanded && hasOutput) && (
        <div className="cmd-preview-bar">
          <span className="cmd-prompt mono">$</span>
          <code className="cmd-text mono">{fullCommand}</code>
          <button
            className="cmd-copy-icon"
            onClick={(e) => {
              e.stopPropagation();
              navigator.clipboard.writeText(fullCommand);
              setCmdCopied(true);
              setTimeout(() => setCmdCopied(false), 1500);
            }}
            title="Copy exact command"
          >
            {cmdCopied ? <IconCheck size={12} /> : <IconCopy size={12} />}
          </button>
        </div>
      )}

      {/* Clean Single Terminal Output (includes command, duration, exit code, stdout & stderr) */}
      {expanded && hasOutput && (
        <div className="tool-card-output">
          <TerminalOutputView
            stdout={step.stdout}
            stderr={step.stderr}
            command={fullCommand}
            exitCode={step.exit_code}
            duration={step.duration_s}
            timeoutBudget={step.timeout_s}
          />
        </div>
      )}

      {!expanded && hasOutput && (
        <button
          className="toggle-output-btn"
          onClick={() => setExpanded(true)}
        >
          Inspect full output ({(step.stdout || step.stderr).split("\n").length} lines) ▾
        </button>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------------ */
/* Component: Explainable AI & Model Thinking Panel                         */
/* ------------------------------------------------------------------------ */

function TurnDecisionHeader({
  dec,
}: {
  dec: AIDecisionEntry;
}) {
  const [showRaw, setShowRaw] = useState(Boolean(dec.raw_reasoning));
  return (
    <div className={`turn-decision-box ${dec.recovery ? "has-recovery" : ""}`}>
      <div className="turn-decision-top">
        <span className="node-index mono">
          TURN {String(dec.iteration).padStart(2, "0")}
        </span>
        <span className="turn-select-label">AI SELECTED</span>
        {dec.tool && <span className="rationale-tool mono">{dec.tool}</span>}
        {dec.args && dec.args.length > 0 && (
          <span className="decision-args mono">{dec.args.join(" ")}</span>
        )}
        {dec.timeout_s ? (
          <span className="rationale-timeout mono">{dec.timeout_s}s budget</span>
        ) : null}
        {dec.recovery?.strategy && (
          <span className="recovery-pill mono">
            <IconRefresh size={10} />
            <span>ERROR HANDLING: {dec.recovery.strategy.toUpperCase()}</span>
          </span>
        )}
      </div>

      <div className="turn-decision-thought">
        <span className="why-tag">Reasoning:</span> {dec.thought}
      </div>

      {dec.raw_reasoning && (
        <div className="turn-raw-wrap">
          <button
            className="turn-raw-toggle mono"
            onClick={() => setShowRaw((v) => !v)}
          >
            <IconBrain size={11} />
            <span>Model Internal Thinking {showRaw ? "▾" : "▸"}</span>
          </button>
          {showRaw && (
            <div className="turn-raw-box mono">{dec.raw_reasoning}</div>
          )}
        </div>
      )}
    </div>
  );
}

function XaiPanel({ plan, isLive }: { plan: Plan; isLive?: boolean }) {
  const xai = plan.xai;
  const conf = xai ? Math.round(xai.confidence * 100) : null;
  const [showExcluded, setShowExcluded] = useState(false);

  return (
    <div className="xai-container">
      {/* Top Banner */}
      <div className="xai-header">
        <div className="xai-title">
          <span className="xai-sparkle">
            <IconBrain size={15} />
          </span>
          <span>EXPLAINABLE AI &amp; LIVE ORCHESTRATION</span>
          {isLive && (
            <span className="thinking-pill animate-pulse">LIVE STEP-BY-STEP</span>
          )}
        </div>
        {typeof conf === "number" && (
          <div className="confidence-chip">
            <span className="conf-label">Confidence</span>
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
            <span className="alert-badge">POLICY GATE</span>
            <span>
              Request flagged for human review or out-of-scope enforcement. Only
              authorized defensive assessment steps are executed.
            </span>
          </div>
        )}

        {/* Model Intent & Objective */}
        <div className="xai-section">
          <div className="section-label">
            <span className="label-with-icon">
              <IconCompass size={13} />
              <span>Model Interpretation &amp; Objective</span>
            </span>
          </div>
          <div className="section-body intent-box">
            {xai?.interpretation || plan.intent}
          </div>
        </div>

        {/* Executive Findings Summary */}
        {xai?.findings_summary && (
          <div className="xai-section">
            <div className="section-label">
              <span className="label-with-icon">
                <IconTarget size={13} />
                <span>Assessment Synthesis</span>
              </span>
            </div>
            <div className="section-body synthesis-box">
              {xai.findings_summary}
            </div>
          </div>
        )}

        {/* Tools Evaluated & Excluded */}
        {xai?.excluded_tools && xai.excluded_tools.length > 0 && (
          <div className="xai-section">
            <div
              className="section-label clickable"
              onClick={() => setShowExcluded((v) => !v)}
            >
              <span className="label-with-icon">
                <IconCompass size={13} />
                <span>
                  Tools Omitted by Tester Judgment ({xai.excluded_tools.length})
                </span>
              </span>
              <span className="label-arrow">{showExcluded ? "▾" : "▸"}</span>
            </div>
            {showExcluded && (
              <div className="excluded-tools-grid">
                {xai.excluded_tools.map((ex, i) => (
                  <div key={i} className="excluded-tool-chip">
                    <span className="excluded-tool-name mono">{ex.tool}</span>
                    <span className="excluded-tool-reason">{ex.reason}</span>
                  </div>
                ))}
              </div>
            )}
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
  isWelcome,
  isLive,
  onExportReport,
}: {
  role: string;
  content: string;
  plan?: Plan | null;
  isWelcome?: boolean;
  isLive?: boolean;
  onExportReport?: (plan: Plan) => void;
}) {
  const isUser = role === "user";
  const [allExpanded, setAllExpanded] = useState<boolean | null>(true);

  const okCount = plan ? plan.steps.filter((s) => s.status === "ok").length : 0;
  const recCount = plan
    ? plan.steps.filter((s) => Boolean(s.recovery_of)).length
    : 0;
  const decisions = plan?.xai?.decisions || [];

  return (
    <div className={`message-row ${isUser ? "user" : "assistant"}`}>
      <div className="message-avatar">
        {isUser ? <IconUser size={16} /> : <IconShield size={16} />}
      </div>

      <div className="message-container">
        <div className="message-header-bar">
          <span className="message-sender-name">
            {isUser ? "Security Operator" : "XEPTA Assessment Agent"}
          </span>
          <span className="message-role-tag">
            {isUser ? "OPERATOR" : "ORCHESTRATOR"}
          </span>
        </div>

        <div className="message-bubble">
          {!plan && (
            <>
              <div className="message-text">{content}</div>
              {isWelcome && (
                <div className="welcome-grid">
                  <div className="welcome-card">
                    <div className="welcome-card-title">
                      <IconTerminal size={13} />
                      <span>Open WSL Sandbox</span>
                    </div>
                    <p>
                      Executes 13 built-in CLI tools plus open{" "}
                      <code>wsl_run</code>, <code>wsl_exec</code> &amp;{" "}
                      <code>wsl_install</code> inside WSL Ubuntu.
                    </p>
                  </div>
                  <div className="welcome-card">
                    <div className="welcome-card-title">
                      <IconBrain size={13} />
                      <span>MCP Threat Intelligence</span>
                    </div>
                    <p>
                      Correlates NVD CVEs, CISA KEV advisories, crt.sh CT logs,
                      RDAP ownership, and security headers.
                    </p>
                  </div>
                  <div className="welcome-card">
                    <div className="welcome-card-title">
                      <IconRefresh size={13} />
                      <span>Proactive Error Recovery</span>
                    </div>
                    <p>
                      Automatically retries with adjusted flags, swaps schemes,
                      or pivots to alternate tools on failure.
                    </p>
                  </div>
                </div>
              )}
            </>
          )}

          {/* Unified Live Turn-by-Turn AI Thinking & Tool Execution */}
          {plan && (
            <div className="plan-pipeline-wrapper">
              {plan.xai && <XaiPanel plan={plan} isLive={isLive} />}

              <div className="pipeline-header">
                <div className="pipeline-title">
                  <span className="pipeline-icon">
                    <IconTerminal size={14} />
                  </span>
                  <span>LIVE TURN-BY-TURN THINKING &amp; EXECUTION</span>
                </div>
                <div className="pipeline-actions">
                  <span className="pipeline-stats mono">
                    {okCount}/{plan.steps.length} PASSED
                    {recCount > 0 ? ` · ${recCount} RECOVERED` : ""}
                  </span>
                  {onExportReport && plan.steps.length > 0 && (
                    <button
                      className="copy-btn"
                      onClick={() => onExportReport(plan)}
                      title="Export findings summary to Markdown report via MCP"
                    >
                      <IconDownload size={11} />
                      <span>Export MD</span>
                    </button>
                  )}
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

              <div className="pipeline-steps">
                {decisions.length > 0
                  ? decisions.map((dec, dIdx) => {
                      const stepIdx =
                        typeof dec.step_index === "number" ? dec.step_index : dIdx;
                      const step = plan.steps[stepIdx];
                      return (
                        <div key={dIdx} className="turn-cluster">
                          <TurnDecisionHeader dec={dec} />
                          {step && (
                            <ToolResultCard
                              step={step}
                              stepIndex={stepIdx}
                              totalSteps={plan.steps.length}
                              forceExpanded={allExpanded}
                            />
                          )}
                        </div>
                      );
                    })
                  : plan.steps.map((step, idx) => (
                      <ToolResultCard
                        key={idx}
                        step={step}
                        stepIndex={idx}
                        totalSteps={plan.steps.length}
                        forceExpanded={allExpanded}
                      />
                    ))}
              </div>

              {isLive && (
                <div className="live-next-step-bar">
                  <span className="pulse-dot" />
                  <span className="mono">
                    {plan.steps.some((s) => s.status === "running")
                      ? "Executing tool in WSL/MCP & streaming output back to AI..."
                      : "AI inspecting output & deciding next tool..."}
                  </span>
                </div>
              )}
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
        <div className="brand-shield">
          <IconShield size={19} />
        </div>
        <div>
          <div className="brand-title">
            <span>XEPTA</span>
            <span className="brand-version">WORKBENCH v1.0</span>
          </div>
          <div className="brand-subtitle">
            Explainable Security Assessment &amp; Adaptive WSL/MCP Orchestrator
          </div>
        </div>
      </div>

      <div className="header-telemetry">
        {/* Backend Health */}
        <div className="telemetry-chip">
          <span
            className="telemetry-dot"
            style={{ background: health ? "var(--green)" : "var(--red)" }}
          />
          <span className="telemetry-label">API</span>
          <span className="telemetry-value mono">
            {health ? `${health.status} (:8737)` : "offline"}
          </span>
        </div>

        {/* WSL Sandbox */}
        <div className="telemetry-chip">
          <span
            className="telemetry-dot"
            style={{ background: health ? "var(--green)" : "var(--yellow)" }}
          />
          <span className="telemetry-label">Sandbox</span>
          <span className="telemetry-value mono">
            WSL {config?.wsl_distro || health?.wsl_distro || "Ubuntu"}
          </span>
        </div>

        {/* AI Model */}
        <div className="telemetry-chip">
          <span className="telemetry-label">Model</span>
          <span className="telemetry-value model-badge mono">
            {config?.model || "deepseek/deepseek-v4-flash"}
          </span>
        </div>

        {/* Mode Switch Button */}
        <button
          className={`execution-mode-btn ${dryrun ? "dryrun" : "live"}`}
          onClick={() => onToggleDryrun(!dryrun)}
          title="Toggle between Live WSL Execution and Dry-Run Simulation"
        >
          <span
            className="telemetry-dot"
            style={{
              background: dryrun ? "var(--accent-2)" : "var(--green)",
            }}
          />
          <span>{dryrun ? "DRY-RUN MODE" : "LIVE SANDBOX"}</span>
        </button>
      </div>
    </header>
  );
}

/* ------------------------------------------------------------------------ */
/* Main Application Page                                                    */
/* ------------------------------------------------------------------------ */

interface ChatItem {
  id?: string;
  role: string;
  content: string;
  plan?: Plan | null;
  isLive?: boolean;
}

const QUICK_ACTIONS = [
  "Find open services and scan for CVEs with nuclei on scanme.nmap.org",
  "Inspect HTTP stack, headers, and misconfigurations on example.com",
  "Discover subdomains and evaluate TLS/DNS security on example.com",
  "Identify CVEs and CISA KEV advisories for Apache 2.4.7",
];

export default function Home() {
  const [health, setHealth] = useState<Health | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [dryrun, setDryrun] = useState(false);
  const [messages, setMessages] = useState<ChatItem[]>([
    {
      role: "assistant",
      content:
        "Connected to WSL Ubuntu sandbox and MCP intelligence tools. Enter any target or security goal — XEPTA thinks turn-by-turn, runs one tool at a time, inspects real outputs and errors live, and decides the next best step autonomously.",
    },
  ]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<Toast | null>(null);
  const [toolFilter, setToolFilter] = useState<"all" | "wsl" | "mcp" | "sandbox">("all");
  const [toolSearch, setToolSearch] = useState("");
  const bottomRef = useRef<HTMLDivElement>(null);

  const showToast = useCallback((t: Toast) => {
    setToast(t);
    window.setTimeout(() => setToast(null), 5000);
  }, []);

  const refreshTelemetry = useCallback(async () => {
    const [h, c, t] = await Promise.all([
      api.health(),
      api.config(),
      api.tools(),
    ]);
    setHealth(h);
    setConfig(c);
    setTools(t);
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
    const liveId = `live-${Date.now()}`;
    const emptyLivePlan: Plan = {
      id: liveId,
      intent: msg,
      steps: [],
      xai: {
        request: msg,
        interpretation: msg,
        reasoning: [],
        thinking: [],
        alternatives: [],
        confidence: 0.7,
        risk_notes: "",
        human_review_required: false,
        raw_reasoning: "",
        excluded_tools: [],
        recoveries: [],
        decisions: [],
      },
    };
    setMessages((m) => [
      ...m,
      { role: "user", content: msg },
      { id: liveId, role: "assistant", content: "", plan: emptyLivePlan, isLive: true },
    ]);
    setBusy(true);

    const updateLivePlan = (mutator: (prev: Plan) => Plan, done = false, replyText = "") => {
      setMessages((prevMsgs) =>
        prevMsgs.map((item) => {
          if (item.id !== liveId || !item.plan) return item;
          return {
            ...item,
            content: replyText || item.content,
            isLive: !done,
            plan: mutator(item.plan),
          };
        })
      );
    };

    try {
      const res = await api.chatStream(msg, dryrun, (ev: StreamEvent) => {
        if (ev.type === "ai_decision") {
          updateLivePlan((prev) => {
            const xai = prev.xai!;
            const nextDecisions = [...(xai.decisions || [])];
            if (ev.action === "run_tool" && ev.next_step) {
              nextDecisions.push({
                iteration: ev.iteration,
                step_index: ev.step_index ?? nextDecisions.length,
                action: ev.action,
                tool: ev.next_step.tool,
                target: ev.next_step.target,
                args: ev.next_step.args,
                timeout_s: ev.next_step.timeout_s,
                thought: ev.thought,
                raw_reasoning: ev.raw_reasoning,
                recovery: ev.recovery || null,
              });
            }
            const nextThinking = ev.thought
              ? [
                  ...(xai.thinking || []),
                  `Turn ${ev.iteration}${ev.next_step?.tool ? ` (${ev.next_step.tool})` : ""}: ${ev.thought}`,
                ]
              : xai.thinking || [];
            const nextRaw = ev.raw_reasoning
              ? [xai.raw_reasoning, `[Turn ${ev.iteration}] ${ev.raw_reasoning}`]
                  .filter(Boolean)
                  .join("\n\n")
              : xai.raw_reasoning;
            return {
              ...prev,
              intent: ev.intent || prev.intent,
              xai: {
                ...xai,
                interpretation: ev.intent || xai.interpretation,
                confidence: ev.confidence ?? xai.confidence,
                excluded_tools: ev.excluded_tools || xai.excluded_tools,
                thinking: nextThinking,
                raw_reasoning: nextRaw,
                decisions: nextDecisions,
                findings_summary: ev.final_synthesis || xai.findings_summary,
                human_review_required:
                  ev.action === "refuse" ? true : xai.human_review_required,
              },
            };
          });
        } else if (ev.type === "step_started") {
          updateLivePlan((prev) => {
            const steps = [...prev.steps];
            steps[ev.step_index] = ev.step;
            return { ...prev, steps };
          });
        } else if (ev.type === "step_completed") {
          updateLivePlan((prev) => {
            const steps = [...prev.steps];
            steps[ev.step_index] = ev.step;
            return { ...prev, steps };
          });
        } else if (ev.type === "finished") {
          updateLivePlan(() => ev.plan, true, ev.reply);
        } else if (ev.type === "error") {
          throw new Error(ev.error);
        }
      });
      if (res) {
        updateLivePlan(() => res.plan, true, res.reply);
      } else {
        updateLivePlan((p) => p, true);
      }
      // Refresh registry in case wsl_install added tools
      void refreshTelemetry().catch(() => {});
    } catch (e) {
      setMessages((m) =>
        m.map((item) =>
          item.id === liveId
            ? { role: "assistant", content: `Execution Error: ${String(e)}` }
            : item
        )
      );
    } finally {
      setBusy(false);
    }
  };

  const handleExportReport = async (plan: Plan) => {
    const targetName = plan.steps[0]?.target || "assessment";
    const summaryText = [
      `Intent: ${plan.intent}`,
      plan.xai?.findings_summary ? `Synthesis: ${plan.xai.findings_summary}` : "",
      "Steps:",
      ...plan.steps.map(
        (s) => `- [${s.status}] ${s.command || s.tool} -> ${s.summary}`
      ),
    ]
      .filter(Boolean)
      .join("\n");
    try {
      const res = await api.run(
        "export_assessment_report",
        targetName,
        ["--format=md", `--notes=${summaryText}`],
        false
      );
      showToast({
        kind: "ok",
        text: res.call.summary || "Assessment report exported to backend/data/reports.",
      });
    } catch (e) {
      showToast({
        kind: "error",
        text: `Report export failed: ${String(e)}`,
      });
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
      if ((s.tool === "nmap" || s.tool === "wsl_run") && s.stdout) {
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

  const filteredTools = useMemo(() => {
    const q = toolSearch.trim().toLowerCase();
    return tools.filter((t) => {
      const src = (t.source || "wsl").toLowerCase();
      if (toolFilter === "wsl" && src !== "wsl") return false;
      if (toolFilter === "mcp" && src !== "mcp") return false;
      if (toolFilter === "sandbox" && src !== "wsl-sandbox") return false;
      if (!q) return true;
      return (
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q)
      );
    });
  }, [tools, toolFilter, toolSearch]);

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
                key={m.id || i}
                role={m.role}
                content={m.content}
                plan={m.plan}
                isWelcome={i === 0 && !m.plan}
                isLive={m.isLive}
                onExportReport={handleExportReport}
              />
            ))}

            {busy && !messages.some((m) => m.isLive) && (
              <div className="message-row assistant">
                <div className="message-avatar">
                  <IconShield size={16} />
                </div>
                <div className="message-container">
                  <div className="message-header-bar">
                    <span className="message-sender-name">
                      XEPTA Assessment Agent
                    </span>
                    <span className="thinking-pill animate-pulse">
                      PLANNING &amp; EXECUTING ADAPTIVE WORKFLOW
                    </span>
                  </div>
                  <div className="message-bubble thinking-bubble">
                    <div className="thinking-indicator">
                      <span className="pulse-dot" />
                      <span className="pulse-dot" />
                      <span className="pulse-dot" />
                      <span className="mono text-xs">
                        {dryrun
                          ? "Simulating selective tool plan & XAI rationale..."
                          : `Executing tools in WSL (${
                              config?.wsl_distro || "Ubuntu"
                            }) & MCP with proactive error recovery...`}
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
            <span className="quick-label">Scenarios</span>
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
              <span className="composer-icon mono">›</span>
              <input
                className="composer-field mono"
                value={input}
                placeholder="Describe an authorized assessment objective (e.g., 'run full recon + CVE check on scanme.nmap.org')..."
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={onKey}
                disabled={busy}
              />
              <button
                className="composer-submit-btn"
                onClick={() => void submit()}
                disabled={busy || !input.trim()}
              >
                {busy ? "Executing…" : "Run Assessment"}
              </button>
            </div>
          </div>
        </section>

        {/* Sidebar: Policy, Ports & Tool Registry */}
        <aside className="workbench-sidebar">
          {/* Target Scoping Status */}
          <div className="sidebar-widget">
            <div className="widget-head">
              <IconTarget size={13} />
              <span>Sandbox &amp; Recovery Policy</span>
            </div>
            <div className="widget-body">
              <div className="scope-status-box">
                <div className="scope-indicator-row">
                  <span className="scope-dot" />
                  <span className="scope-mode">Policy:</span>
                  <span className="scope-tag mono">
                    {config?.sandbox_mode || "restrict"}
                  </span>
                </div>
                <div className="scope-hint">
                  {dryrun
                    ? "Dry-run mode active: commands are planned without sending network probes."
                    : `Live mode active in WSL (${
                        config?.wsl_distro || "Ubuntu"
                      }) + MCP with adaptive timeouts and automatic error recovery.`}
                </div>
              </div>
            </div>
          </div>

          {/* Live Discovered Findings */}
          <div className="sidebar-widget">
            <div className="widget-head">
              <IconTerminal size={13} />
              <span>Discovered Ports ({collectedPorts.length})</span>
            </div>
            <div className="widget-body">
              {collectedPorts.length === 0 ? (
                <div className="empty-findings">
                  No open ports discovered yet. Run a port scan to populate live
                  service telemetry.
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

          {/* Installed WSL & MCP Security Tools */}
          <div className="sidebar-widget registry-widget">
            <div className="widget-head">
              <IconWrench size={13} />
              <span>Tool Registry ({tools.length})</span>
            </div>
            <div className="widget-body">
              <div className="registry-controls">
                <input
                  className="registry-search mono"
                  placeholder="Filter tools..."
                  value={toolSearch}
                  onChange={(e) => setToolSearch(e.target.value)}
                />
                <div className="registry-tabs">
                  {(["all", "wsl", "mcp", "sandbox"] as const).map((tab) => (
                    <button
                      key={tab}
                      className={`reg-tab mono ${
                        toolFilter === tab ? "active" : ""
                      }`}
                      onClick={() => setToolFilter(tab)}
                    >
                      {tab.toUpperCase()}
                    </button>
                  ))}
                </div>
              </div>
              <ul className="tool-registry-list">
                {filteredTools.map((t) => {
                  const src = (t.source || "wsl").toLowerCase();
                  return (
                    <li key={t.name} className="tool-registry-item">
                      <div className="tool-name-col">
                        <div className="tool-name-row">
                          <span className="tool-reg-name mono">{t.name}</span>
                          <span
                            className={`tool-src-badge mono ${
                              src === "mcp"
                                ? "src-mcp"
                                : src === "wsl-sandbox"
                                ? "src-sandbox"
                                : "src-wsl"
                            }`}
                          >
                            {src === "wsl-sandbox"
                              ? "SANDBOX"
                              : src.toUpperCase()}
                          </span>
                        </div>
                        <span className="tool-reg-desc">{t.description}</span>
                      </div>
                      <span
                        className={`tool-perm-badge ${
                          t.allowed ? "perm-allowed" : "perm-blocked"
                        }`}
                      >
                        {t.allowed ? "ACTIVE" : "BLOCKED"}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </div>
          </div>
        </aside>
      </main>

      {toast && <div className={`app-toast ${toast.kind}`}>{toast.text}</div>}
    </div>
  );
}
