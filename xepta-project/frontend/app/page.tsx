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

function statusColor(status: string): string {
  switch (status) {
    case "ok":
      return "var(--green)";
    case "dryrun":
      return "var(--accent-2)";
    case "denied":
    case "failed":
      return "var(--red)";
    default:
      return "var(--yellow)";
  }
}

function statusLabel(status: string): string {
  const map: Record<string, string> = {
    ok: "OK",
    dryrun: "DRYRUN",
    denied: "DENIED",
    failed: "FAILED",
    pending: "PENDING",
    running: "RUNNING",
  };
  return map[status] || status.toUpperCase();
}

function ToolResult({ step }: { step: ToolCall }) {
  const [open, setOpen] = useState(false);
  const color = statusColor(step.status);
  return (
    <div className="tool-result">
      <div className="tool-row" onClick={() => setOpen((v) => !v)}>
        <span className="status-dot" style={{ background: color }} />
        <code className="tool-name">{step.tool}</code>
        <span className="target">{step.target}</span>
        {step.args?.length > 0 && (
          <span className="args mono">{step.args.join(" ")}</span>
        )}
        <span className="status-pill" style={{ color }}>
          {statusLabel(step.status)}
        </span>
      </div>
      {step.summary && <div className="summary">{step.summary}</div>}
      {step.stderr && (
        <div className="stderr mono">
          <b>stderr:</b> {step.stderr}
        </div>
      )}
      {step.stdout && (
        <>
          <button className="toggle" onClick={() => setOpen((v) => !v)}>
            {open ? "Hide raw output" : "Show raw output"}
          </button>
          {open && <pre className="raw mono">{step.stdout}</pre>}
        </>
      )}
    </div>
  );
}

function XaiPanel({ plan }: { plan: Plan }) {
  const xai = plan.xai;
  const conf = xai ? Math.round(xai.confidence * 100) : null;
  return (
    <div className="xai-panel">
      <div className="panel-head">
        <span>◈</span> Explainable AI — Why these steps
      </div>
      <div className="panel-body">
        {xai?.human_review_required && (
          <div className="warn-banner">
            ⚠ This request may need explicit authorization. Confirm you have
            permission to test the target before running.
          </div>
        )}
        <div className="xai-row">
          <span className="xai-label">Interpretation</span>
          <span>{xai?.interpretation || plan.intent}</span>
        </div>
        {typeof conf === "number" && (
          <div className="xai-row">
            <span className="xai-label">Confidence</span>
            <div className="conf-bar">
              <div className="conf-fill" style={{ width: `${conf}%` }} />
            </div>
            <span className="conf-num">{conf}%</span>
          </div>
        )}
        {(xai?.reasoning?.length ?? 0) > 0 && (
          <div className="xai-row block">
            <span className="xai-label">Reasoning</span>
            <ul>
              {xai?.reasoning?.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        )}
        {(xai?.steps_reason?.length ?? 0) > 0 && (
          <div className="xai-row block">
            <span className="xai-label">Step rationale</span>
            <ul className="step-reason">
              {xai?.steps_reason?.map((s, i) => (
                <li key={i}>
                  <code>{s.tool}</code> → {s.what_it_does}.
                  <span className={s.allowed ? "allow-ok" : "allow-no"}>
                    {s.allow_note}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {(xai?.alternatives?.length ?? 0) > 0 && (
          <div className="xai-row block">
            <span className="xai-label">Alternatives</span>
            <ul>
              {xai?.alternatives?.map((a, i) => (
                <li key={i}>{a}</li>
              ))}
            </ul>
          </div>
        )}
        {xai?.risk_notes && (
          <div className="xai-row block">
            <span className="xai-label">Risk notes</span>
            <span className="risk-note">{xai.risk_notes}</span>
          </div>
        )}
      </div>
    </div>
  );
}

function MessageView({
  role,
  content,
  plan,
}: {
  role: string;
  content: string;
  plan?: Plan | null;
}) {
  return (
    <div className={`msg ${role}`}>
      <div className="avatar">{role === "user" ? "🧑" : "🤖"}</div>
      <div className="bubble">
        <pre className="msg-text">{content}</pre>
        {plan && (
          <>
            <div className="plan-box">
              <div className="plan-head">
                <span>PLAN</span> {plan.intent}
              </div>
              {plan.steps.map((s, i) => (
                <ToolResult key={i} step={s} />
              ))}
            </div>
            {plan.xai && <XaiPanel plan={plan} />}
          </>
        )}
      </div>
    </div>
  );
}

function Header({
  health,
  config,
}: {
  health: Health | null;
  config: AppConfig | null;
}) {
  return (
    <header className="header">
      <div className="brand">
        <span className="logo">◈</span>
        <div>
          <h1>XEPTA</h1>
          <p>XAI Exploit Planner &amp; Target Assistant · OrbitX</p>
        </div>
      </div>
      <div className="status-chips">
        <span className="chip">
          backend:{" "}
          {health ? (
            <b style={{ color: "var(--green)" }}>{health.status}</b>
          ) : (
            <b style={{ color: "var(--red)" }}>offline</b>
          )}
        </span>
        <span className="chip">tools: {health?.tools ?? "—"}</span>
        <span className="chip">
          sandbox: <code>{config?.sandbox_mode ?? "…"}</code>
        </span>
        <span className="chip">
          ai:{" "}
          {config?.api_key_configured ? (
            <b style={{ color: "var(--green)" }}>on</b>
          ) : (
            <b style={{ color: "var(--yellow)" }}>demo</b>
          )}
        </span>
      </div>
    </header>
  );
}

interface ChatItem {
  role: string;
  content: string;
  plan?: Plan | null;
}

const SUGGESTIONS = [
  "Scan api.examplebank.com for open ports with nmap",
  "Run whois and dig on example.org",
  "Check reachability and web headers for scanner.local",
  "Nuclei vuln template scan for dev.example.com",
];

export default function Home() {
  const [health, setHealth] = useState<Health | null>(null);
  const [config, setConfig] = useState<AppConfig | null>(null);
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [messages, setMessages] = useState<ChatItem[]>([
    {
      role: "assistant",
      content:
        "Hi — I'm XEPTA. Describe an authorized recon / vulnerability-assessment task against a target and I'll plan the steps with explanations, then execute them through the local sandbox.",
    },
  ]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [dryrun, setDryrun] = useState(true);
  const [toast, setToast] = useState<Toast | null>(null);
  const bottomRef = useRef<HTMLDivElement>(null);

  const showToast = useCallback((t: Toast) => {
    setToast(t);
    window.setTimeout(() => setToast(null), 5000);
  }, []);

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
            text: `Cannot reach XEPTA backend. Start it with: python backend/main.py --mock  (${String(e)})`,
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
        { role: "assistant", content: `Error: ${String(e)}` },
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

  return (
    <div className="page">
      <Header health={health} config={config} />

      <main className="main">
        <div className="chat">
          <div className="thread">
            {messages.map((m, i) => (
              <MessageView
                key={i}
                role={m.role}
                content={m.content}
                plan={m.plan}
              />
            ))}
            {busy && (
              <div className="msg assistant">
                <div className="avatar">🤖</div>
                <div className="bubble typing">
                  <span />
                  <span />
                  <span />
                </div>
              </div>
            )}
            <div ref={bottomRef} />
          </div>

          <div className="suggestions">
            {SUGGESTIONS.map((s) => (
              <button
                key={s}
                className="suggestion"
                onClick={() => void submit(s)}
                disabled={busy}
              >
                {s}
              </button>
            ))}
          </div>
        </div>

        <aside className="sidebar">
          <div className="card">
            <h3>Available tools</h3>
            <ul className="tool-list">
              {tools.length === 0 && <li className="muted">Loading…</li>}
              {tools.map((t) => (
                <li key={t.name}>
                  <span className="tool-name-inline">{t.name}</span>
                  <span className={t.allowed ? "allow-ok" : "allow-no"}>
                    {t.allowed ? "allowed" : "blocked"}
                  </span>
                </li>
              ))}
            </ul>
          </div>
          <div className="card">
            <h3>Execution</h3>
            <label className="toggle-row">
              <input
                type="checkbox"
                checked={dryrun}
                onChange={(e) => setDryrun(e.target.checked)}
              />
              <span>
                Dry-run mode{" "}
                <span className="muted">(show plan, don&apos;t execute)</span>
              </span>
            </label>
            <p className="muted small">
              If dry-run is off, commands run through the local sandbox against
              whitelisted tools only. Use only targets you own or are authorized
              to test.
            </p>
          </div>
        </aside>
      </main>

      <div className="composer">
        <input
          className="composer-input"
          value={input}
          placeholder="Describe an authorized target and recon task, e.g. 'scan example.com with nmap…'"
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={onKey}
          disabled={busy}
        />
        <button
          className="composer-send"
          onClick={() => void submit()}
          disabled={busy || !input.trim()}
        >
          {busy ? "…" : "Send"}
        </button>
      </div>

      {toast && <div className={`toast ${toast.kind}`}>{toast.text}</div>}
    </div>
  );
}