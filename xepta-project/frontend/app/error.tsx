"use client";

export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        flexDirection: "column",
        alignItems: "center",
        justifyContent: "center",
        gap: 12,
        background: "#0d1117",
        color: "#e6edf3",
        fontFamily: "ui-sans-serif, system-ui, sans-serif",
      }}
    >
      <h1 style={{ margin: 0, fontSize: 48 }}>500 — Something went wrong</h1>
      <p>{(error && error.message) || "Unknown error"}</p>
      <button
        onClick={reset}
        style={{
          background: "#365f91",
          color: "#fff",
          border: "none",
          padding: "8px 16px",
          borderRadius: 8,
          cursor: "pointer",
        }}
      >
        Try again
      </button>
    </div>
  );
}