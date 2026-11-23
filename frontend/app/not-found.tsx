import Link from "next/link";

export default function NotFound() {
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
      <h1 style={{ margin: 0, fontSize: 48 }}>404</h1>
      <p>That page doesn&apos;t exist in the XEPTA workspace.</p>
      <Link href="/" style={{ color: "#58a6ff" }}>
        ← Back to XEPTA
      </Link>
    </div>
  );
}