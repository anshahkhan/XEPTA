import type { Metadata } from "next";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "XEPTA — Explainable Security Assessment Workbench",
  description:
    "AI-orchestrated authorized reconnaissance, CVE intelligence, and adaptive WSL security assessment workbench.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
