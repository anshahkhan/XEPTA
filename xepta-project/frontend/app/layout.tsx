import type { Metadata } from "next";
import "./globals.css";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "XEPTA — XAI Exploit Planner & Target Assistant",
  description:
    "AI-powered penetration testing assistant. Plan authorized recon and vulnerability tests with explainable AI.",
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