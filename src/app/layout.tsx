import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'ReachGuard AI — Adversarial Exploitability & Upgrade Auditor',
  description:
    'Self-verifying 3-agent JS/TS vulnerability exploitability and breaking-change auditor instrumented with Sentry Agent Tracing, Conversations, and distributed MCP spans.',
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
