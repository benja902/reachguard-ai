import { NextRequest, NextResponse } from 'next/server';
import {
  handleHttpMcpJsonRpc,
  MCP_SERVER_INFO,
  REACHGUARD_MCP_TOOLS,
  type JsonRpcMcpRequest,
} from '@/lib/mcp-server';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function GET() {
  return NextResponse.json({
    server: MCP_SERVER_INFO,
    transport: 'StreamableHTTP (JSON-RPC 2.0)',
    distributedTracing: ['sentry-trace', 'baggage', 'params._meta'],
    tools: REACHGUARD_MCP_TOOLS.map((t) => ({
      name: t.name,
      description: t.description,
    })),
  });
}

export async function POST(req: NextRequest) {
  const payload = (await req.json()) as JsonRpcMcpRequest;
  const response = await handleHttpMcpJsonRpc({
    payload,
    sentryTraceHeader: req.headers.get('sentry-trace'),
    baggageHeader: req.headers.get('baggage'),
    mcpSessionId: req.headers.get('mcp-session-id'),
    githubToken: req.headers.get('x-github-token') || undefined,
  });
  return NextResponse.json(response);
}
