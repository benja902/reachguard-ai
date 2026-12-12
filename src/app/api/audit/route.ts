import { NextRequest, NextResponse } from 'next/server';
import * as Sentry from '@sentry/nextjs';
import { runReachGuardAudit } from '@/lib/agent-pipelines';
import type { EngineVersion, TargetRepositoryInput } from '@/lib/types';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      target?: TargetRepositoryInput;
      engineVersion?: EngineVersion;
      conversationId?: string;
      compareAllVersions?: boolean;
    };

    const target: TargetRepositoryInput = body.target ?? {
      mode: 'corpus',
      corpusCaseId: 'barrel-semver-redos',
    };

    // Route MCP calls over live StreamableHTTP to /api/mcp on the current host!
    const origin = req.nextUrl.origin;
    const mcpEndpointUrl = process.env.MCP_SERVER_URL || `${origin}/api/mcp`;

    const sentryTrace = req.headers.get('sentry-trace') || undefined;
    const baggage = req.headers.get('baggage') || undefined;

    return await Sentry.continueTrace({ sentryTrace, baggage }, async () => {
      if (body.compareAllVersions) {
        // Sequential run across V1 -> V2 -> V3 so free-tier Groq 8,000 TPM behavior is reproducible & isolated
        const versions: EngineVersion[] = ['v1', 'v2', 'v3'];
        const results = [];
        for (const v of versions) {
          const r = await runReachGuardAudit({
            target,
            engineVersion: v,
            conversationId: body.conversationId ? `${body.conversationId}_${v}` : undefined,
            mcpEndpointUrl,
          });
          results.push(r);
        }
        await Sentry.flush(2000);
        return NextResponse.json({ mode: 'comparison', results });
      }

      const version: EngineVersion = body.engineVersion || 'v3';
      const result = await runReachGuardAudit({
        target,
        engineVersion: version,
        conversationId: body.conversationId,
        mcpEndpointUrl,
      });

      await Sentry.flush(2000);
      return NextResponse.json({ mode: 'single', result });
    });
  } catch (err) {
    Sentry.captureException(err);
    await Sentry.flush(1500);
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
