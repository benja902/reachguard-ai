import { NextRequest, NextResponse } from 'next/server';
import * as Sentry from '@sentry/nextjs';
import { runFollowUpConversationTurn } from '@/lib/agent-pipelines';
import type { AuditedFinding, EngineVersion } from '@/lib/types';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as {
      conversationId: string;
      question: string;
      auditContext: {
        targetLabel: string;
        engineVersion: EngineVersion;
        findings: AuditedFinding[];
      };
      history?: Array<{ role: 'user' | 'assistant'; content: string }>;
    };

    if (!body.conversationId || !body.question) {
      return NextResponse.json(
        { error: 'conversationId and question are required' },
        { status: 400 }
      );
    }

    const sentryTrace = req.headers.get('sentry-trace') || undefined;
    const baggage = req.headers.get('baggage') || undefined;

    return await Sentry.continueTrace({ sentryTrace, baggage }, async () => {
      const reply = await runFollowUpConversationTurn({
        conversationId: body.conversationId,
        question: body.question,
        auditContext: body.auditContext,
        history: body.history ?? [],
      });
      await Sentry.flush(2000);
      return NextResponse.json(reply);
    });
  } catch (err) {
    Sentry.captureException(err);
    await Sentry.flush(1500);
    const message = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
