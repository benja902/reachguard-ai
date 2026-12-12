import { AsyncLocalStorage } from 'node:async_hooks';
import * as Sentry from '@sentry/nextjs';
import type { EngineVersion, ExposureVerdict } from './types';

export interface TelemetryReleaseContext {
  engineVersion: EngineVersion;
  release: string;
  environment: string;
}

export const telemetryReleaseStorage = new AsyncLocalStorage<TelemetryReleaseContext>();

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\bgsk_[A-Za-z0-9]{20,}\b/g, '[REDACTED_GROQ_KEY]'],
  [/\bcfut_[A-Za-z0-9_-]{20,}\b/g, '[REDACTED_CF_TOKEN]'],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, '[REDACTED_GITHUB_TOKEN]'],
  [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, '[REDACTED_GITHUB_PAT]'],
  [/Bearer\s+[A-Za-z0-9._\-]{16,}/gi, 'Bearer [REDACTED_TOKEN]'],
  [/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[REDACTED_EMAIL]'],
];

export function scrubSensitiveText(input: string): string {
  let out = input;
  for (const [regex, replacement] of SECRET_PATTERNS) {
    out = out.replace(regex, replacement);
  }
  return out;
}

export function scrubAttributes(
  attrs: Record<string, unknown> | undefined
): Record<string, unknown> | undefined {
  if (!attrs) return attrs;
  const cleaned: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v === 'string') {
      cleaned[k] = scrubSensitiveText(v);
    } else {
      cleaned[k] = v;
    }
  }
  return cleaned;
}

export function getReleaseForVersion(version: EngineVersion): string {
  switch (version) {
    case 'v1':
      return 'reachguard@1.0.0-baseline';
    case 'v2':
      return 'reachguard@2.0.0-verified';
    case 'v3':
      return 'reachguard@3.0.0-optimized';
  }
}

export function getEnvironmentForVersion(version: EngineVersion): string {
  switch (version) {
    case 'v1':
      return 'v1-baseline';
    case 'v2':
      return 'v2-verified';
    case 'v3':
      return 'v3-optimized';
  }
}

let serverSentryReady = false;

export function ensureServerSentryInitialized(): void {
  if (serverSentryReady || Sentry.isInitialized()) {
    serverSentryReady = true;
    return;
  }
  const dsn = process.env.SENTRY_DSN || process.env.NEXT_PUBLIC_SENTRY_DSN;
  if (!dsn) return;

  Sentry.init({
    dsn,
    tracesSampleRate: 1.0,
    dataCollection: {
      genAI: { inputs: true, outputs: true },
      mcp: { inputs: true, outputs: true },
      cookies: false,
      httpHeaders: {
        request: { deny: ['authorization', 'x-github-token'] },
        response: true,
      },
    },
    release: process.env.SENTRY_RELEASE || 'reachguard@3.0.0-optimized',
    environment: process.env.SENTRY_ENVIRONMENT || 'v3-optimized',
    beforeSend(event) {
      const ctx = telemetryReleaseStorage.getStore();
      if (ctx) {
        event.release = ctx.release;
        event.environment = ctx.environment;
      }
      if (event.message) event.message = scrubSensitiveText(event.message);
      if (event.request?.headers) {
        delete event.request.headers['authorization'];
        delete event.request.headers['x-github-token'];
      }
      return event;
    },
    beforeSendSpan(span) {
      const ctx = telemetryReleaseStorage.getStore();
      if (span.attributes) {
        const cleaned = scrubAttributes(
          span.attributes as Record<string, unknown>
        ) as Record<string, unknown>;
        if (ctx) {
          cleaned['sentry.release'] = ctx.release;
          cleaned['sentry.environment'] = ctx.environment;
          cleaned['reachguard.engine_version'] = ctx.engineVersion;
        }
        span.attributes = cleaned as typeof span.attributes;
      }
      return span;
    },
  });
  serverSentryReady = true;
}

/**
 * Market shadow-cost table (USD per 1M tokens) so Sentry's AI Agents Cost widgets
 * render realistic metered inference equivalents while ReachGuard runs at $0.00 actual spend.
 */
const MODEL_PRICING_PER_1M: Record<string, { input: number; output: number; reasoning: number }> = {
  'openai/gpt-oss-120b': { input: 0.15, output: 0.6, reasoning: 0.6 },
  '@cf/openai/gpt-oss-120b': { input: 0.15, output: 0.6, reasoning: 0.6 },
  'openai/gpt-oss-20b': { input: 0.075, output: 0.3, reasoning: 0.3 },
  '@cf/openai/gpt-oss-20b': { input: 0.075, output: 0.3, reasoning: 0.3 },
  'qwen/qwen3.8-27b': { input: 0.1, output: 0.4, reasoning: 0.4 },
  '@cf/google/gemma-4-26b-a4b-it': { input: 0.06, output: 0.2, reasoning: 0.2 },
  '@cf/zai-org/glm-4.7-flash': { input: 0.05, output: 0.18, reasoning: 0.18 },
  '@cf/meta/llama-3.3-70b-instruct-fp8-fast': { input: 0.12, output: 0.4, reasoning: 0.4 },
};

export function computeModelShadowCost(
  model: string,
  inputTokens: number,
  outputTokens: number,
  reasoningTokens: number
): {
  inputCost: number;
  outputCost: number;
  reasoningCost: number;
  totalCost: number;
} {
  const rates = MODEL_PRICING_PER_1M[model] ?? { input: 0.12, output: 0.45, reasoning: 0.45 };
  const nonReasoningOutput = Math.max(0, outputTokens - reasoningTokens);
  const inputCost = (inputTokens / 1_000_000) * rates.input;
  const reasoningCost = (reasoningTokens / 1_000_000) * rates.reasoning;
  const outputCost = (nonReasoningOutput / 1_000_000) * rates.output + reasoningCost;
  const totalCost = inputCost + outputCost;
  return {
    inputCost: Number(inputCost.toFixed(7)),
    outputCost: Number(outputCost.toFixed(7)),
    reasoningCost: Number(reasoningCost.toFixed(7)),
    totalCost: Number(totalCost.toFixed(7)),
  };
}

export interface SentryStructuredMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  parts: Array<
    | { type: 'text'; content: string }
    | { type: 'reasoning'; content: string }
    | { type: 'tool_call'; id?: string; name: string; arguments: unknown }
    | { type: 'tool_call_response'; id?: string; response: unknown }
  >;
}

/**
 * Emits a native `@sentry/conventions@0.38.0` `gen_ai.decide` span so Sentry's
 * Agent Activity -> Decision tab renders choice probabilities & confidence bars!
 */
export async function emitSentryAdversarialDecisionSpan(params: {
  conversationId: string;
  packageName: string;
  vulnId: string;
  chosenVerdict: ExposureVerdict;
  confidence: number;
  hasPositiveEvidence: boolean;
  evidenceStateSummary: Record<string, unknown>;
  model: string;
}): Promise<void> {
  const allChoices: ExposureVerdict[] = [
    'CONFIRMED_EXPLOITABLE',
    'REACHABLE_STATIC_SAFE',
    'DEV_OR_TEST_ONLY',
    'VERIFIED_UNREACHABLE',
    'INSUFFICIENT_EVIDENCE',
  ];
  const conf = Math.min(0.99, Math.max(0.5, params.confidence));
  const remainder = Number(((1 - conf) / (allChoices.length - 1)).toFixed(4));
  const probabilities: Record<string, number> = {};
  for (const c of allChoices) {
    probabilities[c] = c === params.chosenVerdict ? Number(conf.toFixed(4)) : remainder;
  }

  const decideRequest = [
    {
      state: params.evidenceStateSummary,
      questions: {
        exposureVerdict: {
          type: 'choice',
          instructions: `Determine verified exploitability classification for ${params.packageName} (${params.vulnId}). Zero tool output without AST proof must escalate to INSUFFICIENT_EVIDENCE.`,
          criteria: {
            CONFIRMED_EXPLOITABLE: 'Untrusted input reaches vulnerable package call site in production code',
            REACHABLE_STATIC_SAFE: 'Package called exclusively with compile-time constant arguments',
            DEV_OR_TEST_ONLY: 'Only imported in devDependencies or test files',
            VERIFIED_UNREACHABLE: 'Complete static AST proof with zero imports and zero dynamic loaders',
            INSUFFICIENT_EVIDENCE: 'Dynamic require/eval or incomplete evidence prevents safe clearance',
          },
        },
        positiveAstProof: {
          type: 'noul',
          instructions: 'Is the verdict backed by positive AST or taint evidence rather than empty search output?',
          criteria: {
            true: 'Verified via complete AST symbol & import graph',
            false: 'Inferred from absence of matches or incomplete dynamic graph',
          },
        },
      },
    },
  ];

  const decideResponse = [
    {
      answers: {
        exposureVerdict: {
          type: 'choice',
          choice: params.chosenVerdict,
          confidence: Number(conf.toFixed(3)),
          probabilities,
        },
        positiveAstProof: {
          type: 'noul',
          noul: params.hasPositiveEvidence ? 0.97 : 0.08,
        },
      },
    },
  ];

  await Sentry.startSpan(
    {
      op: 'gen_ai.decide',
      name: `decide exposureVerdict (${params.packageName})`,
      attributes: {
        'gen_ai.operation.name': 'decide',
        'gen_ai.agent.name': 'AdversarialVerifierAgent',
        'gen_ai.request.model': params.model,
        'gen_ai.response.model': params.model,
        'gen_ai.conversation.id': params.conversationId,
        'gen_ai.input.messages': scrubSensitiveText(JSON.stringify(decideRequest)),
        'gen_ai.output.messages': scrubSensitiveText(JSON.stringify(decideResponse)),
        'reachguard.verdict': params.chosenVerdict,
        'reachguard.vuln_id': params.vulnId,
      },
    },
    async () => {
      // Synchronous decision evaluation recorded as OTel decide span
    }
  );
}
