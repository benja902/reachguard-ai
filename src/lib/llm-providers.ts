import * as Sentry from '@sentry/nextjs';
import {
  computeModelShadowCost,
  scrubSensitiveText,
  type SentryStructuredMessage,
} from './sentry-telemetry';
import type { SpanTelemetryRecord } from './types';

export type LlmProviderName = 'groq' | 'cloudflare';

export interface OpenAiToolSpec {
  type: 'function';
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface ChatTurnMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_call_id?: string;
  name?: string;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
}

export interface LlmCallOptions {
  agentName: string;
  provider: LlmProviderName;
  model: string;
  fallback?: { provider: LlmProviderName; model: string };
  allowInstantFailover: boolean;
  conversationId: string;
  messages: ChatTurnMessage[];
  tools?: OpenAiToolSpec[];
  toolChoice?: 'auto' | 'none';
  temperature?: number;
  maxTokens?: number;
  telemetrySpans: SpanTelemetryRecord[];
}

export interface LlmCallResult {
  providerUsed: LlmProviderName;
  modelUsed: string;
  content: string;
  reasoning: string;
  toolCalls: Array<{
    id: string;
    name: string;
    argumentsJson: string;
  }>;
  inputTokens: number;
  outputTokens: number;
  reasoningTokens: number;
  cachedTokens: number;
  neurons: number;
  shadowCostUsd: number;
  groqTpmUtilizationPct: number;
  rateLimitTriggered: boolean;
  durationMs: number;
}

function toSentryInputMessages(messages: ChatTurnMessage[]): SentryStructuredMessage[] {
  return messages
    .filter((m) => m.role !== 'system')
    .map((m) => {
      if (m.role === 'tool') {
        let parsedResp: unknown = m.content;
        try {
          if (m.content) parsedResp = JSON.parse(m.content);
        } catch {
          // keep string
        }
        return {
          role: 'tool',
          parts: [
            {
              type: 'tool_call_response',
              id: m.tool_call_id,
              response:
                typeof parsedResp === 'string' ? parsedResp.slice(0, 1200) : parsedResp,
            },
          ],
        };
      }
      if (m.role === 'assistant' && m.tool_calls && m.tool_calls.length > 0) {
        return {
          role: 'assistant',
          parts: [
            ...(m.content ? [{ type: 'text' as const, content: m.content.slice(0, 1200) }] : []),
            ...m.tool_calls.map((tc) => {
              let parsedArgs: unknown = tc.function.arguments;
              try {
                parsedArgs = JSON.parse(tc.function.arguments);
              } catch {
                // keep string
              }
              return {
                type: 'tool_call' as const,
                id: tc.id,
                name: tc.function.name,
                arguments: parsedArgs,
              };
            }),
          ],
        };
      }
      return {
        role: m.role,
        parts: [{ type: 'text', content: (m.content ?? '').slice(0, 2200) }],
      };
    });
}

async function rawProviderFetch(params: {
  provider: LlmProviderName;
  model: string;
  messages: ChatTurnMessage[];
  tools?: OpenAiToolSpec[];
  toolChoice?: 'auto' | 'none';
  temperature: number;
  maxTokens: number;
}): Promise<{
  ok: boolean;
  status: number;
  retryAfterMs: number;
  body: Record<string, unknown>;
  groqTpmLimit: number;
  groqTpmRemaining: number;
}> {
  if (params.provider === 'groq') {
    const key = process.env.GROQ_API_KEY;
    if (!key) throw new Error('Missing GROQ_API_KEY in environment');

    const payload: Record<string, unknown> = {
      model: params.model,
      messages: params.messages,
      temperature: params.temperature,
      max_tokens: params.maxTokens,
    };
    if (params.tools && params.tools.length > 0) {
      payload.tools = params.tools;
      payload.tool_choice = params.toolChoice ?? 'auto';
    }

    const res = await fetch('https://api.groq.com/openai/v1/chat/completions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${key}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    });

    const tpmLimit = Number(res.headers.get('x-ratelimit-limit-tokens') || 8000);
    const tpmRem = Number(res.headers.get('x-ratelimit-remaining-tokens') || tpmLimit);
    const retrySec = Number(res.headers.get('retry-after') || 0);
    const body = (await res.json()) as Record<string, unknown>;

    return {
      ok: res.ok,
      status: res.status,
      retryAfterMs: retrySec > 0 ? Math.min(retrySec * 1000, 4500) : 2200,
      body,
      groqTpmLimit: tpmLimit,
      groqTpmRemaining: tpmRem,
    };
  }

  // Cloudflare Workers AI OpenAI-compatible endpoint
  const cfToken = process.env.CLOUDFLARE_API_TOKEN;
  const cfAccount = process.env.CLOUDFLARE_ACCOUNT_ID;
  if (!cfToken || !cfAccount) {
    throw new Error('Missing CLOUDFLARE_API_TOKEN or CLOUDFLARE_ACCOUNT_ID in environment');
  }

  const payload: Record<string, unknown> = {
    model: params.model,
    messages: params.messages,
    temperature: params.temperature,
    max_tokens: params.maxTokens,
  };
  if (params.tools && params.tools.length > 0) {
    payload.tools = params.tools;
    payload.tool_choice = params.toolChoice ?? 'auto';
  }

  const res = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${cfAccount}/ai/v1/chat/completions`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${cfToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(payload),
    }
  );
  const body = (await res.json()) as Record<string, unknown>;
  return {
    ok: res.ok,
    status: res.status,
    retryAfterMs: 1500,
    body,
    groqTpmLimit: 0,
    groqTpmRemaining: 0,
  };
}

/**
 * Executes an Open-Weight LLM call instrumented with full `@sentry/conventions@0.38.0`
 * `gen_ai.chat` attributes, structured `reasoning` + `text` + `tool_call` message parts,
 * free-tier TPM/Neuron telemetry, and configurable 429 behavior (`V2` wait/throttle vs `V3` instant cross-provider failover).
 */
export async function callTracedOpenWeightLlm(opts: LlmCallOptions): Promise<LlmCallResult> {
  const temperature = opts.temperature ?? 0.1;
  const maxTokens = opts.maxTokens ?? 1400;
  const systemMsg = opts.messages.find((m) => m.role === 'system')?.content ?? '';

  return Sentry.startSpan(
    {
      op: 'gen_ai.chat',
      name: `chat ${opts.model}`,
      attributes: {
        'gen_ai.operation.name': 'chat',
        'gen_ai.agent.name': opts.agentName,
        'gen_ai.provider.name':
          opts.provider === 'groq' ? 'groq' : 'cloudflare-workers-ai',
        'gen_ai.request.model': opts.model,
        'gen_ai.request.temperature': temperature,
        'gen_ai.request.max_tokens': maxTokens,
        'gen_ai.conversation.id': opts.conversationId,
        ...(systemMsg
          ? {
              'gen_ai.system_instructions': scrubSensitiveText(
                JSON.stringify([{ type: 'text', content: systemMsg.slice(0, 2000) }])
              ),
            }
          : {}),
        'gen_ai.input.messages': scrubSensitiveText(
          JSON.stringify(toSentryInputMessages(opts.messages))
        ),
        ...(opts.tools && opts.tools.length > 0
          ? {
              'gen_ai.tool.definitions': JSON.stringify(
                opts.tools.map((t) => ({
                  type: 'function',
                  name: t.function.name,
                  description: t.function.description,
                  parameters: t.function.parameters,
                }))
              ),
            }
          : {}),
      },
    },
    async (span) => {
      const t0 = performance.now();
      let activeProvider = opts.provider;
      let activeModel = opts.model;
      let rateLimitTriggered = false;

      let res = await rawProviderFetch({
        provider: activeProvider,
        model: activeModel,
        messages: opts.messages,
        tools: opts.tools,
        toolChoice: opts.toolChoice,
        temperature,
        maxTokens,
      });

      // Handle 413 (Groq Free-Tier 8,000 TPM single-request ceiling!), 429 (TPM rate limit), or 5xx
      if (!res.ok && (res.status === 413 || res.status === 429 || res.status >= 500)) {
        rateLimitTriggered = true;
        if (res.status === 413) {
          span.setAttribute('reachguard.free_tier.http_413_tpm_overflow', true);
        }
        Sentry.addBreadcrumb({
          category: 'gen_ai.free_tier_quota',
          level: 'warning',
          message: `${activeProvider}:${activeModel} returned HTTP ${res.status}`,
          data: {
            allowInstantFailover: opts.allowInstantFailover,
            retryAfterMs: res.retryAfterMs,
          },
        });

        // Note: HTTP 413 means the single prompt (>8,000 tokens) exceeds Groq's per-minute ceiling,
        // so sleeping on the same Groq bucket cannot fix 413—only cross-provider spillover (or V3 pruning) works!
        if (!opts.allowInstantFailover && res.status !== 413) {
          // V1 / V2 single-pool behavior: suffers backoff stall when hitting Groq's 8,000 TPM wall, then retries
          span.setAttribute('reachguard.free_tier.throttle_wait_ms', res.retryAfterMs);
          await new Promise((r) => setTimeout(r, res.retryAfterMs));
          res = await rawProviderFetch({
            provider: activeProvider,
            model: activeModel,
            messages: opts.messages,
            tools: opts.tools,
            toolChoice: opts.toolChoice,
            temperature,
            maxTokens,
          });
        }

        // Cross-provider spillover to Cloudflare Workers AI (131K ctx, no 8,000 TPM request wall)
        if (!res.ok && opts.fallback) {
          activeProvider = opts.fallback.provider;
          activeModel = opts.fallback.model;
          span.setAttribute('reachguard.free_tier.failover_model', activeModel);
          res = await rawProviderFetch({
            provider: activeProvider,
            model: activeModel,
            messages: opts.messages,
            tools: opts.tools,
            toolChoice: opts.toolChoice,
            temperature,
            maxTokens,
          });
        }
      }

      const durationMs = Math.round(performance.now() - t0);

      if (!res.ok) {
        const errMsg = JSON.stringify(res.body?.error || res.body?.errors || res.body).slice(0, 300);
        span.setAttribute('error.type', `LlmHttp${res.status}`);
        span.setStatus({ code: 2, message: errMsg });
        throw new Error(`LLM call failed (${activeProvider}:${activeModel} HTTP ${res.status}): ${errMsg}`);
      }

      const choices = (res.body.choices as Array<Record<string, unknown>> | undefined) ?? [];
      const firstChoice = choices[0] ?? {};
      const msg = (firstChoice.message as Record<string, unknown> | undefined) ?? {};
      const finishReason = String(firstChoice.finish_reason ?? 'stop');

      const content = typeof msg.content === 'string' ? msg.content : '';
      const reasoning =
        typeof msg.reasoning === 'string'
          ? msg.reasoning
          : typeof msg.reasoning_content === 'string'
            ? msg.reasoning_content
            : '';

      const rawToolCalls =
        (msg.tool_calls as Array<{
          id?: string;
          function?: { name?: string; arguments?: string | Record<string, unknown> };
        }>) ?? [];

      const toolCalls = rawToolCalls
        .filter((tc) => Boolean(tc.function?.name))
        .map((tc, i) => ({
          id: tc.id || `call_${i + 1}`,
          name: String(tc.function?.name),
          argumentsJson:
            typeof tc.function?.arguments === 'string'
              ? tc.function.arguments
              : JSON.stringify(tc.function?.arguments ?? {}),
        }));

      const usage = (res.body.usage as Record<string, unknown> | undefined) ?? {};
      const inputTokens = Number(usage.prompt_tokens ?? 0);
      const outputTokens = Number(usage.completion_tokens ?? 0);
      const completionDetails =
        (usage.completion_tokens_details as Record<string, unknown> | undefined) ?? {};
      const promptDetails =
        (usage.prompt_tokens_details as Record<string, unknown> | undefined) ?? {};
      const reasoningTokens =
        Number(completionDetails.reasoning_tokens ?? 0) ||
        (reasoning ? Math.ceil(reasoning.length / 4) : 0);
      const cachedTokens = Number(promptDetails.cached_tokens ?? 0);
      const neurons = Number(usage.neurons ?? 0);

      const shadowCosts = computeModelShadowCost(
        activeModel,
        inputTokens,
        outputTokens,
        reasoningTokens
      );

      let groqTpmUtilizationPct = 0;
      if (activeProvider === 'groq' && res.groqTpmLimit > 0) {
        const usedTpm = Math.max(
          inputTokens + outputTokens,
          res.groqTpmLimit - res.groqTpmRemaining
        );
        groqTpmUtilizationPct = Math.min(
          100,
          Math.round((usedTpm / res.groqTpmLimit) * 100)
        );
      }

      // Build structured output parts for Sentry Conversations (collapsible reasoning + text + tool_calls!)
      const outputParts: SentryStructuredMessage['parts'] = [];
      if (reasoning) {
        outputParts.push({ type: 'reasoning', content: reasoning.slice(0, 2000) });
      }
      if (content) {
        outputParts.push({ type: 'text', content: content.slice(0, 2500) });
      }
      for (const tc of toolCalls) {
        let parsedArgs: unknown = tc.argumentsJson;
        try {
          parsedArgs = JSON.parse(tc.argumentsJson);
        } catch {
          // keep raw
        }
        outputParts.push({
          type: 'tool_call',
          id: tc.id,
          name: tc.name,
          arguments: parsedArgs,
        });
      }

      span.setAttributes({
        'gen_ai.response.model': String(res.body.model ?? activeModel),
        'gen_ai.response.finish_reasons': finishReason,
        'gen_ai.output.messages': scrubSensitiveText(
          JSON.stringify([{ role: 'assistant', parts: outputParts }])
        ),
        'gen_ai.usage.input_tokens': inputTokens,
        'gen_ai.usage.output_tokens': outputTokens,
        'gen_ai.usage.cache_read.input_tokens': cachedTokens,
        'gen_ai.usage.reasoning.output_tokens': reasoningTokens,
        'gen_ai.cost.input_tokens': shadowCosts.inputCost,
        'gen_ai.cost.output_tokens': shadowCosts.outputCost,
        'gen_ai.cost.reasoning.output_tokens': shadowCosts.reasoningCost,
        'gen_ai.cost.total_tokens': shadowCosts.totalCost,
        'reachguard.actual_spend_usd': 0,
        'reachguard.cloudflare.neurons': Number(neurons.toFixed(4)),
        'reachguard.groq.tpm_utilization_pct': groqTpmUtilizationPct,
        'reachguard.free_tier.rate_limited': rateLimitTriggered,
      });

      opts.telemetrySpans.push({
        id: `llm-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        op: 'gen_ai.chat',
        name: `${opts.agentName} -> ${activeModel}`,
        agent: opts.agentName,
        provider: activeProvider,
        model: activeModel,
        durationMs,
        inputTokens,
        outputTokens,
        reasoningTokens,
        neurons: Number(neurons.toFixed(2)),
        status: rateLimitTriggered ? 'degraded' : 'ok',
        note: rateLimitTriggered
          ? activeModel !== opts.model
            ? `429 failover -> ${activeModel}`
            : '429 TPM throttle backoff'
          : undefined,
      });

      return {
        providerUsed: activeProvider,
        modelUsed: activeModel,
        content,
        reasoning,
        toolCalls,
        inputTokens,
        outputTokens,
        reasoningTokens,
        cachedTokens,
        neurons,
        shadowCostUsd: shadowCosts.totalCost,
        groqTpmUtilizationPct,
        rateLimitTriggered,
        durationMs,
      };
    }
  );
}
