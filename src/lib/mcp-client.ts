import * as Sentry from '@sentry/nextjs';
import {
  handleHttpMcpJsonRpc,
  REACHGUARD_MCP_TOOLS,
  type JsonRpcMcpRequest,
} from './mcp-server';
import { scrubSensitiveText, telemetryReleaseStorage } from './sentry-telemetry';
import type { SpanTelemetryRecord } from './types';

let rpcCounter = 1;

export interface McpClientCallContext {
  mcpEndpointUrl?: string;
  conversationId: string;
  sessionId: string;
  githubToken?: string;
  parentSpan?: Sentry.Span;
  telemetrySpans: SpanTelemetryRecord[];
}

/**
 * Invokes an MCP tool wrapped in an official `gen_ai.execute_tool` span and propagates
 * `sentry-trace` + `baggage` over BOTH HTTP headers and MCP `params._meta` to the MCP server!
 */
export async function invokeMcpToolWithTracing<T = unknown>(
  toolName: string,
  args: Record<string, unknown>,
  ctx: McpClientCallContext
): Promise<{
  data: T;
  rawText: string;
  resultBytes: number;
  durationMs: number;
  isError: boolean;
}> {
  const toolMeta = REACHGUARD_MCP_TOOLS.find((t) => t.name === toolName);
  const runWithinParent = async () =>
    Sentry.startSpan(
      {
        op: 'gen_ai.execute_tool',
        name: `execute_tool ${toolName}`,
        attributes: {
          'gen_ai.operation.name': 'execute_tool',
          'gen_ai.tool.name': toolName,
          'gen_ai.tool.description': toolMeta?.description ?? toolName,
          'gen_ai.tool.call.arguments': scrubSensitiveText(JSON.stringify(args)).slice(0, 2000),
          'gen_ai.conversation.id': ctx.conversationId,
        },
      },
      async (toolSpan) => {
        const t0 = performance.now();
        const traceData = Sentry.getTraceData();
        const requestPayload: JsonRpcMcpRequest = {
          jsonrpc: '2.0',
          id: `rg-${rpcCounter++}`,
          method: 'tools/call',
          params: {
            name: toolName,
            arguments: args,
            _meta: {
              'sentry-trace': traceData['sentry-trace'],
              baggage: traceData.baggage,
              sessionId: ctx.sessionId,
              conversationId: ctx.conversationId,
              engineVersion: telemetryReleaseStorage.getStore()?.engineVersion,
            },
          },
        };

        let rpcResponse: Record<string, unknown>;

        if (ctx.mcpEndpointUrl) {
          // Real cross-service HTTP JSON-RPC 2.0 MCP transport!
          const headers: Record<string, string> = {
            'Content-Type': 'application/json',
            'mcp-session-id': ctx.sessionId,
          };
          if (traceData['sentry-trace']) headers['sentry-trace'] = traceData['sentry-trace'];
          if (traceData.baggage) headers['baggage'] = traceData.baggage;
          if (ctx.githubToken) headers['x-github-token'] = ctx.githubToken;

          const res = await fetch(ctx.mcpEndpointUrl, {
            method: 'POST',
            headers,
            body: JSON.stringify(requestPayload),
          });
          rpcResponse = (await res.json()) as Record<string, unknown>;
        } else {
          // Fallback loopback (still passes through handleHttpMcpJsonRpc -> continueTrace -> mcp.server span)
          rpcResponse = await handleHttpMcpJsonRpc({
            payload: requestPayload,
            sentryTraceHeader: traceData['sentry-trace'] ?? null,
            baggageHeader: traceData.baggage ?? null,
            mcpSessionId: ctx.sessionId,
            githubToken: ctx.githubToken,
          });
        }

        const durationMs = Math.round(performance.now() - t0);
        const resultBlock = rpcResponse.result as
          | { content?: Array<{ type: string; text: string }>; isError?: boolean }
          | undefined;
        const rawText = resultBlock?.content?.[0]?.text ?? JSON.stringify(rpcResponse.error ?? {});
        const resultBytes = Buffer.byteLength(rawText, 'utf8');
        const isError = Boolean(resultBlock?.isError || rpcResponse.error);

        toolSpan.setAttribute('gen_ai.tool.call.result.size', resultBytes);
        toolSpan.setAttribute(
          'gen_ai.tool.call.result',
          scrubSensitiveText(rawText.slice(0, 2500))
        );
        if (isError) {
          toolSpan.setAttribute('error.type', 'McpToolExecutionError');
          toolSpan.setStatus({ code: 2, message: 'MCP tool returned error' });
        }

        ctx.telemetrySpans.push({
          id: `tool-${rpcCounter}-${toolName}`,
          op: 'gen_ai.execute_tool',
          name: toolName,
          provider: 'mcp',
          durationMs,
          status: isError ? 'error' : 'ok',
          note: `${(resultBytes / 1024).toFixed(1)} KB via MCP`,
        });

        const parsed = JSON.parse(rawText) as T;
        return {
          data: parsed,
          rawText,
          resultBytes,
          durationMs,
          isError,
        };
      }
    );

  // Explicit parent-span binding fixes detached spans during Promise.all parallel MCP calls in V3!
  if (ctx.parentSpan) {
    return Sentry.withActiveSpan(ctx.parentSpan, runWithinParent);
  }
  return runWithinParent();
}
