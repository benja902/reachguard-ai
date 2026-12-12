import * as Sentry from '@sentry/nextjs';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import {
  ensureServerSentryInitialized,
  getEnvironmentForVersion,
  getReleaseForVersion,
  scrubSensitiveText,
  telemetryReleaseStorage,
} from './sentry-telemetry';
import {
  checkLiveNpmUpgradeCompatibility,
  fetchRepositorySnapshot,
  queryLiveOsvAdvisories,
} from './external-intel';
import {
  analyzePackageExposureAst,
  runNaiveV1RegexScan,
} from './ast-analyzer';
import type { DependencyEntry, EngineVersion } from './types';

export const MCP_SERVER_INFO = {
  name: 'reachguard-security-mcp',
  version: '3.0.0',
  protocolVersion: '2024-11-05',
};

export const REACHGUARD_MCP_TOOLS = [
  {
    name: 'fetch_repo_manifest',
    description:
      'Fetches package.json dependencies and JS/TS source snapshot from a live GitHub repository or benchmark target.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['github', 'corpus'] },
        repoSlug: { type: 'string', description: 'GitHub owner/repo or URL' },
        ref: { type: 'string', description: 'Optional git branch or tag' },
        corpusCaseId: { type: 'string', description: 'Benchmark corpus case ID' },
        stripSemverRanges: {
          type: 'boolean',
          description: 'Normalize ^/~ semver ranges into concrete version pins',
        },
      },
      required: ['mode'],
    },
  },
  {
    name: 'query_osv_advisories',
    description:
      'Queries live Google OSV.dev vulnerability database for npm packages (supports single or batched /v1/querybatch lookup).',
    inputSchema: {
      type: 'object',
      properties: {
        dependencies: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              name: { type: 'string' },
              rawRange: { type: 'string' },
              resolvedVersion: { type: 'string' },
              scope: { type: 'string', enum: ['dependencies', 'devDependencies'] },
            },
            required: ['name', 'resolvedVersion'],
          },
        },
        batchMode: { type: 'boolean' },
        includeRawBloat: { type: 'boolean' },
      },
      required: ['dependencies'],
    },
  },
  {
    name: 'trace_js_symbol_exposure',
    description:
      'Traces JS/TS imports, barrel export * hops, dynamic require/eval, and untrusted input taint vs compile-time constants using TypeScript AST.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['github', 'corpus'] },
        repoSlug: { type: 'string' },
        corpusCaseId: { type: 'string' },
        packageName: { type: 'string' },
        vulnerableSymbols: { type: 'array', items: { type: 'string' } },
        declaredScope: { type: 'string', enum: ['dependencies', 'devDependencies'] },
        analysisStrategy: { type: 'string', enum: ['naive_v1_regex', 'full_ast_taint'] },
      },
      required: ['mode', 'packageName'],
    },
  },
  {
    name: 'check_upgrade_breaking_changes',
    description:
      'Queries live registry.npmjs.org metadata to detect major semver jumps, CJS->ESM breaking migrations, engine shifts, or unpatched advisories.',
    inputSchema: {
      type: 'object',
      properties: {
        packageName: { type: 'string' },
        installedVersion: { type: 'string' },
        fixedVersion: { type: ['string', 'null'] },
      },
      required: ['packageName', 'installedVersion'],
    },
  },
  {
    name: 'read_repo_source_slice',
    description:
      'Reads an exact line-numbered window of a repository source file so the Adversarial Verifier can audit call-site context.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['github', 'corpus'] },
        repoSlug: { type: 'string' },
        corpusCaseId: { type: 'string' },
        filePath: { type: 'string' },
        startLine: { type: 'number' },
        endLine: { type: 'number' },
      },
      required: ['mode', 'filePath'],
    },
  },
] as const;

export async function executeMcpToolLogic(
  toolName: string,
  args: Record<string, unknown>,
  githubToken?: string
): Promise<unknown> {
  switch (toolName) {
    case 'fetch_repo_manifest': {
      const snap = await fetchRepositorySnapshot({
        mode: (args.mode as 'github' | 'corpus') || 'corpus',
        repoSlug: args.repoSlug as string | undefined,
        ref: args.ref as string | undefined,
        corpusCaseId: args.corpusCaseId as string | undefined,
        githubToken,
        stripSemverRanges: args.stripSemverRanges !== false,
      });
      return {
        label: snap.label,
        sourceUrl: snap.sourceUrl,
        dependencies: snap.dependencies,
        fileList: snap.files.map((f) => f.path),
        rawManifestText: snap.rawManifestText,
      };
    }

    case 'query_osv_advisories': {
      const deps = ((args.dependencies as DependencyEntry[]) ?? []).map((d) => ({
        name: d.name,
        rawRange: d.rawRange ?? d.resolvedVersion,
        resolvedVersion: d.resolvedVersion,
        scope: d.scope ?? 'dependencies',
      }));
      return queryLiveOsvAdvisories({
        dependencies: deps,
        batchMode: Boolean(args.batchMode),
        includeRawBloat: Boolean(args.includeRawBloat),
      });
    }

    case 'trace_js_symbol_exposure': {
      const snap = await fetchRepositorySnapshot({
        mode: (args.mode as 'github' | 'corpus') || 'corpus',
        repoSlug: args.repoSlug as string | undefined,
        corpusCaseId: args.corpusCaseId as string | undefined,
        githubToken,
        stripSemverRanges: true,
      });
      const pkg = String(args.packageName);
      if (args.analysisStrategy === 'naive_v1_regex') {
        return runNaiveV1RegexScan(pkg, snap.files);
      }
      const symbols = ((args.vulnerableSymbols as string[]) ?? []).map(String);
      const scope =
        args.declaredScope === 'devDependencies' ? 'devDependencies' : 'dependencies';
      return analyzePackageExposureAst(pkg, symbols, snap.files, scope);
    }

    case 'check_upgrade_breaking_changes': {
      return checkLiveNpmUpgradeCompatibility({
        packageName: String(args.packageName),
        installedVersion: String(args.installedVersion),
        fixedVersion:
          args.fixedVersion === null || args.fixedVersion === undefined
            ? null
            : String(args.fixedVersion),
      });
    }

    case 'read_repo_source_slice': {
      const snap = await fetchRepositorySnapshot({
        mode: (args.mode as 'github' | 'corpus') || 'corpus',
        repoSlug: args.repoSlug as string | undefined,
        corpusCaseId: args.corpusCaseId as string | undefined,
        githubToken,
        stripSemverRanges: true,
      });
      const targetPath = String(args.filePath).replace(/\\/g, '/');
      const file = snap.files.find((f) => f.path.replace(/\\/g, '/') === targetPath);
      if (!file) {
        return { error: `File not found in snapshot: ${targetPath}` };
      }
      const lines = file.content.split(/\r?\n/);
      const start = Math.max(1, Number(args.startLine ?? 1));
      const end = Math.min(lines.length, Number(args.endLine ?? Math.min(lines.length, start + 40)));
      const numbered = lines
        .slice(start - 1, end)
        .map((line, i) => `${start + i}: ${line}`)
        .join('\n');
      return {
        filePath: file.path,
        startLine: start,
        endLine: end,
        totalLines: lines.length,
        slice: numbered,
      };
    }

    default:
      throw new Error(`Unknown MCP tool: ${toolName}`);
  }
}

/**
 * Creates a real `@modelcontextprotocol/sdk` Server instance for stdio or custom transports.
 */
export function createSdkMcpServerInstance(): Server {
  const server = new Server(
    {
      name: MCP_SERVER_INFO.name,
      version: MCP_SERVER_INFO.version,
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: REACHGUARD_MCP_TOOLS as unknown as Array<{
      name: string;
      description: string;
      inputSchema: { type: 'object'; properties: Record<string, unknown> };
    }>,
  }));

  server.setRequestHandler(CallToolRequestSchema, async (req) => {
    const result = await executeMcpToolLogic(
      req.params.name,
      (req.params.arguments as Record<string, unknown>) ?? {}
    );
    return {
      content: [{ type: 'text', text: JSON.stringify(result) }],
    };
  });

  return server;
}

export interface JsonRpcMcpRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: {
    name?: string;
    arguments?: Record<string, unknown>;
    _meta?: {
      'sentry-trace'?: string;
      baggage?: string;
      sessionId?: string;
      conversationId?: string;
      engineVersion?: EngineVersion;
    };
    [k: string]: unknown;
  };
}

/**
 * Handles standard Streamable HTTP JSON-RPC 2.0 MCP requests with full distributed
 * `Sentry.continueTrace` + native `op: "mcp.server"` spans (`@sentry/conventions@0.38.0`).
 */
export async function handleHttpMcpJsonRpc(params: {
  payload: JsonRpcMcpRequest;
  sentryTraceHeader?: string | null;
  baggageHeader?: string | null;
  mcpSessionId?: string | null;
  githubToken?: string;
}): Promise<Record<string, unknown>> {
  ensureServerSentryInitialized();

  const { payload } = params;
  const meta = payload.params?._meta;
  const sentryTrace = params.sentryTraceHeader || meta?.['sentry-trace'] || undefined;
  const baggage = params.baggageHeader || meta?.baggage || undefined;
  const sessionId = params.mcpSessionId || meta?.sessionId || 'mcp-stateless-http';
  const engineVer: EngineVersion = meta?.engineVersion || 'v3';

  return telemetryReleaseStorage.run(
    {
      engineVersion: engineVer,
      release: getReleaseForVersion(engineVer),
      environment: getEnvironmentForVersion(engineVer),
    },
    () =>
      Sentry.continueTrace({ sentryTrace, baggage }, async () => {
    if (meta?.conversationId) {
      Sentry.setConversationId(meta.conversationId);
    }

    const toolName = payload.params?.name || payload.method;

    return Sentry.startSpan(
      {
        op: 'mcp.server',
        name:
          payload.method === 'tools/call'
            ? `mcp.server tools/call ${toolName}`
            : `mcp.server ${payload.method}`,
        attributes: {
          'mcp.server.name': MCP_SERVER_INFO.name,
          'mcp.server.version': MCP_SERVER_INFO.version,
          'mcp.protocol.version': MCP_SERVER_INFO.protocolVersion,
          'mcp.transport': 'StreamableHTTP',
          'mcp.session.id': sessionId,
          ...(payload.id !== undefined && payload.id !== null
            ? { 'jsonrpc.request.id': String(payload.id) }
            : {}),
          ...(payload.method === 'tools/call' && payload.params?.name
            ? { 'gen_ai.tool.name': payload.params.name }
            : {}),
        },
      },
      async (span) => {
        try {
          if (payload.method === 'initialize') {
            return {
              jsonrpc: '2.0',
              id: payload.id ?? 1,
              result: {
                protocolVersion: MCP_SERVER_INFO.protocolVersion,
                capabilities: { tools: {} },
                serverInfo: {
                  name: MCP_SERVER_INFO.name,
                  version: MCP_SERVER_INFO.version,
                },
              },
            };
          }

          if (payload.method === 'tools/list') {
            return {
              jsonrpc: '2.0',
              id: payload.id ?? 1,
              result: {
                tools: REACHGUARD_MCP_TOOLS,
              },
            };
          }

          if (payload.method === 'tools/call') {
            const name = String(payload.params?.name ?? '');
            const args = (payload.params?.arguments ?? {}) as Record<string, unknown>;

            for (const [argKey, argVal] of Object.entries(args)) {
              if (argKey !== 'dependencies') {
                span.setAttribute(
                  `mcp.request.argument.${argKey}`,
                  scrubSensitiveText(JSON.stringify(argVal)).slice(0, 400)
                );
              }
            }

            const resultObj = await executeMcpToolLogic(name, args, params.githubToken);
            const serialized = JSON.stringify(resultObj);
            span.setAttribute('gen_ai.tool.call.result.size', Buffer.byteLength(serialized, 'utf8'));
            span.setAttribute(
              'gen_ai.tool.call.result',
              scrubSensitiveText(serialized.slice(0, 2000))
            );

            return {
              jsonrpc: '2.0',
              id: payload.id ?? 1,
              result: {
                content: [{ type: 'text', text: serialized }],
                isError: false,
              },
            };
          }

          return {
            jsonrpc: '2.0',
            id: payload.id ?? null,
            error: {
              code: -32601,
              message: `Unsupported MCP method: ${payload.method}`,
            },
          };
        } catch (err) {
          const message = err instanceof Error ? err.message : String(err);
          span.setAttribute('error.type', 'tool_error');
          span.setStatus({ code: 2, message });
          return {
            jsonrpc: '2.0',
            id: payload.id ?? null,
            result: {
              content: [{ type: 'text', text: JSON.stringify({ error: message }) }],
              isError: true,
            },
          };
        }
      }
    );
      })
  );
}
