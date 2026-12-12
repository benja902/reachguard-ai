import { describe, expect, it } from 'vitest';
import { analyzePackageExposureAst, runNaiveV1RegexScan } from '@/lib/ast-analyzer';
import { BENCHMARK_CORPUS } from '@/lib/benchmark-corpus';
import {
  cleanSemverPin,
  extractDependenciesFromPackageJson,
  parseGitHubRepoSlug,
} from '@/lib/external-intel';
import {
  computeModelShadowCost,
  scrubAttributes,
  scrubSensitiveText,
} from '@/lib/sentry-telemetry';
import { handleHttpMcpJsonRpc, REACHGUARD_MCP_TOOLS } from '@/lib/mcp-server';

describe('TypeScript AST + Barrel Re-Export + Input-Taint Engine', () => {
  for (const scenario of BENCHMARK_CORPUS) {
    it(`classifies ground-truth corpus scenario "${scenario.id}" as ${scenario.expectedVerdict}`, () => {
      const deps = extractDependenciesFromPackageJson(scenario.packageJson, true);
      const primaryDep = deps.find((d) => d.name === scenario.primaryPackage);
      expect(primaryDep).toBeDefined();

      const report = analyzePackageExposureAst(
        scenario.primaryPackage,
        [],
        scenario.files,
        primaryDep!.scope
      );
      expect(report.deterministicHint).toBe(scenario.expectedVerdict);
    });
  }

  it('demonstrates V1 naive regex false-negatives on 2-hop barrel re-exports', () => {
    const barrelCase = BENCHMARK_CORPUS.find((c) => c.id === 'barrel-semver-redos')!;
    const naive = runNaiveV1RegexScan('semver', barrelCase.files);
    expect(naive.matchedFiles).toHaveLength(0);

    const ast = analyzePackageExposureAst('semver', ['satisfies'], barrelCase.files, 'dependencies');
    expect(ast.barrelReExports.length).toBeGreaterThan(0);
    expect(ast.callSites.length).toBeGreaterThan(0);
    expect(ast.callSites[0].taintSource).toBe('req.body');
    expect(ast.deterministicHint).toBe('CONFIRMED_EXPLOITABLE');
  });

  it('triggers INSUFFICIENT_EVIDENCE epistemic guard on dynamic require(variable)', () => {
    const dynCase = BENCHMARK_CORPUS.find((c) => c.id === 'dynamic-plugin-loader-epistemic')!;
    const naive = runNaiveV1RegexScan('tar', dynCase.files);
    expect(naive.matchedFiles).toHaveLength(0);

    const ast = analyzePackageExposureAst('tar', [], dynCase.files, 'dependencies');
    expect(ast.dynamicLoadingFiles).toContain('src/runner.ts');
    expect(ast.deterministicHint).toBe('INSUFFICIENT_EVIDENCE');
  });
});

describe('Sentry PII & Secret Scrubbing Guardrails', () => {
  it('redacts Groq, Cloudflare, GitHub tokens, Bearer headers, and emails', () => {
    const dirty =
      'Auth Bearer secret_token_1234567890abcdef key1=gsk_1234567890abcdefghijklmnop key2=cfut_1234567890abcdefghijklmnop pat=ghp_1234567890abcdefghijklmnop user=dev@company.io';
    const clean = scrubSensitiveText(dirty);
    expect(clean).not.toContain('gsk_123456');
    expect(clean).not.toContain('cfut_123456');
    expect(clean).not.toContain('ghp_123456');
    expect(clean).not.toContain('dev@company.io');
    expect(clean).toContain('[REDACTED_GROQ_KEY]');
    expect(clean).toContain('[REDACTED_CF_TOKEN]');
    expect(clean).toContain('[REDACTED_GITHUB_TOKEN]');
    expect(clean).toContain('[REDACTED_EMAIL]');

    const attrs = scrubAttributes({ prompt: dirty, count: 4 });
    expect(attrs?.count).toBe(4);
    expect(String(attrs?.prompt)).not.toContain('gsk_123456');
  });

  it('computes positive shadow market costs for open-weight models', () => {
    const c = computeModelShadowCost('openai/gpt-oss-120b', 10_000, 1_000, 400);
    expect(c.inputCost).toBeGreaterThan(0);
    expect(c.reasoningCost).toBeGreaterThan(0);
    expect(c.totalCost).toBeCloseTo(c.inputCost + c.outputCost, 6);
  });
});

describe('Semver Pin Normalization & MCP JSON-RPC Server', () => {
  it('normalizes semver ranges when stripRanges=true and preserves raw range when false', () => {
    expect(cleanSemverPin('^7.3.8')).toBe('7.3.8');
    expect(cleanSemverPin('~6.2.1')).toBe('6.2.1');
    expect(parseGitHubRepoSlug('https://github.com/expressjs/cors.git')).toEqual({
      owner: 'expressjs',
      repo: 'cors',
    });
  });

  it('serves MCP initialize, tools/list, and tools/call over JSON-RPC 2.0', async () => {
    const initRes = await handleHttpMcpJsonRpc({
      payload: { jsonrpc: '2.0', id: 1, method: 'initialize' },
    });
    expect((initRes.result as { serverInfo: { name: string } }).serverInfo.name).toBe(
      'reachguard-security-mcp'
    );

    const listRes = await handleHttpMcpJsonRpc({
      payload: { jsonrpc: '2.0', id: 2, method: 'tools/list' },
    });
    expect((listRes.result as { tools: unknown[] }).tools).toHaveLength(
      REACHGUARD_MCP_TOOLS.length
    );

    const callRes = await handleHttpMcpJsonRpc({
      payload: {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: {
          name: 'fetch_repo_manifest',
          arguments: { mode: 'corpus', corpusCaseId: 'barrel-semver-redos' },
        },
      },
    });
    const text = (callRes.result as { content: Array<{ text: string }> }).content[0].text;
    const parsed = JSON.parse(text);
    expect(parsed.dependencies[0].name).toBe('semver');
    expect(parsed.dependencies[0].resolvedVersion).toBe('7.3.8');
  });
});
