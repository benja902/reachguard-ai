import fs from 'node:fs';
import path from 'node:path';
import * as Sentry from '@sentry/nextjs';
import { BENCHMARK_CORPUS } from '../src/lib/benchmark-corpus';
import { runFollowUpConversationTurn, runReachGuardAudit } from '../src/lib/agent-pipelines';
import { startStandaloneMcpHttpServer } from './standalone-mcp-server';
import type { AuditRunResponse, EngineVersion } from '../src/lib/types';

function loadEnvLocal() {
  const envPath = path.resolve(__dirname, '../.env.local');
  if (!fs.existsSync(envPath)) return;
  const content = fs.readFileSync(envPath, 'utf8');
  for (const line of content.split(/\r?\n/)) {
    const m = line.match(/^([A-Z0-9_]+)=(.*)$/);
    if (m && !process.env[m[1]]) {
      process.env[m[1]] = m[2].trim();
    }
  }
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function main() {
  loadEnvLocal();
  console.log('=== ReachGuard AI — Live 3-Release Sentry Agent Tracing Benchmark ===');

  // Spin up real standalone StreamableHTTP MCP Server so every tool call creates real distributed HTTP -> mcp.server spans!
  const mcpServer = await startStandaloneMcpHttpServer(0);
  console.log(`[MCP] Standalone StreamableHTTP Server started at ${mcpServer.url}`);

  const engines: EngineVersion[] = ['v1', 'v2', 'v3'];
  const allRuns: Record<EngineVersion, AuditRunResponse[]> = {
    v1: [],
    v2: [],
    v3: [],
  };

  for (const engine of engines) {
    console.log(`\n--- Executing ${engine.toUpperCase()} across ${BENCHMARK_CORPUS.length} ground-truth CVE scenarios ---`);
    for (const scenario of BENCHMARK_CORPUS) {
      const convId = `bench_${engine}_${scenario.id}_${Date.now().toString(36)}`;
      const res = await runReachGuardAudit({
        target: { mode: 'corpus', corpusCaseId: scenario.id },
        engineVersion: engine,
        conversationId: convId,
        mcpEndpointUrl: mcpServer.url,
      });
      allRuns[engine].push(res);
      const gt = res.groundTruthEvaluation;
      console.log(
        `  [${engine.toUpperCase()}] ${scenario.id.padEnd(32)} | verdict=${(res.findings[0]?.verdict ?? 'NONE').padEnd(21)} | match=${gt?.verdictMatched ? 'YES' : 'NO '} | falseSafe=${gt?.isSilentFalseSafe ? 'YES!' : 'no  '} | ${res.telemetry.durationMs}ms | tok=${res.telemetry.totalTokens} (think=${res.telemetry.reasoningTokens}) | trace=${res.telemetry.sentryTraceId.slice(0, 12)}`
      );
    }
    await Sentry.flush(3000);
  }

  // Run a 3-turn interactive follow-up session on `barrel-semver-redos` + `ip-ssrf-unpatched-trap`
  // so Sentry's Explore -> Conversations tab has rich multi-turn transcripts!
  console.log('\n--- Recording Multi-Turn Conversations in Sentry (Explore -> Conversations) ---');
  const sampleV3Run = allRuns.v3[0];
  if (sampleV3Run) {
    const q1 = 'Why did V1 baseline mark this repository as safe while V3 confirmed it exploitable?';
    const r1 = await runFollowUpConversationTurn({
      conversationId: sampleV3Run.telemetry.conversationId,
      question: q1,
      auditContext: {
        targetLabel: sampleV3Run.targetLabel,
        engineVersion: 'v3',
        findings: sampleV3Run.findings,
      },
      history: [],
    });
    console.log(`  [Turn 2] ${sampleV3Run.telemetry.conversationId} -> ${r1.durationMs}ms (${r1.tokensUsed} tok)`);

    const q2 = 'Give me the exact minimal upgrade verification steps so we do not break production.';
    const r2 = await runFollowUpConversationTurn({
      conversationId: sampleV3Run.telemetry.conversationId,
      question: q2,
      auditContext: {
        targetLabel: sampleV3Run.targetLabel,
        engineVersion: 'v3',
        findings: sampleV3Run.findings,
      },
      history: [
        { role: 'user', content: q1 },
        { role: 'assistant', content: r1.answer },
      ],
    });
    console.log(`  [Turn 3] ${sampleV3Run.telemetry.conversationId} -> ${r2.durationMs}ms (${r2.tokensUsed} tok)`);
  }

  // Also run 1 live GitHub repository audit (`expressjs/cors`) in V3
  console.log('\n--- Auditing Live Public GitHub Repository (expressjs/cors) ---');
  try {
    const ghRun = await runReachGuardAudit({
      target: { mode: 'github', repoSlug: 'expressjs/cors' },
      engineVersion: 'v3',
      conversationId: `live_gh_expressjs_cors_${Date.now().toString(36)}`,
      mcpEndpointUrl: mcpServer.url,
    });
    console.log(
      `  [LIVE GITHUB] ${ghRun.targetLabel} -> deps=${ghRun.dependenciesScanned}, vulns=${ghRun.vulnerabilitiesFound}, ${ghRun.telemetry.durationMs}ms, trace=${ghRun.telemetry.sentryTraceId}`
    );
  } catch (e) {
    console.warn('  [LIVE GITHUB] Skipped or rate-limited:', (e as Error).message);
  }

  await Sentry.flush(5000);
  await mcpServer.close();

  // Compute aggregate summary table
  const aggregates = engines.map((engine) => {
    const runs = allRuns[engine];
    const verdictMatches = runs.filter((r) => r.groundTruthEvaluation?.verdictMatched).length;
    const upgradeMatches = runs.filter((r) => r.groundTruthEvaluation?.upgradeMatched).length;
    const silentFalseSafeCount = runs.filter(
      (r) => r.groundTruthEvaluation?.isSilentFalseSafe
    ).length;
    const durations = runs.map((r) => r.telemetry.durationMs);
    const totalInputTokens = runs.reduce((s, r) => s + r.telemetry.inputTokens, 0);
    const totalOutputTokens = runs.reduce((s, r) => s + r.telemetry.outputTokens, 0);
    const totalReasoningTokens = runs.reduce((s, r) => s + r.telemetry.reasoningTokens, 0);
    const totalTokens = runs.reduce((s, r) => s + r.telemetry.totalTokens, 0);
    const totalCloudflareNeurons = runs.reduce((s, r) => s + r.telemetry.cloudflareNeurons, 0);
    const totalMcpCalls = runs.reduce((s, r) => s + r.telemetry.mcpHttpCalls, 0);
    const shadowCostUsd = runs.reduce((s, r) => s + r.telemetry.shadowMarketCostUsd, 0);

    return {
      engineVersion: engine,
      release: runs[0]?.telemetry.release ?? engine,
      casesRun: runs.length,
      verdictAccuracyPct: Math.round((verdictMatches / runs.length) * 1000) / 10,
      upgradeAccuracyPct: Math.round((upgradeMatches / runs.length) * 1000) / 10,
      silentFalseSafeCount,
      avgLatencyMs: Math.round(durations.reduce((a, b) => a + b, 0) / durations.length),
      p95LatencyMs: percentile(durations, 95),
      totalInputTokens,
      totalOutputTokens,
      totalReasoningTokens,
      totalTokens,
      totalCloudflareNeurons: Number(totalCloudflareNeurons.toFixed(2)),
      totalMcpCalls,
      shadowCostUsd: Number(shadowCostUsd.toFixed(5)),
    };
  });

  const report = {
    generatedAt: new Date().toISOString(),
    corpusSize: BENCHMARK_CORPUS.length,
    multiTurnConversationId: sampleV3Run?.telemetry.conversationId ?? null,
    aggregates,
    cases: BENCHMARK_CORPUS.map((c, idx) => ({
      id: c.id,
      category: c.category,
      primaryPackage: c.primaryPackage,
      expectedVerdict: c.expectedVerdict,
      expectedUpgradeStatus: c.expectedUpgradeStatus,
      v1: {
        verdict: allRuns.v1[idx]?.findings[0]?.verdict ?? 'NONE',
        matched: allRuns.v1[idx]?.groundTruthEvaluation?.verdictMatched ?? false,
        falseSafe: allRuns.v1[idx]?.groundTruthEvaluation?.isSilentFalseSafe ?? false,
        durationMs: allRuns.v1[idx]?.telemetry.durationMs ?? 0,
        tokens: allRuns.v1[idx]?.telemetry.totalTokens ?? 0,
        traceId: allRuns.v1[idx]?.telemetry.sentryTraceId ?? '',
      },
      v2: {
        verdict: allRuns.v2[idx]?.findings[0]?.verdict ?? 'NONE',
        matched: allRuns.v2[idx]?.groundTruthEvaluation?.verdictMatched ?? false,
        falseSafe: allRuns.v2[idx]?.groundTruthEvaluation?.isSilentFalseSafe ?? false,
        durationMs: allRuns.v2[idx]?.telemetry.durationMs ?? 0,
        tokens: allRuns.v2[idx]?.telemetry.totalTokens ?? 0,
        traceId: allRuns.v2[idx]?.telemetry.sentryTraceId ?? '',
      },
      v3: {
        verdict: allRuns.v3[idx]?.findings[0]?.verdict ?? 'NONE',
        matched: allRuns.v3[idx]?.groundTruthEvaluation?.verdictMatched ?? false,
        falseSafe: allRuns.v3[idx]?.groundTruthEvaluation?.isSilentFalseSafe ?? false,
        durationMs: allRuns.v3[idx]?.telemetry.durationMs ?? 0,
        tokens: allRuns.v3[idx]?.telemetry.totalTokens ?? 0,
        traceId: allRuns.v3[idx]?.telemetry.sentryTraceId ?? '',
      },
    })),
  };

  const outPath = path.resolve(__dirname, '../src/data/latest-benchmark-report.json');
  fs.writeFileSync(outPath, JSON.stringify(report, null, 2), 'utf8');
  console.log('\n=== AGGREGATE BENCHMARK SUMMARY ===');
  console.table(aggregates);
  console.log(`Saved empirical benchmark report to ${outPath}`);
}

main().catch((err) => {
  console.error('Benchmark failed:', err);
  process.exit(1);
});
