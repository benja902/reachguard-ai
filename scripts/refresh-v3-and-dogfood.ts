import fs from 'node:fs';
import path from 'node:path';
import * as Sentry from '@sentry/nextjs';
import { BENCHMARK_CORPUS } from '../src/lib/benchmark-corpus';
import { runReachGuardAudit } from '../src/lib/agent-pipelines';
import { startStandaloneMcpHttpServer } from './standalone-mcp-server';
import { extractDependenciesFromPackageJson, queryLiveOsvAdvisories } from '../src/lib/external-intel';
import { analyzePackageExposureAst } from '../src/lib/ast-analyzer';
import type { AuditRunResponse, RepoFile } from '../src/lib/types';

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

function collectLocalJsTsFiles(rootDir: string, maxFiles = 25): RepoFile[] {
  const out: RepoFile[] = [];
  function walk(dir: string) {
    if (out.length >= maxFiles || !fs.existsSync(dir)) return;
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (out.length >= maxFiles) break;
      if (
        ent.name === 'node_modules' ||
        ent.name === '.git' ||
        ent.name === 'dist' ||
        ent.name === 'build' ||
        ent.name === '.next'
      ) {
        continue;
      }
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        walk(full);
      } else if (/\.[cm]?[jt]sx?$/i.test(ent.name) && !ent.name.endsWith('.d.ts')) {
        const stat = fs.statSync(full);
        if (stat.size < 70_000) {
          out.push({
            path: path.relative(rootDir, full).replace(/\\/g, '/'),
            content: fs.readFileSync(full, 'utf8'),
          });
        }
      }
    }
  }
  walk(rootDir);
  return out;
}

async function main() {
  loadEnvLocal();
  const reportPath = path.resolve(__dirname, '../src/data/latest-benchmark-report.json');
  const existing = JSON.parse(fs.readFileSync(reportPath, 'utf8'));

  const mcpServer = await startStandaloneMcpHttpServer(0);
  console.log(`[MCP] Started at ${mcpServer.url} — Re-verifying V3 after OSV backport & symbol-filter fix...`);

  const v3Runs: AuditRunResponse[] = [];
  for (const scenario of BENCHMARK_CORPUS) {
    const convId = `bench_v3_fixed_${scenario.id}_${Date.now().toString(36)}`;
    const res = await runReachGuardAudit({
      target: { mode: 'corpus', corpusCaseId: scenario.id },
      engineVersion: 'v3',
      conversationId: convId,
      mcpEndpointUrl: mcpServer.url,
    });
    v3Runs.push(res);
    const gt = res.groundTruthEvaluation;
    console.log(
      `  [V3-FIXED] ${scenario.id.padEnd(32)} | verdict=${(res.findings[0]?.verdict ?? 'NONE').padEnd(21)} | vMatch=${gt?.verdictMatched ? 'YES' : 'NO '} | uMatch=${gt?.upgradeMatched ? 'YES' : 'NO '} | ${res.telemetry.durationMs}ms | tok=${res.telemetry.totalTokens} | trace=${res.telemetry.sentryTraceId.slice(0, 12)}`
    );
  }

  // Update V3 aggregate & case entries in latest-benchmark-report.json
  const durations = v3Runs.map((r) => r.telemetry.durationMs);
  const v3Agg = {
    engineVersion: 'v3',
    release: 'reachguard@3.0.0-optimized',
    casesRun: v3Runs.length,
    verdictAccuracyPct:
      Math.round(
        (v3Runs.filter((r) => r.groundTruthEvaluation?.verdictMatched).length / v3Runs.length) *
          1000
      ) / 10,
    upgradeAccuracyPct:
      Math.round(
        (v3Runs.filter((r) => r.groundTruthEvaluation?.upgradeMatched).length / v3Runs.length) *
          1000
      ) / 10,
    silentFalseSafeCount: v3Runs.filter((r) => r.groundTruthEvaluation?.isSilentFalseSafe).length,
    avgLatencyMs: Math.round(durations.reduce((a, b) => a + b, 0) / durations.length),
    p95LatencyMs: percentile(durations, 95),
    totalInputTokens: v3Runs.reduce((s, r) => s + r.telemetry.inputTokens, 0),
    totalOutputTokens: v3Runs.reduce((s, r) => s + r.telemetry.outputTokens, 0),
    totalReasoningTokens: v3Runs.reduce((s, r) => s + r.telemetry.reasoningTokens, 0),
    totalTokens: v3Runs.reduce((s, r) => s + r.telemetry.totalTokens, 0),
    totalCloudflareNeurons: Number(
      v3Runs.reduce((s, r) => s + r.telemetry.cloudflareNeurons, 0).toFixed(2)
    ),
    totalMcpCalls: v3Runs.reduce((s, r) => s + r.telemetry.mcpHttpCalls, 0),
    shadowCostUsd: Number(
      v3Runs.reduce((s, r) => s + r.telemetry.shadowMarketCostUsd, 0).toFixed(5)
    ),
  };

  existing.generatedAt = new Date().toISOString();
  existing.aggregates[2] = v3Agg;
  existing.cases = existing.cases.map((c: Record<string, unknown>, idx: number) => ({
    ...c,
    v3: {
      verdict: v3Runs[idx]?.findings[0]?.verdict ?? 'NONE',
      matched: v3Runs[idx]?.groundTruthEvaluation?.verdictMatched ?? false,
      falseSafe: v3Runs[idx]?.groundTruthEvaluation?.isSilentFalseSafe ?? false,
      durationMs: v3Runs[idx]?.telemetry.durationMs ?? 0,
      tokens: v3Runs[idx]?.telemetry.totalTokens ?? 0,
      traceId: v3Runs[idx]?.telemetry.sentryTraceId ?? '',
    },
  }));

  // Dogfooding scan on user's real local JS/TS apps (metadata & OSV/AST verdicts only — zero private code persisted!)
  console.log('\n--- Dogfooding on Local Production Repositories (OSV + TypeScript AST) ---');
  const localApps = [
    { label: 'urbes-signal (Astro + GSAP)', dir: 'D:\\urbes-premium-web' },
    { label: 'sigep (React 19 + Vite + Supabase)', dir: 'D:\\sigep' },
    { label: 'pos-ventas (React + Vite + Firebase)', dir: 'D:\\pos-ventas-18-06-2025-main' },
  ];
  const dogfoodResults = [];
  for (const app of localApps) {
    const pkgPath = path.join(app.dir, 'package.json');
    if (!fs.existsSync(pkgPath)) continue;
    const pkgJson = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const deps = extractDependenciesFromPackageJson(pkgJson, true);
    const files = collectLocalJsTsFiles(app.dir, 25);
    const osv = await queryLiveOsvAdvisories({
      dependencies: deps,
      batchMode: true,
      includeRawBloat: false,
    });
    const byPkg = new Map<string, (typeof osv.advisories)[0]>();
    for (const a of osv.advisories) {
      if (!byPkg.has(a.packageName)) byPkg.set(a.packageName, a);
    }
    const breakdown = Array.from(byPkg.values()).map((adv) => {
      const depInfo = deps.find((d) => d.name === adv.packageName);
      const ast = analyzePackageExposureAst(
        adv.packageName,
        adv.vulnerableSymbols,
        files,
        depInfo?.scope ?? 'dependencies'
      );
      return {
        package: `${adv.packageName}@${adv.installedVersion}`,
        advisory: adv.id,
        severity: adv.severityLevel,
        verdict: ast.deterministicHint,
        fixedVersion: adv.fixedVersion,
      };
    });
    console.log(
      `  [DOGFOOD] ${app.label}: deps=${deps.length}, filesScanned=${files.length}, advisories=${osv.advisories.length} (${byPkg.size} pkgs)`,
      breakdown
    );
    dogfoodResults.push({
      project: app.label,
      dependenciesScanned: deps.length,
      filesScanned: files.length,
      totalAdvisories: osv.advisories.length,
      packagesWithAdvisories: breakdown,
    });
  }

  existing.realWorldDogfooding = dogfoodResults;
  fs.writeFileSync(reportPath, JSON.stringify(existing, null, 2), 'utf8');

  await Sentry.flush(4000);
  await mcpServer.close();
  console.log('\n=== UPDATED AGGREGATE BENCHMARK TABLE ===');
  console.table(existing.aggregates);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
