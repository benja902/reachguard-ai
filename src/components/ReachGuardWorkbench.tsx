'use client';

import React, { useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  GitBranch,
  Activity,
  Layers,
  MessageSquare,
  Play,
  GitCompare,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Terminal,
  Send,
  BarChart3,
} from 'lucide-react';
import { BENCHMARK_CORPUS, LIVE_GITHUB_PRESETS } from '@/lib/benchmark-corpus';
import type { AuditRunResponse, EngineVersion, ExposureVerdict } from '@/lib/types';
import latestBenchmarkReport from '@/data/latest-benchmark-report.json';

interface BenchmarkAggregateEntry {
  engineVersion: EngineVersion;
  release: string;
  casesRun: number;
  verdictAccuracyPct: number;
  upgradeAccuracyPct: number;
  silentFalseSafeCount: number;
  avgLatencyMs: number;
  p95LatencyMs: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  totalReasoningTokens: number;
  totalTokens: number;
  totalCloudflareNeurons: number;
  totalMcpCalls: number;
  shadowCostUsd: number;
}

function verdictBadgeClass(verdict: ExposureVerdict): string {
  switch (verdict) {
    case 'CONFIRMED_EXPLOITABLE':
      return 'rg-badge critical';
    case 'INSUFFICIENT_EVIDENCE':
      return 'rg-badge warn';
    case 'REACHABLE_STATIC_SAFE':
    case 'VERIFIED_UNREACHABLE':
      return 'rg-badge verified';
    case 'DEV_OR_TEST_ONLY':
      return 'rg-badge neutral';
  }
}

function renderFormattedInline(line: string): React.ReactNode[] {
  const tokens = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return tokens.map((tok, i) => {
    if (tok.startsWith('**') && tok.endsWith('**')) {
      return <strong key={i}>{tok.slice(2, -2)}</strong>;
    }
    if (tok.startsWith('`') && tok.endsWith('`')) {
      return (
        <code key={i} className="rg-inline-code">
          {tok.slice(1, -1)}
        </code>
      );
    }
    return <React.Fragment key={i}>{tok}</React.Fragment>;
  });
}

function renderMarkdownBlocks(text: string): React.ReactNode {
  const lines = text.split(/\r?\n/);
  return lines.map((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed) return <div key={idx} style={{ height: 6 }} />;
    const bulletMatch = trimmed.match(/^[-*]\s+(.*)$/);
    if (bulletMatch) {
      return (
        <div key={idx} style={{ display: 'flex', gap: 7, marginTop: 3 }}>
          <span style={{ color: 'var(--accent-cobalt)', fontWeight: 700 }}>•</span>
          <span>{renderFormattedInline(bulletMatch[1])}</span>
        </div>
      );
    }
    return (
      <div key={idx} style={{ marginTop: idx > 0 ? 3 : 0 }}>
        {renderFormattedInline(rawLine)}
      </div>
    );
  });
}

export default function ReachGuardWorkbench() {
  const [activeTab, setActiveTab] = useState<'workbench' | 'benchmark'>('workbench');
  const [sourceMode, setSourceMode] = useState<'corpus' | 'github'>('corpus');
  const [selectedCorpusId, setSelectedCorpusId] = useState<string>(BENCHMARK_CORPUS[0].id);
  const [githubSlug, setGithubSlug] = useState<string>(LIVE_GITHUB_PRESETS[0].repoSlug);
  const [selectedEngine, setSelectedEngine] = useState<EngineVersion>('v3');

  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [loadingStageText, setLoadingStageText] = useState<string>('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const [singleResult, setSingleResult] = useState<AuditRunResponse | null>(null);
  const [comparisonResults, setComparisonResults] = useState<AuditRunResponse[] | null>(null);
  const [inspectedComparisonEngine, setInspectedComparisonEngine] =
    useState<EngineVersion>('v3');

  // Multi-turn Sentry Conversations state
  const [chatHistory, setChatHistory] = useState<
    Array<{
      role: 'user' | 'assistant';
      content: string;
      reasoning?: string;
      traceId?: string;
      model?: string;
    }>
  >([]);
  const [chatInput, setChatInput] = useState<string>('');
  const [isChatLoading, setIsChatLoading] = useState<boolean>(false);

  const activeCorpusCase = BENCHMARK_CORPUS.find((c) => c.id === selectedCorpusId);

  const displayedAudit: AuditRunResponse | null = comparisonResults
    ? comparisonResults.find((r) => r.engineVersion === inspectedComparisonEngine) ??
      comparisonResults[comparisonResults.length - 1] ??
      null
    : singleResult;

  async function executeSingleAudit() {
    setIsLoading(true);
    setErrorMessage(null);
    setComparisonResults(null);
    setChatHistory([]);
    setLoadingStageText(
      `Running ${selectedEngine.toUpperCase()} pipeline + distributed MCP tools -> emitting spans to Sentry...`
    );

    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          engineVersion: selectedEngine,
          target:
            sourceMode === 'corpus'
              ? { mode: 'corpus', corpusCaseId: selectedCorpusId }
              : { mode: 'github', repoSlug: githubSlug },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setSingleResult(data.result as AuditRunResponse);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setIsLoading(false);
      setLoadingStageText('');
    }
  }

  async function executeThreeVersionComparison() {
    setIsLoading(true);
    setErrorMessage(null);
    setSingleResult(null);
    setChatHistory([]);
    setLoadingStageText(
      'Executing V1 (Baseline) -> V2 (Verified) -> V3 (Optimized) sequentially against live OSV.dev, npm & MCP...'
    );

    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          compareAllVersions: true,
          target:
            sourceMode === 'corpus'
              ? { mode: 'corpus', corpusCaseId: selectedCorpusId }
              : { mode: 'github', repoSlug: githubSlug },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      setComparisonResults(data.results as AuditRunResponse[]);
      setInspectedComparisonEngine('v3');
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setIsLoading(false);
      setLoadingStageText('');
    }
  }

  async function sendConversationQuestion(presetQuestion?: string) {
    if (!displayedAudit) return;
    const q = (presetQuestion ?? chatInput).trim();
    if (!q) return;

    const nextHistory = [...chatHistory, { role: 'user' as const, content: q }];
    setChatHistory(nextHistory);
    if (!presetQuestion) setChatInput('');
    setIsChatLoading(true);

    try {
      const res = await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          conversationId: displayedAudit.telemetry.conversationId,
          question: q,
          auditContext: {
            targetLabel: displayedAudit.targetLabel,
            engineVersion: displayedAudit.engineVersion,
            findings: displayedAudit.findings,
          },
          history: chatHistory.map((m) => ({ role: m.role, content: m.content })),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

      setChatHistory([
        ...nextHistory,
        {
          role: 'assistant',
          content: data.answer,
          reasoning: data.reasoning,
          traceId: data.sentryTraceId,
          model: data.modelUsed,
        },
      ]);
    } catch (err) {
      setChatHistory([
        ...nextHistory,
        {
          role: 'assistant',
          content: `Conversation request failed: ${err instanceof Error ? err.message : String(err)}`,
        },
      ]);
    } finally {
      setIsChatLoading(false);
    }
  }

  const benchmarkAggregates = (latestBenchmarkReport.aggregates ??
    null) as BenchmarkAggregateEntry[] | null;

  return (
    <div>
      <header className="rg-header">
        <div className="rg-header-inner">
          <div className="rg-brand-row">
            <div className="rg-brand-mark" aria-hidden="true">
              <ShieldCheck size={22} strokeWidth={1.85} />
            </div>
            <div>
              <h1 className="rg-title">ReachGuard AI</h1>
              <p className="rg-subtitle">
                Self-Verifying JS/TS Exploitability &amp; Breaking-Change Auditor · Sentry Agent
                Tracing + MCP
              </p>
            </div>
          </div>

          <div className="rg-header-badges">
            <span className="rg-chip-navy">
              <Layers size={14} />3 Specialized Agents + Epistemic Gate
            </span>
            <span className="rg-chip-navy">
              <Cpu size={14} />
              Cloudflare Workers AI + Groq Open-Weight
            </span>
            <span className="rg-chip-navy">
              <Activity size={14} />
              $0.00 Free-Tier Quota Sharding
            </span>
          </div>
        </div>
      </header>

      <main className="rg-main">
        <nav className="rg-top-tabs" aria-label="Workspace Views">
          <button
            type="button"
            className={`rg-tab-btn ${activeTab === 'workbench' ? 'active' : ''}`}
            onClick={() => setActiveTab('workbench')}
          >
            <Terminal size={16} />
            Live Security &amp; Sentry Trace Workbench
          </button>
          <button
            type="button"
            className={`rg-tab-btn ${activeTab === 'benchmark' ? 'active' : ''}`}
            onClick={() => setActiveTab('benchmark')}
          >
            <BarChart3 size={16} />
            12-Case Ground-Truth Benchmark (V1 vs V2 vs V3)
          </button>
        </nav>

        {activeTab === 'workbench' && (
          <>
            <section className="rg-panel" aria-labelledby="audit-target-heading">
              <div className="rg-panel-header">
                <h2 id="audit-target-heading" className="rg-panel-title">
                  Configure Audit Target &amp; Agent Engine Architecture
                </h2>
                <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--ink-muted)' }}>
                  MCP Endpoint: POST /api/mcp (sentry-trace + baggage)
                </span>
              </div>

              <div className="rg-control-grid">
                <div>
                  <div className="rg-source-toggle" role="tablist" aria-label="Target Source Mode">
                    <button
                      type="button"
                      className={sourceMode === 'corpus' ? 'active' : ''}
                      onClick={() => setSourceMode('corpus')}
                    >
                      Verified CVE Failure Scenarios (12)
                    </button>
                    <button
                      type="button"
                      className={sourceMode === 'github' ? 'active' : ''}
                      onClick={() => setSourceMode('github')}
                    >
                      Live Public GitHub Repository
                    </button>
                  </div>

                  {sourceMode === 'corpus' ? (
                    <div>
                      <label htmlFor="corpus-select" className="rg-field-label">
                        Select Real-World npm Advisory &amp; Codebase Scenario (Live OSV.dev + npm
                        Queries)
                      </label>
                      <select
                        id="corpus-select"
                        className="rg-select"
                        value={selectedCorpusId}
                        onChange={(e) => setSelectedCorpusId(e.target.value)}
                      >
                        {BENCHMARK_CORPUS.map((c) => (
                          <option key={c.id} value={c.id}>
                            [{c.category}] {c.title}
                          </option>
                        ))}
                      </select>

                      {activeCorpusCase && (
                        <div
                          style={{
                            marginTop: 10,
                            padding: '10px 12px',
                            borderRadius: 8,
                            background: '#f7f9fc',
                            border: '1px solid var(--line-hairline)',
                            fontSize: '0.83rem',
                            color: 'var(--ink-secondary)',
                          }}
                        >
                          <div style={{ marginBottom: 6 }}>{activeCorpusCase.description}</div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                            <span className="rg-badge neutral mono">
                              pkg: {activeCorpusCase.primaryPackage}
                            </span>
                            <span className={verdictBadgeClass(activeCorpusCase.expectedVerdict)}>
                              Ground Truth: {activeCorpusCase.expectedVerdict}
                            </span>
                            <span className="rg-badge neutral">
                              Upgrade Truth: {activeCorpusCase.expectedUpgradeStatus}
                            </span>
                          </div>
                        </div>
                      )}
                    </div>
                  ) : (
                    <div>
                      <label htmlFor="gh-input" className="rg-field-label">
                        GitHub Repository (owner/repo or full URL containing package.json)
                      </label>
                      <input
                        id="gh-input"
                        type="text"
                        className="rg-input mono"
                        value={githubSlug}
                        placeholder="e.g. expressjs/cors or https://github.com/owner/repo"
                        onChange={(e) => setGithubSlug(e.target.value)}
                      />
                      <div
                        style={{
                          display: 'flex',
                          flexWrap: 'wrap',
                          gap: 6,
                          marginTop: 8,
                        }}
                      >
                        {LIVE_GITHUB_PRESETS.map((p) => (
                          <button
                            key={p.repoSlug}
                            type="button"
                            onClick={() => setGithubSlug(p.repoSlug)}
                            style={{
                              padding: '4px 9px',
                              borderRadius: 6,
                              border: '1px solid var(--line-hairline)',
                              background: githubSlug === p.repoSlug ? '#e7f0fd' : '#ffffff',
                              fontSize: '0.78rem',
                              cursor: 'pointer',
                            }}
                          >
                            <GitBranch
                              size={12}
                              style={{ verticalAlign: 'middle', marginRight: 4 }}
                            />
                            {p.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  )}
                </div>

                <div>
                  <span className="rg-field-label">
                    Select Agent Architecture Release (Tracked as Sentry Releases)
                  </span>
                  <div className="rg-engine-strip">
                    <button
                      type="button"
                      className={`rg-engine-option ${selectedEngine === 'v1' ? 'selected' : ''}`}
                      onClick={() => setSelectedEngine('v1')}
                    >
                      <div className="rg-engine-name">
                        <span>V1 · Baseline</span>
                      </div>
                      <div className="rg-engine-desc">
                        Single agent, raw semver &amp; OSV bloat, shallow grep (silent False-Safes).
                      </div>
                    </button>

                    <button
                      type="button"
                      className={`rg-engine-option ${selectedEngine === 'v2' ? 'selected' : ''}`}
                      onClick={() => setSelectedEngine('v2')}
                    >
                      <div className="rg-engine-name">
                        <span>V2 · Verified</span>
                      </div>
                      <div className="rg-engine-desc">
                        3-agent AST gate fixes accuracy, but bloats tokens &amp; Groq 8K TPM latency.
                      </div>
                    </button>

                    <button
                      type="button"
                      className={`rg-engine-option ${selectedEngine === 'v3' ? 'selected' : ''}`}
                      onClick={() => setSelectedEngine('v3')}
                    >
                      <div className="rg-engine-name">
                        <span>V3 · Optimized</span>
                      </div>
                      <div className="rg-engine-desc">
                        CF + Groq sharded models, parallel MCP &amp; compact EvidencePackets.
                      </div>
                    </button>
                  </div>

                  <div className="rg-action-row">
                    <button
                      type="button"
                      className="rg-btn-primary"
                      disabled={isLoading}
                      onClick={executeSingleAudit}
                    >
                      <Play size={16} />
                      Run {selectedEngine.toUpperCase()} Audit
                    </button>
                    <button
                      type="button"
                      className="rg-btn-secondary"
                      disabled={isLoading}
                      onClick={executeThreeVersionComparison}
                    >
                      <GitCompare size={16} />
                      Compare V1 vs V2 vs V3 Live
                    </button>
                  </div>
                </div>
              </div>

              {isLoading && (
                <div
                  role="status"
                  style={{
                    marginTop: 14,
                    padding: '10px 14px',
                    borderRadius: 8,
                    background: 'var(--accent-cobalt-tint)',
                    color: 'var(--accent-cobalt)',
                    fontWeight: 600,
                    fontSize: '0.86rem',
                  }}
                >
                  {loadingStageText}
                </div>
              )}

              {errorMessage && (
                <div
                  role="alert"
                  style={{
                    marginTop: 14,
                    padding: '10px 14px',
                    borderRadius: 8,
                    background: 'var(--state-critical-bg)',
                    border: '1px solid var(--state-critical-border)',
                    color: 'var(--state-critical)',
                    fontSize: '0.86rem',
                  }}
                >
                  <strong>Audit Failed:</strong> {errorMessage}
                </div>
              )}
            </section>

            {/* Side-by-Side V1 -> V2 -> V3 Live Comparison Table */}
            {comparisonResults && comparisonResults.length > 0 && (
              <section className="rg-panel" aria-labelledby="live-compare-heading">
                <div className="rg-panel-header">
                  <h2 id="live-compare-heading" className="rg-panel-title">
                    Live Three-Release Telemetry Comparison ({comparisonResults[0].targetLabel})
                  </h2>
                  <span style={{ fontSize: '0.81rem', color: 'var(--ink-secondary)' }}>
                    Click any row to inspect its full findings, Sentry trace waterfall, and
                    conversation below
                  </span>
                </div>

                <div className="rg-table-wrap">
                  <table className="rg-table tabular">
                    <thead>
                      <tr>
                        <th>Sentry Release</th>
                        <th>Primary Verdict</th>
                        <th>Ground Truth</th>
                        <th>Duration</th>
                        <th>Input / Output / Reasoning</th>
                        <th>CF Neurons / Groq TPM</th>
                        <th>MCP Calls</th>
                        <th>Actual / Shadow Cost</th>
                      </tr>
                    </thead>
                    <tbody>
                      {comparisonResults.map((r) => {
                        const primary = r.findings[0];
                        const isSelected = r.engineVersion === inspectedComparisonEngine;
                        return (
                          <tr
                            key={r.engineVersion}
                            onClick={() => setInspectedComparisonEngine(r.engineVersion)}
                            style={{
                              cursor: 'pointer',
                              background: isSelected ? '#eef4fd' : undefined,
                            }}
                          >
                            <td className="mono" style={{ fontWeight: 700 }}>
                              {r.telemetry.release}
                            </td>
                            <td>
                              {primary ? (
                                <span className={verdictBadgeClass(primary.verdict)}>
                                  {primary.verdict}
                                </span>
                              ) : (
                                <span className="rg-badge verified">0 Advisories</span>
                              )}
                            </td>
                            <td>
                              {r.groundTruthEvaluation ? (
                                r.groundTruthEvaluation.isSilentFalseSafe ? (
                                  <span className="rg-badge critical">
                                    <AlertTriangle size={12} /> SILENT FALSE-SAFE
                                  </span>
                                ) : r.groundTruthEvaluation.verdictMatched &&
                                  r.groundTruthEvaluation.upgradeMatched ? (
                                  <span className="rg-badge verified">
                                    <CheckCircle2 size={12} /> Exact Match
                                  </span>
                                ) : (
                                  <span className="rg-badge warn">Partial Mismatch</span>
                                )
                              ) : (
                                <span className="rg-badge neutral">Live GitHub</span>
                              )}
                            </td>
                            <td className="mono">{r.telemetry.durationMs.toLocaleString()} ms</td>
                            <td className="mono">
                              {r.telemetry.inputTokens.toLocaleString()} in /{' '}
                              {r.telemetry.outputTokens.toLocaleString()} out (
                              {r.telemetry.reasoningTokens} think)
                            </td>
                            <td className="mono">
                              {r.telemetry.cloudflareNeurons} N · {r.telemetry.groqPeakTpmUtilizationPct}
                              % TPM
                            </td>
                            <td className="mono">{r.telemetry.mcpHttpCalls}</td>
                            <td className="mono">
                              $0.00 (${r.telemetry.shadowMarketCostUsd.toFixed(5)})
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </section>
            )}

            {/* Active Run Inspection: Left = Adversarial Evidence & Patches + Quota Architecture, Right = Sentry Trace Waterfall + Multi-Turn Conversations */}
            {displayedAudit && (
              <div className="rg-results-grid">
                <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                <section className="rg-panel" aria-labelledby="findings-heading">
                  <div className="rg-panel-header">
                    <h2 id="findings-heading" className="rg-panel-title">
                      Verified Security Findings — {displayedAudit.targetLabel} (
                      {displayedAudit.engineVersion.toUpperCase()})
                    </h2>
                    <span className="rg-badge neutral mono">
                      {displayedAudit.dependenciesScanned} deps · {displayedAudit.vulnerabilitiesFound}{' '}
                      advisories
                    </span>
                  </div>

                  <p
                    style={{
                      margin: '0 0 16px',
                      fontSize: '0.9rem',
                      color: 'var(--ink-secondary)',
                    }}
                  >
                    {displayedAudit.executiveSummary}
                  </p>

                  {displayedAudit.groundTruthEvaluation?.isSilentFalseSafe && (
                    <div
                      style={{
                        marginBottom: 14,
                        padding: '12px 14px',
                        borderRadius: 10,
                        background: 'var(--state-critical-bg)',
                        border: '1px solid var(--state-critical-border)',
                        color: 'var(--state-critical)',
                        fontSize: '0.85rem',
                      }}
                    >
                      <strong>Silent HTTP 200 False-Safe Exposed by Sentry Traces:</strong> This
                      engine returned 0 exceptions and declared the repository{' '}
                      <code>VERIFIED_UNREACHABLE</code> because its shallow tool scan returned 0
                      direct matches, missing the barrel re-export or dynamic loader!
                    </div>
                  )}

                  {displayedAudit.findings.length === 0 ? (
                    <div
                      style={{
                        padding: 18,
                        borderRadius: 10,
                        background: 'var(--state-verified-bg)',
                        border: '1px solid var(--state-verified-border)',
                        color: 'var(--state-verified)',
                        fontWeight: 600,
                      }}
                    >
                      Live OSV.dev returned 0 known CVEs across all {displayedAudit.dependenciesScanned}{' '}
                      declared npm packages in {displayedAudit.targetLabel}.
                    </div>
                  ) : (
                    displayedAudit.findings.map((f) => (
                      <article key={`${f.packageName}-${f.vulnId}`} className="rg-finding-block">
                        <div
                          style={{
                            display: 'flex',
                            flexWrap: 'wrap',
                            justifyContent: 'space-between',
                            gap: 8,
                            marginBottom: 10,
                          }}
                        >
                          <div>
                            <strong className="mono" style={{ fontSize: '0.98rem' }}>
                              {f.packageName}@{f.installedVersion}
                            </strong>{' '}
                            <span className="mono" style={{ color: 'var(--ink-muted)', fontSize: '0.82rem' }}>
                              ({f.vulnId}
                              {f.aliases.length > 0 ? ` · ${f.aliases[0]}` : ''})
                            </span>
                          </div>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                            <span className={verdictBadgeClass(f.verdict)}>
                              {f.verdict === 'CONFIRMED_EXPLOITABLE' ? (
                                <ShieldAlert size={13} />
                              ) : (
                                <ShieldCheck size={13} />
                              )}
                              {f.verdict}
                            </span>
                            <span
                              className={
                                f.upgradeStatus === 'SAFE_PATCH_OR_MINOR'
                                  ? 'rg-badge verified'
                                  : f.upgradeStatus === 'MAJOR_BREAKING_CHANGE'
                                    ? 'rg-badge warn'
                                    : 'rg-badge critical'
                              }
                            >
                              {f.upgradeStatus}
                            </span>
                          </div>
                        </div>

                        <div style={{ fontSize: '0.84rem', color: 'var(--ink-secondary)', marginBottom: 8 }}>
                          <strong>Adversarial Verifier Proof ({Math.round(f.verifierConfidence * 100)}% conf):</strong>{' '}
                          {f.verifierReasoning}
                        </div>

                        {f.evidenceChain.length > 0 && (
                          <div style={{ marginBottom: 10 }}>
                            <div
                              style={{
                                fontSize: '0.78rem',
                                fontWeight: 700,
                                color: 'var(--ink-secondary)',
                              }}
                            >
                              AST Call-Site &amp; Taint Evidence (
                              {f.evidenceChain[0].file}:{f.evidenceChain[0].line}
                              {f.evidenceChain[0].importedViaBarrel
                                ? ` via barrel ${f.evidenceChain[0].importedViaBarrel}`
                                : ''}
                              {f.evidenceChain[0].taintSource
                                ? ` · taint: ${f.evidenceChain[0].taintSource}`
                                : f.evidenceChain[0].isConstantArgOnly
                                  ? ' · constant-only args'
                                  : ''}
                              ):
                            </div>
                            <pre className="rg-code-pre">{f.evidenceChain[0].codeSnippet}</pre>
                          </div>
                        )}

                        <div style={{ fontSize: '0.81rem', color: 'var(--ink-secondary)', marginBottom: 6 }}>
                          <strong>Upgrade &amp; Breaking-Change Notes:</strong>{' '}
                          {f.upgradeNotes.join(' ')}
                        </div>
                        <pre className="rg-code-pre">{f.remediationPatch}</pre>
                      </article>
                    ))
                  )}
                </section>

                <section className="rg-panel" aria-labelledby="quota-arch-heading">
                  <div className="rg-panel-header">
                    <h2 id="quota-arch-heading" className="rg-panel-title">
                      $0 Free-Tier Quota Sharding &amp; Distributed MCP Summary
                    </h2>
                  </div>
                  <div
                    className="tabular"
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(2, 1fr)',
                      gap: 10,
                      fontSize: '0.83rem',
                    }}
                  >
                    <div
                      style={{
                        padding: '10px 12px',
                        borderRadius: 8,
                        background: '#f7f9fc',
                        border: '1px solid var(--line-hairline)',
                      }}
                    >
                      <div style={{ color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                        Cloudflare Workers AI Neurons
                      </div>
                      <div className="mono" style={{ fontWeight: 700, marginTop: 2 }}>
                        {displayedAudit.telemetry.cloudflareNeurons} Neurons / 10,000 daily free
                      </div>
                    </div>
                    <div
                      style={{
                        padding: '10px 12px',
                        borderRadius: 8,
                        background: '#f7f9fc',
                        border: '1px solid var(--line-hairline)',
                      }}
                    >
                      <div style={{ color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                        Groq Peak 8,000-TPM Bucket Load
                      </div>
                      <div className="mono" style={{ fontWeight: 700, marginTop: 2 }}>
                        {displayedAudit.telemetry.groqPeakTpmUtilizationPct}% peak ·{' '}
                        {displayedAudit.telemetry.rateLimitFallbackCount} spillovers
                      </div>
                    </div>
                    <div
                      style={{
                        padding: '10px 12px',
                        borderRadius: 8,
                        background: '#f7f9fc',
                        border: '1px solid var(--line-hairline)',
                      }}
                    >
                      <div style={{ color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                        StreamableHTTP MCP Calls
                      </div>
                      <div className="mono" style={{ fontWeight: 700, marginTop: 2 }}>
                        {displayedAudit.telemetry.mcpHttpCalls} JSON-RPC spans (mcp.server)
                      </div>
                    </div>
                    <div
                      style={{
                        padding: '10px 12px',
                        borderRadius: 8,
                        background: '#f7f9fc',
                        border: '1px solid var(--line-hairline)',
                      }}
                    >
                      <div style={{ color: 'var(--ink-muted)', fontSize: '0.75rem' }}>
                        Input / Output / Reasoning Tokens
                      </div>
                      <div className="mono" style={{ fontWeight: 700, marginTop: 2 }}>
                        {displayedAudit.telemetry.inputTokens} in ·{' '}
                        {displayedAudit.telemetry.outputTokens} out (
                        {displayedAudit.telemetry.reasoningTokens} think)
                      </div>
                    </div>
                  </div>
                </section>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
                  {/* Live Sentry Telemetry & Span Waterfall Panel */}
                  <section className="rg-panel" aria-labelledby="telemetry-heading">
                    <div className="rg-panel-header">
                      <h2 id="telemetry-heading" className="rg-panel-title">
                        Sentry Agent Tracing Waterfall
                      </h2>
                      <span className="rg-badge verified mono">
                        {displayedAudit.telemetry.release}
                      </span>
                    </div>

                    <div
                      className="mono"
                      style={{
                        fontSize: '0.76rem',
                        padding: '8px 10px',
                        borderRadius: 8,
                        background: '#f7f9fc',
                        border: '1px solid var(--line-hairline)',
                        marginBottom: 12,
                        wordBreak: 'break-all',
                      }}
                    >
                      <div>
                        <strong>trace_id:</strong> {displayedAudit.telemetry.sentryTraceId}
                      </div>
                      <div>
                        <strong>gen_ai.conversation.id:</strong>{' '}
                        {displayedAudit.telemetry.conversationId}
                      </div>
                    </div>

                    <div
                      className="tabular"
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'repeat(3, 1fr)',
                        gap: 8,
                        marginBottom: 14,
                      }}
                    >
                      <div
                        style={{
                          padding: '8px 10px',
                          borderRadius: 8,
                          border: '1px solid var(--line-hairline)',
                        }}
                      >
                        <div style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>Latency</div>
                        <div className="mono" style={{ fontWeight: 700, fontSize: '0.96rem' }}>
                          {displayedAudit.telemetry.durationMs.toLocaleString()} ms
                        </div>
                      </div>
                      <div
                        style={{
                          padding: '8px 10px',
                          borderRadius: 8,
                          border: '1px solid var(--line-hairline)',
                        }}
                      >
                        <div style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>
                          Total Tokens
                        </div>
                        <div className="mono" style={{ fontWeight: 700, fontSize: '0.96rem' }}>
                          {displayedAudit.telemetry.totalTokens.toLocaleString()}
                        </div>
                      </div>
                      <div
                        style={{
                          padding: '8px 10px',
                          borderRadius: 8,
                          border: '1px solid var(--line-hairline)',
                        }}
                      >
                        <div style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>
                          Free-Tier Spend
                        </div>
                        <div className="mono" style={{ fontWeight: 700, fontSize: '0.96rem' }}>
                          $0.00
                        </div>
                      </div>
                    </div>

                    <div className="rg-span-list">
                      {displayedAudit.telemetry.spans.map((sp) => {
                        const pct = Math.min(
                          100,
                          Math.max(
                            8,
                            Math.round(
                              (sp.durationMs / Math.max(1, displayedAudit.telemetry.durationMs)) *
                                100
                            )
                          )
                        );
                        const barColor =
                          sp.status === 'error'
                            ? 'var(--state-critical)'
                            : sp.op === 'gen_ai.chat'
                              ? 'var(--accent-cobalt)'
                              : '#11724d';

                        return (
                          <div key={sp.id} className="rg-span-row">
                            <span className="mono" style={{ fontWeight: 600, fontSize: '0.73rem' }}>
                              {sp.op}
                            </span>
                            <div>
                              <div style={{ fontWeight: 600, color: 'var(--ink-primary)' }}>
                                {sp.name}
                              </div>
                              <div style={{ fontSize: '0.73rem', color: 'var(--ink-muted)' }}>
                                {sp.inputTokens !== undefined
                                  ? `${sp.inputTokens} in / ${sp.outputTokens} out (${sp.reasoningTokens ?? 0} think)`
                                  : sp.note}
                              </div>
                              <div className="rg-span-bar-track">
                                <div
                                  className="rg-span-bar-fill"
                                  style={{ width: `${pct}%`, background: barColor }}
                                />
                              </div>
                            </div>
                            <span
                              className="mono"
                              style={{ textAlign: 'right', fontSize: '0.76rem' }}
                            >
                              {sp.durationMs} ms
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </section>

                  {/* Multi-Turn Sentry Conversations Copilot */}
                  <section className="rg-panel" aria-labelledby="conv-heading">
                    <div className="rg-panel-header">
                      <h2 id="conv-heading" className="rg-panel-title">
                        <MessageSquare
                          size={16}
                          style={{ verticalAlign: 'text-bottom', marginRight: 6 }}
                        />
                        Adversarial Copilot (Sentry Conversations)
                      </h2>
                    </div>

                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 10 }}>
                      {[
                        'Why did V1 or static reachability misclassify this target?',
                        'Show the exact taint or constant proof for this verdict.',
                        'What breaks if we run npm update blindly here?',
                      ].map((q) => (
                        <button
                          key={q}
                          type="button"
                          disabled={isChatLoading}
                          onClick={() => sendConversationQuestion(q)}
                          style={{
                            padding: '4px 9px',
                            borderRadius: 6,
                            border: '1px solid var(--line-hairline)',
                            background: '#f7f9fc',
                            fontSize: '0.76rem',
                            cursor: 'pointer',
                          }}
                        >
                          {q}
                        </button>
                      ))}
                    </div>

                    {chatHistory.length > 0 && (
                      <div className="rg-chat-log">
                        {chatHistory.map((m, idx) => (
                          <div key={idx} className={`rg-chat-bubble ${m.role}`}>
                            {m.reasoning && (
                              <details style={{ marginBottom: 6, fontSize: '0.77rem', color: 'var(--ink-muted)' }}>
                                <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
                                  Model Reasoning Part (sent to Sentry Conversations)
                                </summary>
                                <div style={{ marginTop: 4 }}>{m.reasoning}</div>
                              </details>
                            )}
                            <div>{renderMarkdownBlocks(m.content)}</div>
                            {m.traceId && (
                              <div
                                className="mono"
                                style={{
                                  marginTop: 6,
                                  fontSize: '0.71rem',
                                  color: 'var(--ink-muted)',
                                }}
                              >
                                trace: {m.traceId.slice(0, 16)}… · {m.model}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        sendConversationQuestion();
                      }}
                      style={{ display: 'flex', gap: 8 }}
                    >
                      <input
                        type="text"
                        className="rg-input"
                        value={chatInput}
                        disabled={isChatLoading}
                        onChange={(e) => setChatInput(e.target.value)}
                        placeholder="Ask follow-up turn under same gen_ai.conversation.id..."
                      />
                      <button
                        type="submit"
                        className="rg-btn-primary"
                        disabled={isChatLoading || !chatInput.trim()}
                      >
                        <Send size={15} />
                        Ask
                      </button>
                    </form>
                  </section>
                </div>
              </div>
            )}
          </>
        )}

        {activeTab === 'benchmark' && (
          <section className="rg-panel" aria-labelledby="benchmark-matrix-heading">
            <div className="rg-panel-header">
              <h2 id="benchmark-matrix-heading" className="rg-panel-title">
                Empirical Ground-Truth Benchmark Across 12 Real npm CVE Scenarios
              </h2>
              <span className="mono" style={{ fontSize: '0.78rem', color: 'var(--ink-muted)' }}>
                {latestBenchmarkReport.generatedAt
                  ? `Measured: ${latestBenchmarkReport.generatedAt}`
                  : 'Run pnpm benchmark:sentry to refresh live telemetry'}
              </span>
            </div>

            {benchmarkAggregates ? (
              <div className="rg-table-wrap" style={{ marginBottom: 20 }}>
                <table className="rg-table tabular">
                  <thead>
                    <tr>
                      <th>Sentry Release</th>
                      <th>Verdict Accuracy</th>
                      <th>Upgrade Accuracy</th>
                      <th>Silent False-Safes</th>
                      <th>Avg / p95 Latency</th>
                      <th>Total Tokens (Reasoning)</th>
                      <th>CF Neurons</th>
                      <th>MCP HTTP Calls</th>
                      <th>Actual / Shadow Spend</th>
                    </tr>
                  </thead>
                  <tbody>
                    {benchmarkAggregates.map((row) => (
                      <tr key={row.engineVersion}>
                        <td className="mono" style={{ fontWeight: 700 }}>
                          {row.release}
                        </td>
                        <td className="mono">{row.verdictAccuracyPct}%</td>
                        <td className="mono">{row.upgradeAccuracyPct}%</td>
                        <td>
                          {row.silentFalseSafeCount > 0 ? (
                            <span className="rg-badge critical">
                              {row.silentFalseSafeCount} False-Safes
                            </span>
                          ) : (
                            <span className="rg-badge verified">0 False-Safes</span>
                          )}
                        </td>
                        <td className="mono">
                          {row.avgLatencyMs.toLocaleString()} ms /{' '}
                          {row.p95LatencyMs.toLocaleString()} ms
                        </td>
                        <td className="mono">
                          {row.totalTokens.toLocaleString()} ({row.totalReasoningTokens.toLocaleString()}{' '}
                          think)
                        </td>
                        <td className="mono">{row.totalCloudflareNeurons.toFixed(1)}</td>
                        <td className="mono">{row.totalMcpCalls}</td>
                        <td className="mono">$0.00 (${row.shadowCostUsd.toFixed(4)})</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p style={{ color: 'var(--ink-secondary)' }}>
                Benchmark data will populate once the automated Sentry benchmark runner completes.
              </p>
            )}

            <h3 style={{ fontSize: '0.96rem', margin: '18px 0 10px' }}>
              All 12 Verifiable CVE Scenarios in Corpus
            </h3>
            <div className="rg-table-wrap">
              <table className="rg-table">
                <thead>
                  <tr>
                    <th>Scenario ID</th>
                    <th>Failure Mode Tested</th>
                    <th>Package</th>
                    <th>Expected Verdict</th>
                    <th>Expected Upgrade Safety</th>
                  </tr>
                </thead>
                <tbody>
                  {BENCHMARK_CORPUS.map((c) => (
                    <tr key={c.id}>
                      <td className="mono">{c.id}</td>
                      <td>{c.category}</td>
                      <td className="mono">{c.primaryPackage}</td>
                      <td>
                        <span className={verdictBadgeClass(c.expectedVerdict)}>
                          {c.expectedVerdict}
                        </span>
                      </td>
                      <td>
                        <span className="rg-badge neutral">{c.expectedUpgradeStatus}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
