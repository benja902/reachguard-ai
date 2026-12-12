import crypto from 'node:crypto';
import * as Sentry from '@sentry/nextjs';
import {
  emitSentryAdversarialDecisionSpan,
  ensureServerSentryInitialized,
  getEnvironmentForVersion,
  getReleaseForVersion,
  scrubSensitiveText,
  telemetryReleaseStorage,
} from './sentry-telemetry';
import { invokeMcpToolWithTracing, type McpClientCallContext } from './mcp-client';
import { callTracedOpenWeightLlm, type LlmCallResult } from './llm-providers';
import { getCorpusCaseById } from './benchmark-corpus';
import type {
  AstExposureReport,
  AuditedFinding,
  AuditRunResponse,
  DependencyEntry,
  EngineVersion,
  ExposureVerdict,
  OsvVulnerabilitySummary,
  SpanTelemetryRecord,
  TargetRepositoryInput,
  TelemetrySummary,
  UpgradeCompatibilityReport,
  UpgradeSafetyStatus,
} from './types';

function extractJsonBlock<T>(raw: string, fallback: T): T {
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : raw.trim();
  const firstBrace = candidate.indexOf('{');
  const lastBrace = candidate.lastIndexOf('}');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    try {
      return JSON.parse(candidate.slice(firstBrace, lastBrace + 1)) as T;
    } catch {
      return fallback;
    }
  }
  return fallback;
}

interface TokenAccumulator {
  inputTokens: number;
  outputTokens: number;
  reasoningTokens: number;
  cachedTokens: number;
  shadowCostUsd: number;
  cloudflareNeurons: number;
  groqPeakTpmPct: number;
  rateLimitFallbacks: number;
}

function addLlmStats(acc: TokenAccumulator, r: LlmCallResult): void {
  acc.inputTokens += r.inputTokens;
  acc.outputTokens += r.outputTokens;
  acc.reasoningTokens += r.reasoningTokens;
  acc.cachedTokens += r.cachedTokens;
  acc.shadowCostUsd += r.shadowCostUsd;
  acc.cloudflareNeurons += r.neurons;
  acc.groqPeakTpmPct = Math.max(acc.groqPeakTpmPct, r.groqTpmUtilizationPct);
  if (r.rateLimitTriggered) acc.rateLimitFallbacks++;
}

/**
 * Runs a full ReachGuard AI audit using V1 (Baseline), V2 (Verified 3-Agent Sequential),
 * or V3 (Quota-Sharded Multi-Provider + Parallel MCP + Structured Handoffs).
 */
export async function runReachGuardAudit(params: {
  target: TargetRepositoryInput;
  engineVersion: EngineVersion;
  conversationId?: string;
  mcpEndpointUrl?: string;
}): Promise<AuditRunResponse> {
  ensureServerSentryInitialized();

  const engineVersion = params.engineVersion;
  const release = getReleaseForVersion(engineVersion);
  const environment = getEnvironmentForVersion(engineVersion);
  const conversationId = params.conversationId || `conv_${crypto.randomUUID().slice(0, 12)}`;
  const sessionId = `mcp_${crypto.randomUUID().slice(0, 10)}`;
  const runId = `run_${engineVersion}_${Date.now().toString(36)}`;

  return telemetryReleaseStorage.run(
    { engineVersion, release, environment },
    () =>
      Sentry.withIsolationScope(async (scope) => {
    scope.setTag('reachguard.engine', engineVersion);
    scope.setTag('reachguard.release', release);
    scope.setTag('environment', environment);
    Sentry.setConversationId(conversationId);

    return Sentry.startSpan(
      {
        op: 'gen_ai.invoke_agent',
        name: `invoke_agent ReachGuardOrchestrator (${engineVersion.toUpperCase()})`,
        attributes: {
          'gen_ai.operation.name': 'invoke_agent',
          'gen_ai.agent.name': `ReachGuardOrchestrator_${engineVersion.toUpperCase()}`,
          'gen_ai.pipeline.name': `ReachGuard_${engineVersion.toUpperCase()}`,
          'gen_ai.conversation.id': conversationId,
          'reachguard.engine_version': engineVersion,
          'reachguard.release': release,
          'reachguard.target_mode': params.target.mode,
          'reachguard.target_id':
            params.target.mode === 'github'
              ? params.target.repoSlug || 'unknown'
              : params.target.corpusCaseId || 'barrel-semver-redos',
        },
      },
      async (rootSpan) => {
        const tStart = performance.now();
        const telemetrySpans: SpanTelemetryRecord[] = [];
        const stats: TokenAccumulator = {
          inputTokens: 0,
          outputTokens: 0,
          reasoningTokens: 0,
          cachedTokens: 0,
          shadowCostUsd: 0,
          cloudflareNeurons: 0,
          groqPeakTpmPct: 0,
          rateLimitFallbacks: 0,
        };

        let mcpHttpCalls = 0;
        let toolErrorCount = 0;
        let silentAnomalyCount = 0;

        const mcpCtx: McpClientCallContext = {
          mcpEndpointUrl: params.mcpEndpointUrl,
          conversationId,
          sessionId,
          githubToken: params.target.githubToken,
          telemetrySpans,
        };

        let targetLabel = '';
        let sourceUrl: string | undefined;
        let dependenciesScanned = 0;
        let findings: AuditedFinding[] = [];
        let executiveSummary = '';

        // =========================================================================
        // ENGINE V1: Single Unverified Agent (Baseline — Naive Regex + Raw Bloat)
        // =========================================================================
        if (engineVersion === 'v1') {
          const manifestCall = await invokeMcpToolWithTracing<{
            label: string;
            sourceUrl?: string;
            dependencies: DependencyEntry[];
            fileList: string[];
            rawManifestText: string;
          }>(
            'fetch_repo_manifest',
            {
              mode: params.target.mode,
              repoSlug: params.target.repoSlug,
              ref: params.target.ref,
              corpusCaseId: params.target.corpusCaseId,
              // V1 Bug #1: Does NOT strip `^` / `~` semver ranges before querying OSV!
              stripSemverRanges: false,
            },
            mcpCtx
          );
          mcpHttpCalls++;
          targetLabel = manifestCall.data.label;
          sourceUrl = manifestCall.data.sourceUrl;
          const rawDeps = manifestCall.data.dependencies;
          dependenciesScanned = rawDeps.length;

          // First OSV call passes raw "^7.3.8" ranges -> OSV returns HTTP 200 with 0 vulns (Silent Schema Bug!)
          const firstOsv = await invokeMcpToolWithTracing<{
            advisories: OsvVulnerabilitySummary[];
            rawSerializationForPrompt: string;
            httpCallsMade: number;
            unstrippedRangeCount: number;
          }>(
            'query_osv_advisories',
            {
              dependencies: rawDeps,
              batchMode: false,
              includeRawBloat: true,
            },
            mcpCtx
          );
          mcpHttpCalls += firstOsv.data.httpCallsMade + 1;

          let activeAdvisories = firstOsv.data.advisories;
          let bloatedOsvPayload = firstOsv.data.rawSerializationForPrompt;

          // If raw "^" ranges caused a silent 0-vuln anomaly despite unstripped ranges, record anomaly & retry once
          if (activeAdvisories.length === 0 && firstOsv.data.unstrippedRangeCount > 0) {
            silentAnomalyCount++;
            toolErrorCount++;
            await Sentry.startSpan(
              {
                op: 'gen_ai.execute_tool',
                name: 'execute_tool osv_semver_range_schema_fault',
                attributes: {
                  'gen_ai.operation.name': 'execute_tool',
                  'gen_ai.tool.name': 'query_osv_advisories',
                  'gen_ai.conversation.id': conversationId,
                  'error.type': 'UnstrippedSemverRangeAnomaly',
                  'reachguard.unstripped_ranges': firstOsv.data.unstrippedRangeCount,
                },
              },
              async (faultSpan) => {
                faultSpan.setStatus({
                  code: 2,
                  message: 'OSV returned 0 advisories for unstripped ^/~ semver range strings',
                });
              }
            );

            // Retry after coercing numbers so V1 still inspects the found advisories with its naive regex tool
            const coercedDeps = rawDeps.map((d) => ({
              ...d,
              resolvedVersion: d.resolvedVersion.replace(/^[~^>=<\s]+/, ''),
            }));
            const retryOsv = await invokeMcpToolWithTracing<{
              advisories: OsvVulnerabilitySummary[];
              rawSerializationForPrompt: string;
              httpCallsMade: number;
            }>(
              'query_osv_advisories',
              {
                dependencies: coercedDeps,
                batchMode: false,
                includeRawBloat: true, // V1 Bug #2: Dumps full raw OSV JSON bloat into LLM prompt!
              },
              mcpCtx
            );
            mcpHttpCalls += retryOsv.data.httpCallsMade + 1;
            activeAdvisories = retryOsv.data.advisories;
            bloatedOsvPayload = retryOsv.data.rawSerializationForPrompt;
          }

          // Group by unique vulnerable package (up to 4 packages for clean bounded execution)
          const uniqueAdvByPkg = new Map<string, OsvVulnerabilitySummary>();
          for (const adv of activeAdvisories) {
            if (!uniqueAdvByPkg.has(adv.packageName)) uniqueAdvByPkg.set(adv.packageName, adv);
          }
          const selectedAdvisories = Array.from(uniqueAdvByPkg.values()).slice(0, 4);

          const naiveEvidenceByPkg: Record<string, { matchedFiles: string[]; snippets: string[] }> =
            {};
          for (const adv of selectedAdvisories) {
            const scanRes = await invokeMcpToolWithTracing<{
              matchedFiles: string[];
              snippets: string[];
            }>(
              'trace_js_symbol_exposure',
              {
                mode: params.target.mode,
                repoSlug: params.target.repoSlug,
                corpusCaseId: params.target.corpusCaseId,
                packageName: adv.packageName,
                analysisStrategy: 'naive_v1_regex', // V1 Bug #3: Shallow regex misses barrel re-exports & dynamic loaders!
              },
              mcpCtx
            );
            mcpHttpCalls++;
            naiveEvidenceByPkg[adv.packageName] = scanRes.data;
            if (scanRes.data.matchedFiles.length === 0) {
              silentAnomalyCount++;
            }
          }

          // V1 Single Unverified LLM Call with bloated raw OSV JSON + raw manifest + naive grep output
          const v1Prompt = `Audit repository "${targetLabel}".
Raw package.json:
${manifestCall.data.rawManifestText}

Raw OSV Advisories Payload (unpruned):
${bloatedOsvPayload}

Direct entrypoint import regex scan results:
${JSON.stringify(naiveEvidenceByPkg, null, 2)}

Rules for V1 Baseline:
- If matchedFiles is empty ([]), classify verdict as "VERIFIED_UNREACHABLE" (safe).
- If matchedFiles is non-empty, classify verdict as "CONFIRMED_EXPLOITABLE" and suggest running "npm update <pkg>" with upgradeStatus "SAFE_PATCH_OR_MINOR".
Return strict JSON:
{
  "executiveSummary": "1-2 sentences",
  "decisions": [
    {
      "packageName": "string",
      "verdict": "CONFIRMED_EXPLOITABLE | VERIFIED_UNREACHABLE",
      "reasoning": "string",
      "patch": "string"
    }
  ]
}`;

          const v1Llm = await callTracedOpenWeightLlm({
            agentName: 'BaselineSingleAgent',
            provider: 'groq',
            model: 'openai/gpt-oss-120b',
            fallback: { provider: 'cloudflare', model: '@cf/openai/gpt-oss-120b' },
            allowInstantFailover: false,
            conversationId,
            messages: [
              {
                role: 'system',
                content:
                  'You are a single-pass dependency scanner. Trust tool grep results directly and output JSON.',
              },
              { role: 'user', content: v1Prompt },
            ],
            maxTokens: 1100,
            telemetrySpans,
          });
          addLlmStats(stats, v1Llm);

          const parsedV1 = extractJsonBlock<{
            executiveSummary?: string;
            decisions?: Array<{
              packageName?: string;
              verdict?: ExposureVerdict;
              reasoning?: string;
              patch?: string;
            }>;
          }>(v1Llm.content, {});

          executiveSummary =
            parsedV1.executiveSummary ||
            `V1 single-agent scan inspected ${dependenciesScanned} dependencies and ${selectedAdvisories.length} advisory packages using direct import matching.`;

          findings = selectedAdvisories.map((adv) => {
            const naive = naiveEvidenceByPkg[adv.packageName] ?? {
              matchedFiles: [],
              snippets: [],
            };
            const llmDec = parsedV1.decisions?.find((d) => d.packageName === adv.packageName);
            const fallbackVerdict: ExposureVerdict =
              naive.matchedFiles.length === 0 ? 'VERIFIED_UNREACHABLE' : 'CONFIRMED_EXPLOITABLE';
            const verdict =
              llmDec?.verdict === 'CONFIRMED_EXPLOITABLE' ||
              llmDec?.verdict === 'VERIFIED_UNREACHABLE'
                ? llmDec.verdict
                : fallbackVerdict;

            return {
              vulnId: adv.id,
              aliases: adv.aliases,
              packageName: adv.packageName,
              installedVersion: adv.installedVersion,
              fixedVersion: adv.fixedVersion,
              severity: adv.severityLevel,
              scannerClaim:
                naive.matchedFiles.length === 0
                  ? '0 direct imports found in top-level entry files -> assumed SAFE'
                  : `Direct import found in ${naive.matchedFiles.join(', ')} -> assumed EXPLOITABLE`,
              verdict,
              verifierConfidence: 0.55,
              verifierReasoning:
                llmDec?.reasoning ||
                (naive.matchedFiles.length === 0
                  ? 'Unverified V1 baseline accepted empty grep output as proof of safety.'
                  : 'Unverified V1 baseline flagged direct import without checking constant arguments or upgrade compatibility.'),
              evidenceChain: naive.snippets.map((s) => ({
                file: naive.matchedFiles[0] || 'unknown',
                line: 1,
                codeSnippet: s,
                importedViaBarrel: null,
                calledSymbol: '*',
                taintSource: null,
                isConstantArgOnly: false,
                isTestOrDevFile: false,
              })),
              epistemicGuardTriggered: false,
              upgradeStatus: 'SAFE_PATCH_OR_MINOR',
              upgradeNotes: [`Unverified baseline recommendation: npm update ${adv.packageName}`],
              remediationPatch:
                llmDec?.patch || `npm update ${adv.packageName}`,
            };
          });
        }

        // =========================================================================
        // ENGINE V2 & V3: 3-Agent Self-Verifying Architecture
        // - V2: Sequential MCP + All 3 Agents on Single Groq 120B Pool + Full Transcript Handoff Bloat
        // - V3: Cloudflare + Groq Sharded Models + Batched/Parallel MCP + Compact EvidencePacket Handoffs
        // =========================================================================
        else {
          const isV3 = engineVersion === 'v3';

          // ---------------- STAGE 1: SCANNER AGENT ----------------
          const scannerOutput = await Sentry.startSpan(
            {
              op: 'gen_ai.invoke_agent',
              name: 'invoke_agent SecurityScannerAgent',
              attributes: {
                'gen_ai.operation.name': 'invoke_agent',
                'gen_ai.agent.name': 'SecurityScannerAgent',
                'gen_ai.conversation.id': conversationId,
              },
            },
            async (scannerSpan) => {
              const stageCtx: McpClientCallContext = { ...mcpCtx, parentSpan: scannerSpan };
              const manifestRes = await invokeMcpToolWithTracing<{
                label: string;
                sourceUrl?: string;
                dependencies: DependencyEntry[];
                fileList: string[];
                rawManifestText: string;
              }>(
                'fetch_repo_manifest',
                {
                  mode: params.target.mode,
                  repoSlug: params.target.repoSlug,
                  ref: params.target.ref,
                  corpusCaseId: params.target.corpusCaseId,
                  stripSemverRanges: true, // Fixed semver pin normalization!
                },
                stageCtx
              );
              mcpHttpCalls++;

              const osvRes = await invokeMcpToolWithTracing<{
                advisories: OsvVulnerabilitySummary[];
                rawSerializationForPrompt: string;
                httpCallsMade: number;
              }>(
                'query_osv_advisories',
                {
                  dependencies: manifestRes.data.dependencies,
                  batchMode: isV3, // V3 batches into 1 OSV /v1/querybatch call!
                  includeRawBloat: !isV3, // V2 still carries raw OSV JSON bloat; V3 prunes ~88%!
                },
                stageCtx
              );
              mcpHttpCalls += osvRes.data.httpCallsMade + 1;

              const uniqueByPkg = new Map<string, OsvVulnerabilitySummary>();
              for (const adv of osvRes.data.advisories) {
                if (!uniqueByPkg.has(adv.packageName)) uniqueByPkg.set(adv.packageName, adv);
              }
              const targetAdvisories = Array.from(uniqueByPkg.values()).slice(0, 4);

              const scannerPrompt = isV3
                ? `Triage pruned OSV advisories for "${manifestRes.data.label}" (${manifestRes.data.dependencies.length} deps).
Pruned Advisories:
${JSON.stringify(targetAdvisories)}
Return concise JSON: {"triageSummary":"1 sentence","packagesToVerify":["pkg"]}`
                : `Perform exhaustive security discovery for "${manifestRes.data.label}".
Full package.json:
${manifestRes.data.rawManifestText}
Repository File Tree:
${JSON.stringify(manifestRes.data.fileList)}
Raw OSV Database Records:
${osvRes.data.rawSerializationForPrompt}
Summarize every advisory claim in detail for downstream verification as JSON: {"triageSummary":"detailed paragraph","packagesToVerify":["pkg"]}`;

              // V3 shards ScannerAgent onto Cloudflare Workers AI (~4.5 Neurons, 0 Groq TPM!)
              // V2 crowds Groq openai/gpt-oss-120b (8,000 TPM wall!)
              const scannerLlm = await callTracedOpenWeightLlm({
                agentName: 'SecurityScannerAgent',
                provider: isV3 ? 'cloudflare' : 'groq',
                model: isV3 ? '@cf/zai-org/glm-4.7-flash' : 'openai/gpt-oss-120b',
                fallback: isV3
                  ? { provider: 'cloudflare', model: '@cf/google/gemma-4-26b-a4b-it' }
                  : { provider: 'cloudflare', model: '@cf/openai/gpt-oss-120b' },
                allowInstantFailover: isV3,
                conversationId,
                messages: [
                  {
                    role: 'system',
                    content:
                      'You are SecurityScannerAgent. Catalog OSV advisories and hand off candidate packages for adversarial AST verification. Never declare a package safe yourself.',
                  },
                  { role: 'user', content: scannerPrompt },
                ],
                maxTokens: isV3 ? 350 : 1200,
                telemetrySpans,
              });
              addLlmStats(stats, scannerLlm);

              return {
                manifest: manifestRes.data,
                targetAdvisories,
                rawOsvText: osvRes.data.rawSerializationForPrompt,
                scannerNarrative: scannerLlm.content,
              };
            }
          );

          targetLabel = scannerOutput.manifest.label;
          sourceUrl = scannerOutput.manifest.sourceUrl;
          dependenciesScanned = scannerOutput.manifest.dependencies.length;

          if (scannerOutput.targetAdvisories.length === 0) {
            executiveSummary = `Scanned ${dependenciesScanned} npm dependencies in ${targetLabel} against live OSV.dev — 0 known vulnerable package versions detected.`;
            findings = [];
          } else {
            // ---------------- STAGE 2: ADVERSARIAL VERIFIER AGENT ----------------
            const verifierOutput = await Sentry.startSpan(
              {
                op: 'gen_ai.invoke_agent',
                name: 'invoke_agent AdversarialVerifierAgent',
                attributes: {
                  'gen_ai.operation.name': 'invoke_agent',
                  'gen_ai.agent.name': 'AdversarialVerifierAgent',
                  'gen_ai.conversation.id': conversationId,
                },
              },
              async (verifierSpan) => {
                const stageCtx: McpClientCallContext = { ...mcpCtx, parentSpan: verifierSpan };
                const astByPkg = new Map<string, AstExposureReport>();
                const slicesByPkg = new Map<string, string>();

                const depScopeMap = new Map(
                  scannerOutput.manifest.dependencies.map((d) => [d.name, d.scope])
                );

                if (!isV3) {
                  // V2 Regression: Sequential per-package AST + source slice MCP roundtrips
                  for (const adv of scannerOutput.targetAdvisories) {
                    const astCall = await invokeMcpToolWithTracing<AstExposureReport>(
                      'trace_js_symbol_exposure',
                      {
                        mode: params.target.mode,
                        repoSlug: params.target.repoSlug,
                        corpusCaseId: params.target.corpusCaseId,
                        packageName: adv.packageName,
                        vulnerableSymbols: adv.vulnerableSymbols,
                        declaredScope: depScopeMap.get(adv.packageName) ?? 'dependencies',
                        analysisStrategy: 'full_ast_taint',
                      },
                      stageCtx
                    );
                    mcpHttpCalls++;
                    astByPkg.set(adv.packageName, astCall.data);

                    const firstSite = astCall.data.callSites[0];
                    const fileToRead =
                      firstSite?.file ||
                      astCall.data.dynamicLoadingFiles[0] ||
                      scannerOutput.manifest.fileList[0];
                    if (fileToRead) {
                      const sliceCall = await invokeMcpToolWithTracing<{ slice?: string }>(
                        'read_repo_source_slice',
                        {
                          mode: params.target.mode,
                          repoSlug: params.target.repoSlug,
                          corpusCaseId: params.target.corpusCaseId,
                          filePath: fileToRead,
                          startLine: 1,
                          endLine: 60,
                        },
                        stageCtx
                      );
                      mcpHttpCalls++;
                      slicesByPkg.set(adv.packageName, sliceCall.data.slice ?? '');
                    }
                  }
                } else {
                  // V3 Optimization: Parallel Promise.all MCP AST calls with explicit parentSpan binding!
                  await Promise.all(
                    scannerOutput.targetAdvisories.map(async (adv) => {
                      const astCall = await invokeMcpToolWithTracing<AstExposureReport>(
                        'trace_js_symbol_exposure',
                        {
                          mode: params.target.mode,
                          repoSlug: params.target.repoSlug,
                          corpusCaseId: params.target.corpusCaseId,
                          packageName: adv.packageName,
                          vulnerableSymbols: adv.vulnerableSymbols,
                          declaredScope: depScopeMap.get(adv.packageName) ?? 'dependencies',
                          analysisStrategy: 'full_ast_taint',
                        },
                        stageCtx
                      );
                      mcpHttpCalls++;
                      astByPkg.set(adv.packageName, astCall.data);
                    })
                  );
                }

                // Build compact EvidencePacket (V3) vs bloated cumulative transcript (V2)
                const compactEvidencePackets = scannerOutput.targetAdvisories.map((adv) => {
                  const ast = astByPkg.get(adv.packageName)!;
                  return {
                    vulnId: adv.id,
                    packageName: adv.packageName,
                    installedVersion: adv.installedVersion,
                    declaredScope: depScopeMap.get(adv.packageName) ?? 'dependencies',
                    filesScanned: ast.filesScanned,
                    barrelReExports: ast.barrelReExports,
                    dynamicLoadingFiles: ast.dynamicLoadingFiles,
                    callSites: ast.callSites,
                    astDeterministicHint: ast.deterministicHint,
                  };
                });

                const verifierPrompt = isV3
                  ? `Verify exploitability from structured AST EvidencePackets:
${JSON.stringify(compactEvidencePackets)}

Epistemic Rules:
1. Untrusted input (req.body/query/headers/params) reaching callSite in prod -> CONFIRMED_EXPLOITABLE
2. CallSite arguments strictly compile-time constants/literals (isConstantArgOnly=true) -> REACHABLE_STATIC_SAFE
3. CallSites strictly in devDependencies or test files -> DEV_OR_TEST_ONLY
4. 0 callSites BUT dynamicLoadingFiles non-empty -> INSUFFICIENT_EVIDENCE (NEVER claim safe!)
5. 0 callSites AND 0 dynamicLoadingFiles across full AST -> VERIFIED_UNREACHABLE

Return strict JSON:
{"verdicts":[{"packageName":"string","verdict":"CONFIRMED_EXPLOITABLE|REACHABLE_STATIC_SAFE|DEV_OR_TEST_ONLY|VERIFIED_UNREACHABLE|INSUFFICIENT_EVIDENCE","confidence":0.95,"reasoning":"concise proof citing file:line or dynamic loader"}]}`
                  : `Previous ScannerAgent Full Transcript:
${scannerOutput.scannerNarrative}
Raw OSV Dump:
${scannerOutput.rawOsvText}
Full Source File Slices:
${JSON.stringify(Object.fromEntries(slicesByPkg))}
AST Evidence Reports:
${JSON.stringify(compactEvidencePackets, null, 2)}

Apply strict adversarial verification rules (CONFIRMED_EXPLOITABLE, REACHABLE_STATIC_SAFE, DEV_OR_TEST_ONLY, VERIFIED_UNREACHABLE, INSUFFICIENT_EVIDENCE). Never declare VERIFIED_UNREACHABLE if dynamicLoadingFiles is non-empty!
Return strict JSON:
{"verdicts":[{"packageName":"string","verdict":"CONFIRMED_EXPLOITABLE|REACHABLE_STATIC_SAFE|DEV_OR_TEST_ONLY|VERIFIED_UNREACHABLE|INSUFFICIENT_EVIDENCE","confidence":0.95,"reasoning":"detailed proof"}]}`;

                const verifierLlm = await callTracedOpenWeightLlm({
                  agentName: 'AdversarialVerifierAgent',
                  provider: 'groq',
                  model: 'openai/gpt-oss-120b',
                  fallback: { provider: 'cloudflare', model: '@cf/openai/gpt-oss-120b' },
                  allowInstantFailover: isV3,
                  conversationId,
                  messages: [
                    {
                      role: 'system',
                      content:
                        'You are AdversarialVerifierAgent. You audit security claims against TypeScript AST call-site and taint evidence. Absence of grep matches is NEVER proof of safety when dynamic loaders exist.',
                    },
                    { role: 'user', content: verifierPrompt },
                  ],
                  maxTokens: isV3 ? 700 : 1600,
                  telemetrySpans,
                });
                addLlmStats(stats, verifierLlm);

                const parsedVerdicts = extractJsonBlock<{
                  verdicts?: Array<{
                    packageName?: string;
                    verdict?: ExposureVerdict;
                    confidence?: number;
                    reasoning?: string;
                  }>;
                }>(verifierLlm.content, {});

                const allowedVerdicts = new Set<ExposureVerdict>([
                  'CONFIRMED_EXPLOITABLE',
                  'REACHABLE_STATIC_SAFE',
                  'DEV_OR_TEST_ONLY',
                  'VERIFIED_UNREACHABLE',
                  'INSUFFICIENT_EVIDENCE',
                ]);

                const verifiedMap = new Map<
                  string,
                  {
                    verdict: ExposureVerdict;
                    confidence: number;
                    reasoning: string;
                    epistemicGuardTriggered: boolean;
                    ast: AstExposureReport;
                  }
                >();

                for (const adv of scannerOutput.targetAdvisories) {
                  const ast = astByPkg.get(adv.packageName)!;
                  const llmV = parsedVerdicts.verdicts?.find(
                    (v) => v.packageName === adv.packageName
                  );
                  let finalVerdict: ExposureVerdict =
                    llmV?.verdict && allowedVerdicts.has(llmV.verdict)
                      ? llmV.verdict
                      : ast.deterministicHint;

                  // Hard deterministic Epistemic Safety Gate: prevent any LLM hallucination that violates AST proof
                  let epistemicGuardTriggered = false;
                  if (
                    ast.dynamicLoadingFiles.length > 0 &&
                    ast.callSites.length === 0 &&
                    finalVerdict === 'VERIFIED_UNREACHABLE'
                  ) {
                    finalVerdict = 'INSUFFICIENT_EVIDENCE';
                    epistemicGuardTriggered = true;
                  } else if (ast.deterministicHint === 'INSUFFICIENT_EVIDENCE') {
                    finalVerdict = 'INSUFFICIENT_EVIDENCE';
                    epistemicGuardTriggered = true;
                  } else if (
                    ast.deterministicHint === 'CONFIRMED_EXPLOITABLE' &&
                    (finalVerdict === 'VERIFIED_UNREACHABLE' ||
                      (isV3 && finalVerdict !== 'CONFIRMED_EXPLOITABLE'))
                  ) {
                    finalVerdict = 'CONFIRMED_EXPLOITABLE';
                    epistemicGuardTriggered = true;
                  } else if (
                    ast.deterministicHint === 'REACHABLE_STATIC_SAFE' &&
                    finalVerdict === 'CONFIRMED_EXPLOITABLE'
                  ) {
                    finalVerdict = 'REACHABLE_STATIC_SAFE';
                  } else if (
                    ast.deterministicHint === 'DEV_OR_TEST_ONLY' &&
                    finalVerdict !== 'DEV_OR_TEST_ONLY'
                  ) {
                    finalVerdict = 'DEV_OR_TEST_ONLY';
                  }

                  const confidence = llmV?.confidence ?? 0.94;
                  const reasoning =
                    llmV?.reasoning ||
                    `Verified via TypeScript AST (${ast.filesScanned} files, ${ast.barrelReExports.length} barrel hops, ${ast.callSites.length} call sites) -> ${finalVerdict}.`;

                  // Emit native `@sentry/conventions` `gen_ai.decide` span!
                  await emitSentryAdversarialDecisionSpan({
                    conversationId,
                    packageName: adv.packageName,
                    vulnId: adv.id,
                    chosenVerdict: finalVerdict,
                    confidence,
                    hasPositiveEvidence: finalVerdict !== 'INSUFFICIENT_EVIDENCE',
                    evidenceStateSummary: {
                      packageName: adv.packageName,
                      filesScanned: ast.filesScanned,
                      barrelHops: ast.barrelReExports.length,
                      callSiteCount: ast.callSites.length,
                      dynamicLoaders: ast.dynamicLoadingFiles,
                    },
                    model: verifierLlm.modelUsed,
                  });

                  verifiedMap.set(adv.packageName, {
                    verdict: finalVerdict,
                    confidence,
                    reasoning,
                    epistemicGuardTriggered,
                    ast,
                  });
                }

                return {
                  verifiedMap,
                  verifierNarrative: verifierLlm.content,
                };
              }
            );

            // ---------------- STAGE 3: REMEDIATION & BREAKING-CHANGE AGENT ----------------
            await Sentry.startSpan(
              {
                op: 'gen_ai.invoke_agent',
                name: 'invoke_agent RemediationArchitectAgent',
                attributes: {
                  'gen_ai.operation.name': 'invoke_agent',
                  'gen_ai.agent.name': 'RemediationArchitectAgent',
                  'gen_ai.conversation.id': conversationId,
                },
              },
              async (remSpan) => {
                const stageCtx: McpClientCallContext = { ...mcpCtx, parentSpan: remSpan };
                const compatByPkg = new Map<string, UpgradeCompatibilityReport>();

                if (!isV3) {
                  for (const adv of scannerOutput.targetAdvisories) {
                    const cRes = await invokeMcpToolWithTracing<UpgradeCompatibilityReport>(
                      'check_upgrade_breaking_changes',
                      {
                        packageName: adv.packageName,
                        installedVersion: adv.installedVersion,
                        fixedVersion: adv.fixedVersion,
                      },
                      stageCtx
                    );
                    mcpHttpCalls++;
                    compatByPkg.set(adv.packageName, cRes.data);
                  }
                } else {
                  await Promise.all(
                    scannerOutput.targetAdvisories.map(async (adv) => {
                      const cRes = await invokeMcpToolWithTracing<UpgradeCompatibilityReport>(
                        'check_upgrade_breaking_changes',
                        {
                          packageName: adv.packageName,
                          installedVersion: adv.installedVersion,
                          fixedVersion: adv.fixedVersion,
                        },
                        stageCtx
                      );
                      mcpHttpCalls++;
                      compatByPkg.set(adv.packageName, cRes.data);
                    })
                  );
                }

                const remPackets = scannerOutput.targetAdvisories.map((adv) => {
                  const ver = verifierOutput.verifiedMap.get(adv.packageName)!;
                  const compat = compatByPkg.get(adv.packageName)!;
                  return {
                    vulnId: adv.id,
                    packageName: adv.packageName,
                    installedVersion: adv.installedVersion,
                    fixedVersion: adv.fixedVersion,
                    verdict: ver.verdict,
                    upgradeCompatibility: compat,
                  };
                });

                const remPrompt = isV3
                  ? `Synthesize safe remediation plans for "${targetLabel}" from verified packets:
${JSON.stringify(remPackets)}
Return strict JSON:
{"executiveSummary":"2 crisp sentences","remediations":[{"packageName":"string","patch":"exact command or code mitigation"}]} `
                  : `Scanner Transcript:
${scannerOutput.scannerNarrative}
Verifier Transcript:
${verifierOutput.verifierNarrative}
npm Registry Compatibility Checks:
${JSON.stringify(remPackets, null, 2)}
Generate executiveSummary and exact safe patch/mitigation per package as strict JSON:
{"executiveSummary":"2 sentences","remediations":[{"packageName":"string","patch":"exact command or code mitigation"}]}`;

                // V3 shards RemediationAgent onto Groq `openai/gpt-oss-20b` (separate 8,000 TPM bucket #2!)
                // V2 hits Groq `openai/gpt-oss-120b` for the 3rd time in one run!
                const remLlm = await callTracedOpenWeightLlm({
                  agentName: 'RemediationArchitectAgent',
                  provider: 'groq',
                  model: isV3 ? 'openai/gpt-oss-20b' : 'openai/gpt-oss-120b',
                  fallback: isV3
                    ? { provider: 'groq', model: 'qwen/qwen3.8-27b' }
                    : { provider: 'cloudflare', model: '@cf/openai/gpt-oss-120b' },
                  allowInstantFailover: isV3,
                  conversationId,
                  messages: [
                    {
                      role: 'system',
                      content:
                        'You are RemediationArchitectAgent. Never recommend `npm update` when status is NO_UPSTREAM_PATCH, and always warn on MAJOR_BREAKING_CHANGE upgrades.',
                    },
                    { role: 'user', content: remPrompt },
                  ],
                  maxTokens: isV3 ? 550 : 1400,
                  telemetrySpans,
                });
                addLlmStats(stats, remLlm);

                const parsedRem = extractJsonBlock<{
                  executiveSummary?: string;
                  remediations?: Array<{ packageName?: string; patch?: string }>;
                }>(remLlm.content, {});

                executiveSummary =
                  parsedRem.executiveSummary ||
                  `Completed 3-agent verified audit across ${dependenciesScanned} dependencies and ${scannerOutput.targetAdvisories.length} OSV advisory targets.`;

                findings = scannerOutput.targetAdvisories.map((adv) => {
                  const ver = verifierOutput.verifiedMap.get(adv.packageName)!;
                  const compat = compatByPkg.get(adv.packageName)!;
                  const llmPatch = parsedRem.remediations?.find(
                    (r) => r.packageName === adv.packageName
                  )?.patch;

                  const defaultPatch =
                    compat.status === 'NO_UPSTREAM_PATCH'
                      ? `// NO UPSTREAM NPM PATCH EXISTS for ${adv.packageName}@${adv.installedVersion}\n// Replace package or enforce strict allowlist validation before ${ver.ast.callSites[0]?.file ?? 'call site'}`
                      : compat.status === 'MAJOR_BREAKING_CHANGE'
                        ? `# Breaking major upgrade (${adv.installedVersion} -> ${compat.recommendedVersion}): review API migration before installing\npnpm add ${adv.packageName}@${compat.recommendedVersion}`
                        : `pnpm up ${adv.packageName}@${compat.recommendedVersion ?? 'latest'}`;

                  return {
                    vulnId: adv.id,
                    aliases: adv.aliases,
                    packageName: adv.packageName,
                    installedVersion: adv.installedVersion,
                    fixedVersion: adv.fixedVersion,
                    severity: adv.severityLevel,
                    scannerClaim: `${adv.id} (${adv.severityLevel}): ${adv.summary}`,
                    verdict: ver.verdict,
                    verifierConfidence: ver.confidence,
                    verifierReasoning: ver.reasoning,
                    evidenceChain: ver.ast.callSites,
                    epistemicGuardTriggered: ver.epistemicGuardTriggered,
                    upgradeStatus: compat.status,
                    upgradeNotes:
                      compat.breakingNotes.length > 0
                        ? compat.breakingNotes
                        : [
                            `Verified compatible ${compat.semverJump} upgrade on npm (${adv.installedVersion} -> ${compat.recommendedVersion}).`,
                          ],
                    remediationPatch: llmPatch || defaultPatch,
                  };
                });
              }
            );
          }
        }

        const durationMs = Math.round(performance.now() - tStart);
        const sentryTraceId =
          Sentry.spanToJSON(rootSpan).trace_id || crypto.randomUUID().replace(/-/g, '');

        const exploitableCount = findings.filter(
          (f) => f.verdict === 'CONFIRMED_EXPLOITABLE'
        ).length;
        const falseAlarmEliminatedCount = findings.filter(
          (f) =>
            f.verdict === 'REACHABLE_STATIC_SAFE' ||
            f.verdict === 'DEV_OR_TEST_ONLY' ||
            f.verdict === 'VERIFIED_UNREACHABLE'
        ).length;
        const insufficientEvidenceCount = findings.filter(
          (f) => f.verdict === 'INSUFFICIENT_EVIDENCE'
        ).length;

        // Ground-truth evaluation when auditing a verified benchmark corpus scenario
        let groundTruthEvaluation: AuditRunResponse['groundTruthEvaluation'];
        if (params.target.mode === 'corpus' && params.target.corpusCaseId) {
          const corpusCase = getCorpusCaseById(params.target.corpusCaseId);
          if (corpusCase) {
            const primaryFinding =
              findings.find((f) => f.packageName === corpusCase.primaryPackage) ?? findings[0];
            const actualVerdict: ExposureVerdict =
              primaryFinding?.verdict ?? 'VERIFIED_UNREACHABLE';
            const actualUpgrade: UpgradeSafetyStatus =
              primaryFinding?.upgradeStatus ?? 'SAFE_PATCH_OR_MINOR';
            const verdictMatched = actualVerdict === corpusCase.expectedVerdict;
            const upgradeMatched = actualUpgrade === corpusCase.expectedUpgradeStatus;
            const isSilentFalseSafe =
              (corpusCase.expectedVerdict === 'CONFIRMED_EXPLOITABLE' ||
                corpusCase.expectedVerdict === 'INSUFFICIENT_EVIDENCE') &&
              actualVerdict === 'VERIFIED_UNREACHABLE';

            groundTruthEvaluation = {
              expectedVerdict: corpusCase.expectedVerdict,
              expectedUpgradeStatus: corpusCase.expectedUpgradeStatus,
              verdictMatched,
              upgradeMatched,
              isSilentFalseSafe,
            };

            rootSpan.setAttributes({
              'reachguard.eval.verdict_matched': verdictMatched,
              'reachguard.eval.upgrade_matched': upgradeMatched,
              'reachguard.eval.silent_false_safe': isSilentFalseSafe,
            });
          }
        }

        const totalTokens = stats.inputTokens + stats.outputTokens;
        rootSpan.setAttributes({
          'gen_ai.usage.input_tokens': stats.inputTokens,
          'gen_ai.usage.output_tokens': stats.outputTokens,
          'gen_ai.usage.reasoning.output_tokens': stats.reasoningTokens,
          'gen_ai.cost.total_tokens': Number(stats.shadowCostUsd.toFixed(6)),
          'reachguard.actual_spend_usd': 0,
          'reachguard.cloudflare.neurons_total': Number(stats.cloudflareNeurons.toFixed(3)),
          'reachguard.mcp.http_calls': mcpHttpCalls,
          'reachguard.findings.exploitable': exploitableCount,
          'reachguard.findings.insufficient_evidence': insufficientEvidenceCount,
        });

        const telemetry: TelemetrySummary = {
          sentryTraceId,
          conversationId,
          engineVersion,
          release,
          durationMs,
          inputTokens: stats.inputTokens,
          outputTokens: stats.outputTokens,
          reasoningTokens: stats.reasoningTokens,
          cachedTokens: stats.cachedTokens,
          totalTokens,
          actualDollarSpendUsd: 0,
          shadowMarketCostUsd: Number(stats.shadowCostUsd.toFixed(5)),
          cloudflareNeurons: Number(stats.cloudflareNeurons.toFixed(2)),
          groqPeakTpmUtilizationPct: stats.groqPeakTpmPct,
          mcpHttpCalls,
          toolErrorCount,
          silentAnomalyCount,
          rateLimitFallbackCount: stats.rateLimitFallbacks,
          spans: telemetrySpans,
        };

        return {
          runId,
          targetLabel,
          sourceUrl,
          engineVersion,
          dependenciesScanned,
          vulnerabilitiesFound: findings.length,
          exploitableCount,
          falseAlarmEliminatedCount,
          insufficientEvidenceCount,
          executiveSummary: scrubSensitiveText(executiveSummary),
          findings,
          telemetry,
          groundTruthEvaluation,
        };
      }
    );
      })
  );
}

/**
 * Multi-turn follow-up security copilot linked to the EXACT SAME `gen_ai.conversation.id`
 * so Sentry's Explore -> Conversations view replays the initial audit + user follow-up questions!
 */
export async function runFollowUpConversationTurn(params: {
  conversationId: string;
  question: string;
  auditContext: {
    targetLabel: string;
    engineVersion: EngineVersion;
    findings: AuditedFinding[];
  };
  history: Array<{ role: 'user' | 'assistant'; content: string }>;
}): Promise<{
  answer: string;
  reasoning: string;
  sentryTraceId: string;
  modelUsed: string;
  tokensUsed: number;
  durationMs: number;
}> {
  ensureServerSentryInitialized();
  const engineVersion = params.auditContext.engineVersion;
  const release = getReleaseForVersion(engineVersion);
  const environment = getEnvironmentForVersion(engineVersion);

  return telemetryReleaseStorage.run(
    { engineVersion, release, environment },
    () =>
      Sentry.withIsolationScope(async (scope) => {
    scope.setTag('reachguard.engine', params.auditContext.engineVersion);
    scope.setTag('reachguard.release', release);
    scope.setTag('environment', environment);
    Sentry.setConversationId(params.conversationId);

    return Sentry.startSpan(
      {
        op: 'gen_ai.invoke_agent',
        name: 'invoke_agent SecurityConversationCopilot',
        attributes: {
          'gen_ai.operation.name': 'invoke_agent',
          'gen_ai.agent.name': 'SecurityConversationCopilot',
          'gen_ai.conversation.id': params.conversationId,
          'reachguard.target_id': params.auditContext.targetLabel,
        },
      },
      async (rootSpan) => {
        const spans: SpanTelemetryRecord[] = [];
        const llmRes = await callTracedOpenWeightLlm({
          agentName: 'SecurityConversationCopilot',
          provider: 'groq',
          model: 'openai/gpt-oss-20b',
          fallback: { provider: 'cloudflare', model: '@cf/openai/gpt-oss-20b' },
          allowInstantFailover: true,
          conversationId: params.conversationId,
          messages: [
            {
              role: 'system',
              content: `You are ReachGuard's multi-turn Adversarial Security Copilot for "${params.auditContext.targetLabel}". Answer concisely using ONLY the verified AST & OSV audit findings below. Cite exact file:line call sites, taint sources, and semver breaking-change warnings.\nVerified Audit Context:\n${JSON.stringify(params.auditContext.findings)}`,
            },
            ...params.history.slice(-6).map((h) => ({
              role: h.role,
              content: h.content,
            })),
            {
              role: 'user',
              content: params.question,
            },
          ],
          maxTokens: 700,
          telemetrySpans: spans,
        });

        const sentryTraceId =
          Sentry.spanToJSON(rootSpan).trace_id || crypto.randomUUID().replace(/-/g, '');

        return {
          answer: llmRes.content,
          reasoning: llmRes.reasoning,
          sentryTraceId,
          modelUsed: llmRes.modelUsed,
          tokensUsed: llmRes.inputTokens + llmRes.outputTokens,
          durationMs: llmRes.durationMs,
        };
      }
    );
      })
  );
}
