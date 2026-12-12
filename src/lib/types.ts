export type EngineVersion = 'v1' | 'v2' | 'v3';

export type ExposureVerdict =
  | 'CONFIRMED_EXPLOITABLE'
  | 'REACHABLE_STATIC_SAFE'
  | 'DEV_OR_TEST_ONLY'
  | 'VERIFIED_UNREACHABLE'
  | 'INSUFFICIENT_EVIDENCE';

export type UpgradeSafetyStatus =
  | 'SAFE_PATCH_OR_MINOR'
  | 'MAJOR_BREAKING_CHANGE'
  | 'NO_UPSTREAM_PATCH';

export interface RepoFile {
  path: string;
  content: string;
}

export interface TargetRepositoryInput {
  mode: 'github' | 'corpus';
  /** e.g. "expressjs/express" or full GitHub URL */
  repoSlug?: string;
  ref?: string;
  corpusCaseId?: string;
  githubToken?: string;
}

export interface DependencyEntry {
  name: string;
  rawRange: string;
  resolvedVersion: string;
  scope: 'dependencies' | 'devDependencies';
}

export interface OsvVulnerabilitySummary {
  id: string;
  aliases: string[];
  summary: string;
  severityScore?: string;
  severityLevel: 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'UNKNOWN';
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  vulnerableSymbols: string[];
  rawPayloadBytes: number;
  prunedPayloadBytes: number;
}

export interface CallSiteEvidence {
  file: string;
  line: number;
  codeSnippet: string;
  importedViaBarrel: string | null;
  calledSymbol: string;
  taintSource: string | null;
  isConstantArgOnly: boolean;
  isTestOrDevFile: boolean;
}

export interface AstExposureReport {
  packageName: string;
  filesScanned: number;
  directImports: string[];
  barrelReExports: Array<{ barrelFile: string; targetFile: string }>;
  dynamicLoadingFiles: string[];
  callSites: CallSiteEvidence[];
  deterministicHint: ExposureVerdict;
}

export interface UpgradeCompatibilityReport {
  packageName: string;
  installedVersion: string;
  recommendedVersion: string | null;
  latestRegistryVersion: string | null;
  status: UpgradeSafetyStatus;
  semverJump: 'patch' | 'minor' | 'major' | 'none';
  breakingNotes: string[];
  moduleFormatChange: boolean;
  nodeEngineRequirement: string | null;
}

export interface AuditedFinding {
  vulnId: string;
  aliases: string[];
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
  severity: string;
  scannerClaim: string;
  verdict: ExposureVerdict;
  verifierConfidence: number;
  verifierReasoning: string;
  evidenceChain: CallSiteEvidence[];
  epistemicGuardTriggered: boolean;
  upgradeStatus: UpgradeSafetyStatus;
  upgradeNotes: string[];
  remediationPatch: string;
}

export interface SpanTelemetryRecord {
  id: string;
  op: 'gen_ai.invoke_agent' | 'gen_ai.chat' | 'gen_ai.execute_tool' | 'gen_ai.decide' | 'mcp.http';
  name: string;
  agent?: string;
  provider?: 'groq' | 'cloudflare' | 'mcp';
  model?: string;
  durationMs: number;
  inputTokens?: number;
  outputTokens?: number;
  reasoningTokens?: number;
  neurons?: number;
  status: 'ok' | 'degraded' | 'error';
  note?: string;
}

export interface TelemetrySummary {
  sentryTraceId: string;
  conversationId: string;
  engineVersion: EngineVersion;
  release: string;
  durationMs: number;
  inputTokens: number;
  outputTokens: number;
  reasoningTokens: number;
  cachedTokens: number;
  totalTokens: number;
  actualDollarSpendUsd: number;
  shadowMarketCostUsd: number;
  cloudflareNeurons: number;
  groqPeakTpmUtilizationPct: number;
  mcpHttpCalls: number;
  toolErrorCount: number;
  silentAnomalyCount: number;
  rateLimitFallbackCount: number;
  spans: SpanTelemetryRecord[];
}

export interface AuditRunResponse {
  runId: string;
  targetLabel: string;
  sourceUrl?: string;
  engineVersion: EngineVersion;
  dependenciesScanned: number;
  vulnerabilitiesFound: number;
  exploitableCount: number;
  falseAlarmEliminatedCount: number;
  insufficientEvidenceCount: number;
  executiveSummary: string;
  findings: AuditedFinding[];
  telemetry: TelemetrySummary;
  groundTruthEvaluation?: {
    expectedVerdict: ExposureVerdict;
    expectedUpgradeStatus: UpgradeSafetyStatus;
    verdictMatched: boolean;
    upgradeMatched: boolean;
    isSilentFalseSafe: boolean;
  };
}
