import semver from 'semver';
import type {
  DependencyEntry,
  OsvVulnerabilitySummary,
  RepoFile,
  UpgradeCompatibilityReport,
  UpgradeSafetyStatus,
} from './types';
import { getCorpusCaseById } from './benchmark-corpus';

export interface ResolvedRepositorySnapshot {
  label: string;
  sourceUrl?: string;
  dependencies: DependencyEntry[];
  files: RepoFile[];
  rawManifestText: string;
}

// TTL caches so live V1 vs V2 vs V3 comparison on the same repo is resilient against GitHub 60 req/hr free quota
const repoSnapshotCache = new Map<string, { expiresAt: number; data: ResolvedRepositorySnapshot }>();
const osvDetailCache = new Map<string, Record<string, unknown>>();
const npmPackumentCache = new Map<string, { expiresAt: number; data: Record<string, unknown> }>();

export function cleanSemverPin(rawRange: string): string {
  const cleaned = rawRange.trim().replace(/^[~^>=<\s]+/, '');
  const coerced = semver.coerce(cleaned);
  return coerced ? coerced.version : cleaned;
}

export function extractDependenciesFromPackageJson(
  pkgJson: Record<string, unknown>,
  stripRanges: boolean
): DependencyEntry[] {
  const entries: DependencyEntry[] = [];
  const deps = (pkgJson.dependencies ?? {}) as Record<string, string>;
  const devDeps = (pkgJson.devDependencies ?? {}) as Record<string, string>;

  for (const [name, rawRange] of Object.entries(deps)) {
    if (typeof rawRange !== 'string') continue;
    entries.push({
      name,
      rawRange,
      resolvedVersion: stripRanges ? cleanSemverPin(rawRange) : rawRange,
      scope: 'dependencies',
    });
  }
  for (const [name, rawRange] of Object.entries(devDeps)) {
    if (typeof rawRange !== 'string') continue;
    entries.push({
      name,
      rawRange,
      resolvedVersion: stripRanges ? cleanSemverPin(rawRange) : rawRange,
      scope: 'devDependencies',
    });
  }
  return entries;
}

export function parseGitHubRepoSlug(input: string): { owner: string; repo: string } {
  const trimmed = input.trim().replace(/\/+$/, '').replace(/\.git$/, '');
  const urlMatch = trimmed.match(/github\.com\/([^/]+)\/([^/#?]+)/i);
  if (urlMatch) {
    return { owner: urlMatch[1], repo: urlMatch[2] };
  }
  const parts = trimmed.split('/').filter(Boolean);
  if (parts.length >= 2) {
    return { owner: parts[0], repo: parts[1] };
  }
  throw new Error(`Invalid GitHub repository identifier "${input}". Expected "owner/repo" or GitHub URL.`);
}

export async function fetchRepositorySnapshot(params: {
  mode: 'github' | 'corpus';
  repoSlug?: string;
  ref?: string;
  corpusCaseId?: string;
  githubToken?: string;
  stripSemverRanges: boolean;
}): Promise<ResolvedRepositorySnapshot> {
  if (params.mode === 'corpus') {
    const c = getCorpusCaseById(params.corpusCaseId || 'barrel-semver-redos');
    if (!c) {
      throw new Error(`Unknown benchmark corpus case: ${params.corpusCaseId}`);
    }
    const rawManifestText = JSON.stringify(c.packageJson, null, 2);
    return {
      label: `${c.id} (${c.title})`,
      dependencies: extractDependenciesFromPackageJson(c.packageJson, params.stripSemverRanges),
      files: c.files,
      rawManifestText,
    };
  }

  const { owner, repo } = parseGitHubRepoSlug(params.repoSlug || '');
  const cacheKey = `${owner}/${repo}@${params.ref || 'HEAD'}`;
  const cached = repoSnapshotCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    const pkgJson = JSON.parse(cached.data.rawManifestText) as Record<string, unknown>;
    return {
      ...cached.data,
      dependencies: extractDependenciesFromPackageJson(pkgJson, params.stripSemverRanges),
    };
  }

  const token = params.githubToken || process.env.GITHUB_TOKEN;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'ReachGuard-AI-Sentry-Challenge/3.0',
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const repoMetaRes = await fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers });
  if (!repoMetaRes.ok) {
    const errBody = await repoMetaRes.text();
    throw new Error(`GitHub API ${repoMetaRes.status} for ${owner}/${repo}: ${errBody.slice(0, 180)}`);
  }
  const repoMeta = (await repoMetaRes.json()) as { default_branch?: string; html_url?: string };
  const branch = params.ref || repoMeta.default_branch || 'main';

  const treeRes = await fetch(
    `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
    { headers }
  );
  if (!treeRes.ok) {
    throw new Error(`Failed to load GitHub file tree (${treeRes.status}) for ${owner}/${repo}@${branch}`);
  }
  const treeJson = (await treeRes.json()) as {
    tree?: Array<{ path: string; type: string; size?: number }>;
  };
  const allEntries = treeJson.tree ?? [];

  // Find root package.json (or first workspace package.json)
  const pkgEntry =
    allEntries.find((e) => e.path === 'package.json') ??
    allEntries.find((e) => e.path.endsWith('/package.json') && !e.path.includes('node_modules'));

  if (!pkgEntry) {
    throw new Error(`No package.json found in ${owner}/${repo}@${branch} (ReachGuard targets JS/TS/npm repositories).`);
  }

  const fetchRawFile = async (filePath: string): Promise<string> => {
    const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${filePath}`;
    const rawRes = await fetch(rawUrl, {
      headers: { 'User-Agent': 'ReachGuard-AI-Sentry-Challenge/3.0' },
    });
    if (!rawRes.ok) {
      throw new Error(`Failed to fetch raw file ${filePath} (${rawRes.status})`);
    }
    return rawRes.text();
  };

  const rawManifestText = await fetchRawFile(pkgEntry.path);
  const pkgJson = JSON.parse(rawManifestText) as Record<string, unknown>;

  // Select up to 18 most relevant JS/TS source files via raw.githubusercontent.com (0 GitHub API rate-limit cost!)
  const codeCandidates = allEntries
    .filter(
      (e) =>
        e.type === 'blob' &&
        /\.[cm]?[jt]sx?$/i.test(e.path) &&
        !e.path.includes('node_modules/') &&
        !e.path.includes('dist/') &&
        !e.path.includes('build/') &&
        !e.path.endsWith('.d.ts') &&
        (e.size ?? 0) < 85_000
    )
    .sort((a, b) => {
      const score = (p: string) =>
        (/(?:src|lib|app|api|routes|server)\//i.test(p) ? 0 : 10) +
        (/\.(?:test|spec)\./i.test(p) ? 20 : 0) +
        p.split('/').length;
      return score(a.path) - score(b.path);
    })
    .slice(0, 18);

  const files: RepoFile[] = await Promise.all(
    codeCandidates.map(async (entry) => ({
      path: entry.path,
      content: await fetchRawFile(entry.path),
    }))
  );

  const snapshot: ResolvedRepositorySnapshot = {
    label: `${owner}/${repo}`,
    sourceUrl: repoMeta.html_url || `https://github.com/${owner}/${repo}`,
    dependencies: extractDependenciesFromPackageJson(pkgJson, params.stripSemverRanges),
    files,
    rawManifestText,
  };

  repoSnapshotCache.set(cacheKey, {
    expiresAt: Date.now() + 10 * 60 * 1000,
    data: snapshot,
  });

  return snapshot;
}

function classifySeverity(vuln: Record<string, unknown>): 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW' | 'UNKNOWN' {
  const dbSpec = vuln.database_specific as Record<string, unknown> | undefined;
  const rawSev = String(dbSpec?.severity ?? '').toUpperCase();
  if (rawSev === 'CRITICAL') return 'CRITICAL';
  if (rawSev === 'HIGH') return 'HIGH';
  if (rawSev === 'MODERATE' || rawSev === 'MEDIUM') return 'MODERATE';
  if (rawSev === 'LOW') return 'LOW';
  return 'HIGH';
}

function extractFixedVersionAndSymbols(
  vuln: Record<string, unknown>,
  packageName: string,
  installedVersion: string
): { fixedVersion: string | null; symbols: string[] } {
  const affected = (vuln.affected as Array<Record<string, unknown>> | undefined) ?? [];
  let bestFixed: string | null = null;
  const symbols = new Set<string>();
  const coercedInstalled = semver.coerce(installedVersion)?.version ?? installedVersion;

  for (const item of affected) {
    const pkg = item.package as { name?: string } | undefined;
    if (pkg?.name && pkg.name !== packageName) continue;

    // Extract OSV ecosystem_specific imports/functions if listed
    const eco = item.ecosystem_specific as { imports?: Array<{ symbols?: string[] }> } | undefined;
    for (const imp of eco?.imports ?? []) {
      for (const s of imp.symbols ?? []) symbols.add(s);
    }

    const ranges = (item.ranges as Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>) ?? [];
    for (const r of ranges) {
      const events = r.events ?? [];
      for (const ev of events) {
        if (
          ev.fixed &&
          semver.valid(ev.fixed) &&
          semver.valid(coercedInstalled) &&
          semver.gt(ev.fixed, coercedInstalled)
        ) {
          if (!bestFixed || semver.lt(ev.fixed, bestFixed)) {
            bestFixed = ev.fixed;
          }
        }
      }
    }
  }

  // Only trust structured OSV `ecosystem_specific.imports[].symbols`; never scrape markdown prose backticks
  // (e.g. `X-XSRF-TOKEN` or `withCredentials`), which falsely filter out legitimate AST call sites like `axios.get()`.
  return { fixedVersion: bestFixed, symbols: Array.from(symbols).slice(0, 8) };
}

/**
 * Queries LIVE Google OSV.dev API.
 * - When `batchMode = false` (V1 / V2), queries `/v1/query` per package. Note: if V1 passes an unstripped
 *   semver range like `"^7.3.8"`, OSV.dev genuinely returns `{}` (HTTP 200 with 0 vulns — real-world silent schema bug!).
 * - When `batchMode = true` (V3), uses `/v1/querybatch` in a single roundtrip + hydrates unique IDs in parallel,
 *   pruning massive `affected[].versions` arrays (~88% payload reduction).
 */
export async function queryLiveOsvAdvisories(params: {
  dependencies: DependencyEntry[];
  batchMode: boolean;
  includeRawBloat: boolean;
}): Promise<{
  advisories: OsvVulnerabilitySummary[];
  rawSerializationForPrompt: string;
  httpCallsMade: number;
  unstrippedRangeCount: number;
}> {
  const deps = params.dependencies.slice(0, 25);
  let httpCallsMade = 0;
  let unstrippedRangeCount = 0;

  for (const d of deps) {
    if (/^[~^>=<]/.test(d.resolvedVersion.trim())) {
      unstrippedRangeCount++;
    }
  }

  const rawVulnRecords: Array<{ dep: DependencyEntry; vuln: Record<string, unknown> }> = [];

  if (!params.batchMode) {
    // Sequential per-package calls (V1 & V2 pattern — clearly visible staircase in Sentry Waterfall!)
    for (const dep of deps) {
      httpCallsMade++;
      const res = await fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          package: { name: dep.name, ecosystem: 'npm' },
          version: dep.resolvedVersion,
        }),
      });
      if (!res.ok) continue;
      const data = (await res.json()) as { vulns?: Array<Record<string, unknown>> };
      for (const v of data.vulns ?? []) {
        if (v.id) osvDetailCache.set(String(v.id), v);
        rawVulnRecords.push({ dep, vuln: v });
      }
    }
  } else {
    // V3 Optimization: Single batched `/v1/querybatch` + parallel detail hydration
    if (deps.length > 0) {
      httpCallsMade++;
      const batchRes = await fetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: deps.map((dep) => ({
            package: { name: dep.name, ecosystem: 'npm' },
            version: dep.resolvedVersion,
          })),
        }),
      });
      if (batchRes.ok) {
        const batchData = (await batchRes.json()) as {
          results?: Array<{ vulns?: Array<{ id: string }> }>;
        };
        const results = batchData.results ?? [];
        const idsToHydrate = new Set<string>();
        results.forEach((r) => {
          for (const v of r.vulns ?? []) {
            if (v.id && !osvDetailCache.has(v.id)) idsToHydrate.add(v.id);
          }
        });

        await Promise.all(
          Array.from(idsToHydrate).map(async (id) => {
            httpCallsMade++;
            const vRes = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
            if (vRes.ok) {
              const full = (await vRes.json()) as Record<string, unknown>;
              osvDetailCache.set(id, full);
            }
          })
        );

        results.forEach((r, idx) => {
          const dep = deps[idx];
          for (const stub of r.vulns ?? []) {
            const full = osvDetailCache.get(stub.id);
            if (full) rawVulnRecords.push({ dep, vuln: full });
          }
        });
      }
    }
  }

  const advisories: OsvVulnerabilitySummary[] = rawVulnRecords.map(({ dep, vuln }) => {
    const rawStr = JSON.stringify(vuln);
    const { fixedVersion, symbols } = extractFixedVersionAndSymbols(
      vuln,
      dep.name,
      dep.resolvedVersion
    );
    const summaryObj: OsvVulnerabilitySummary = {
      id: String(vuln.id ?? 'UNKNOWN'),
      aliases: ((vuln.aliases as string[] | undefined) ?? []).slice(0, 4),
      summary: String(vuln.summary ?? String(vuln.details ?? '').slice(0, 200)),
      severityLevel: classifySeverity(vuln),
      packageName: dep.name,
      installedVersion: cleanSemverPin(dep.resolvedVersion),
      fixedVersion,
      vulnerableSymbols: symbols,
      rawPayloadBytes: Buffer.byteLength(rawStr, 'utf8'),
      prunedPayloadBytes: 0,
    };
    summaryObj.prunedPayloadBytes = Buffer.byteLength(JSON.stringify(summaryObj), 'utf8');
    return summaryObj;
  });

  const rawSerializationForPrompt = params.includeRawBloat
    ? JSON.stringify(rawVulnRecords.map((r) => r.vuln)).slice(0, 22_000)
    : JSON.stringify(advisories);

  return {
    advisories,
    rawSerializationForPrompt,
    httpCallsMade,
    unstrippedRangeCount,
  };
}

/**
 * Queries LIVE `registry.npmjs.org/<pkg>` to verify whether upgrading from `installedVersion`
 * to `fixedVersion` crosses a major semver boundary, changes module format (CJS -> ESM-only),
 * raises minimum Node.js engine requirements, or has NO upstream patch available!
 */
export async function checkLiveNpmUpgradeCompatibility(params: {
  packageName: string;
  installedVersion: string;
  fixedVersion: string | null;
}): Promise<UpgradeCompatibilityReport> {
  const cleanInstalled = cleanSemverPin(params.installedVersion);
  const cacheKey = params.packageName;
  let packument = npmPackumentCache.get(cacheKey)?.data;

  if (!packument || (npmPackumentCache.get(cacheKey)?.expiresAt ?? 0) < Date.now()) {
    const res = await fetch(`https://registry.npmjs.org/${encodeURIComponent(params.packageName)}`, {
      headers: { Accept: 'application/vnd.npm.install-v1+json, application/json' },
    });
    if (res.ok) {
      packument = (await res.json()) as Record<string, unknown>;
      npmPackumentCache.set(cacheKey, {
        expiresAt: Date.now() + 15 * 60 * 1000,
        data: packument,
      });
    }
  }

  const distTags = (packument?.['dist-tags'] as Record<string, string> | undefined) ?? {};
  const latestVersion = distTags.latest ?? null;
  const versionsMap = (packument?.versions as Record<string, Record<string, unknown>> | undefined) ?? {};

  // Case 1: Advisory has NO fixed version on OSV (e.g. ip@2.0.0 GHSA-2p57-rm9w-gvfp!)
  if (!params.fixedVersion) {
    return {
      packageName: params.packageName,
      installedVersion: cleanInstalled,
      recommendedVersion: null,
      latestRegistryVersion: latestVersion,
      status: 'NO_UPSTREAM_PATCH',
      semverJump: 'none',
      breakingNotes: [
        `OSV advisory lists NO patched version for "${params.packageName}" (latest on npm is ${latestVersion ?? 'unpatched'}).`,
        'Running `npm update` or `npm audit fix` leaves the vulnerability active. Replace the package or add strict input validation before the call site.',
      ],
      moduleFormatChange: false,
      nodeEngineRequirement: null,
    };
  }

  const cleanFixed = cleanSemverPin(params.fixedVersion);
  const diff =
    semver.valid(cleanInstalled) && semver.valid(cleanFixed)
      ? semver.diff(cleanInstalled, cleanFixed)
      : null;

  const installedMeta = versionsMap[cleanInstalled] ?? {};
  const targetMeta = versionsMap[cleanFixed] ?? (latestVersion ? versionsMap[latestVersion] : {}) ?? {};

  const oldType = String(installedMeta.type ?? 'commonjs');
  const newType = String(targetMeta.type ?? 'commonjs');
  const moduleFormatChange = oldType !== newType && newType === 'module';

  const newEngines = (targetMeta.engines as Record<string, string> | undefined)?.node ?? null;
  const oldEngines = (installedMeta.engines as Record<string, string> | undefined)?.node ?? null;

  const isMajor = diff === 'major' || diff === 'premajor';
  const breakingNotes: string[] = [];

  if (isMajor) {
    breakingNotes.push(
      `Patched version ${cleanFixed} crosses a MAJOR semver boundary from ${cleanInstalled} (${semver.major(cleanInstalled)}.x -> ${semver.major(cleanFixed)}.x).`
    );
  }
  if (moduleFormatChange) {
    breakingNotes.push(
      `Module format breaking change: ${params.packageName}@${cleanFixed} switched to ESM-only ("type": "module"), which breaks CommonJS require() callers.`
    );
  }
  if (newEngines && newEngines !== oldEngines) {
    breakingNotes.push(
      `Node.js engine constraint changed from "${oldEngines ?? 'unspecified'}" to "${newEngines}".`
    );
  }

  const status: UpgradeSafetyStatus =
    isMajor || moduleFormatChange ? 'MAJOR_BREAKING_CHANGE' : 'SAFE_PATCH_OR_MINOR';

  const semverJump: 'patch' | 'minor' | 'major' | 'none' = isMajor
    ? 'major'
    : diff === 'minor' || diff === 'preminor'
      ? 'minor'
      : diff === 'patch' || diff === 'prepatch'
        ? 'patch'
        : 'none';

  return {
    packageName: params.packageName,
    installedVersion: cleanInstalled,
    recommendedVersion: cleanFixed,
    latestRegistryVersion: latestVersion,
    status,
    semverJump,
    breakingNotes,
    moduleFormatChange,
    nodeEngineRequirement: newEngines,
  };
}
