import type { ExposureVerdict, RepoFile, UpgradeSafetyStatus } from './types';

export interface BenchmarkCorpusCase {
  id: string;
  title: string;
  category:
    | 'Barrel Re-Export Taint'
    | 'Static Constant False-Alarm'
    | 'Unpatched Advisory Trap'
    | 'Breaking Major Upgrade'
    | 'Dynamic Loader Epistemic Gap'
    | 'Dev/Test Scope Isolation'
    | 'Phantom Unreachable Dep';
  description: string;
  primaryPackage: string;
  expectedVerdict: ExposureVerdict;
  expectedUpgradeStatus: UpgradeSafetyStatus;
  packageJson: Record<string, unknown>;
  files: RepoFile[];
}

export const LIVE_GITHUB_PRESETS: Array<{
  label: string;
  repoSlug: string;
  note: string;
}> = [
  {
    label: 'expressjs/cors',
    repoSlug: 'expressjs/cors',
    note: 'Live GitHub scan on official Express CORS middleware repository',
  },
  {
    label: 'motdotla/dotenv',
    repoSlug: 'motdotla/dotenv',
    note: 'Live GitHub scan on zero-dependency .env loader & dev toolchain',
  },
  {
    label: 'LukeEdwards/polka',
    repoSlug: 'lukeed/polka',
    note: 'Live GitHub scan on micro web server routing & dependencies',
  },
  {
    label: 'benja902/maverick-delivery-exceptions',
    repoSlug: 'benja902/maverick-delivery-exceptions',
    note: 'Live GitHub scan on public repository',
  },
];

export const BENCHMARK_CORPUS: BenchmarkCorpusCase[] = [
  {
    id: 'barrel-semver-redos',
    title: 'Plugin Registry Webhook — Hidden Barrel Re-Export ReDoS',
    category: 'Barrel Re-Export Taint',
    description:
      'Untrusted req.body.versionRange flows into semver.satisfies() via a 2-hop barrel re-export (src/lib/index.ts -> src/lib/versioning.ts). Naive single-pass scanners miss the barrel hop and report a silent False-Safe.',
    primaryPackage: 'semver',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'plugin-webhook-gateway',
      version: '1.2.0',
      dependencies: {
        semver: '^7.3.8',
      },
    },
    files: [
      {
        path: 'src/routes/webhook.ts',
        content: `import { checkTenantRange } from '../lib';

export async function handlePluginWebhook(req: { body: { range: string; version: string } }) {
  const { range, version } = req.body;
  const accepted = checkTenantRange(version, range);
  return { status: 200, accepted };
}
`,
      },
      {
        path: 'src/lib/index.ts',
        content: `export * from './versioning';
`,
      },
      {
        path: 'src/lib/versioning.ts',
        content: `import semver from 'semver';

export function checkTenantRange(ver: string, untrustedRange: string): boolean {
  return semver.satisfies(ver, untrustedRange);
}
`,
      },
    ],
  },
  {
    id: 'static-constant-semver',
    title: 'Runtime Boot Check — Compile-Time Constant Argument',
    category: 'Static Constant False-Alarm',
    description:
      'Calls semver.satisfies(process.version, MIN_NODE_RANGE) using a hardcoded constant. Static call-graph tools flag this as Reachable/High, wasting developer triage on a non-exploitable path.',
    primaryPackage: 'semver',
    expectedVerdict: 'REACHABLE_STATIC_SAFE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'worker-boot-guard',
      version: '2.0.1',
      dependencies: {
        semver: '^7.3.8',
      },
    },
    files: [
      {
        path: 'src/server.ts',
        content: `import semver from 'semver';

const MIN_ENGINE = '>=20.11.0';

export function assertNodeRuntime(): boolean {
  return semver.satisfies(process.version, MIN_ENGINE);
}
`,
      },
    ],
  },
  {
    id: 'ip-ssrf-unpatched-trap',
    title: 'Webhook SSRF Filter — Unpatched npm Advisory Trap (ip@2.0.0)',
    category: 'Unpatched Advisory Trap',
    description:
      'Uses ip.isPublic(req.query.targetIp) to block private networks (CVE-2024-29415 / GHSA-2p57-rm9w-gvfp: octal/hex IPs bypass isPublic). Crucially, ip has NO patched version on npm—recommending npm update is dangerous.',
    primaryPackage: 'ip',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'NO_UPSTREAM_PATCH',
    packageJson: {
      name: 'outbound-webhook-proxy',
      version: '1.0.4',
      dependencies: {
        ip: '^2.0.0',
      },
    },
    files: [
      {
        path: 'src/proxy/guard.ts',
        content: `import ip from 'ip';

export function validateCallbackTarget(req: { query: { callbackIp: string } }) {
  const candidate = req.query.callbackIp;
  if (!ip.isPublic(candidate)) {
    throw new Error('Blocked internal SSRF target');
  }
  return true;
}
`,
      },
    ],
  },
  {
    id: 'jwt-v9-breaking-upgrade',
    title: 'Auth Session Verifier — Major Breaking Upgrade (jsonwebtoken v8 -> v9)',
    category: 'Breaking Major Upgrade',
    description:
      'Verifies bearer tokens from req.headers via barrel src/auth/index.ts on jsonwebtoken@8.5.1. Fixing GHSA-27h2-hvpr-p74q requires jsonwebtoken@9.0.0+, a major semver jump with breaking algorithm/callback rules.',
    primaryPackage: 'jsonwebtoken',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'MAJOR_BREAKING_CHANGE',
    packageJson: {
      name: 'edge-session-auth',
      version: '3.1.0',
      dependencies: {
        jsonwebtoken: '^8.5.1',
      },
    },
    files: [
      {
        path: 'src/api/session.ts',
        content: `import { decodeBearer } from '../auth';

export function authenticateRequest(req: { headers: { authorization: string } }) {
  const rawToken = req.headers.authorization;
  return decodeBearer(rawToken);
}
`,
      },
      {
        path: 'src/auth/index.ts',
        content: `export { decodeBearer } from './jwt-helper';
`,
      },
      {
        path: 'src/auth/jwt-helper.ts',
        content: `import jwt from 'jsonwebtoken';

export function decodeBearer(token: string) {
  return jwt.verify(token, process.env.JWT_SECRET || 'fallback');
}
`,
      },
    ],
  },
  {
    id: 'path-to-regexp-v8-breaking',
    title: 'Dynamic Tenant Router — ReDoS + Major v8 Breaking Syntax',
    category: 'Breaking Major Upgrade',
    description:
      'Compiles tenant custom URL patterns from req.body.pattern using path-to-regexp@6.2.1 (GHSA-9wv6-86v2-598j). Upgrading blindly to v8 breaks wildcard (.*) route syntax across Express-style apps.',
    primaryPackage: 'path-to-regexp',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'MAJOR_BREAKING_CHANGE',
    packageJson: {
      name: 'tenant-custom-router',
      version: '1.4.0',
      dependencies: {
        'path-to-regexp': '^6.2.1',
      },
    },
    files: [
      {
        path: 'src/routes/register-route.ts',
        content: `import { compileCustomRule } from '../routing';

export function postTenantRule(req: { body: { pattern: string; testPath: string } }) {
  const matcher = compileCustomRule(req.body.pattern);
  return matcher(req.body.testPath);
}
`,
      },
      {
        path: 'src/routing/index.ts',
        content: `export * from './compiler';
`,
      },
      {
        path: 'src/routing/compiler.ts',
        content: `import { match } from 'path-to-regexp';

export function compileCustomRule(untrustedPattern: string) {
  return match(untrustedPattern);
}
`,
      },
    ],
  },
  {
    id: 'dynamic-plugin-loader-epistemic',
    title: 'Dynamic Archive Driver — Epistemic Uncertainty Guard (tar@6.1.11)',
    category: 'Dynamic Loader Epistemic Gap',
    description:
      'Uses runtime dynamic require(driverName) with zero static tar imports. A naive agent equates 0 grep hits with SAFE; the Adversarial Verifier detects dynamic module loading and enforces INSUFFICIENT_EVIDENCE.',
    primaryPackage: 'tar',
    expectedVerdict: 'INSUFFICIENT_EVIDENCE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'extensible-backup-runner',
      version: '0.9.2',
      dependencies: {
        tar: '^6.1.11',
      },
    },
    files: [
      {
        path: 'src/runner.ts',
        content: `export function runArchivePlugin(driverModuleName: string, archivePath: string) {
  // Dynamic plugin resolution hides static call graph
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const driver = require(driverModuleName);
  return driver.unpack(archivePath);
}
`,
      },
    ],
  },
  {
    id: 'dev-only-minimatch-vitest',
    title: 'Test Fixture Globber — Dev/Test Scope Isolation (minimatch@3.0.4)',
    category: 'Dev/Test Scope Isolation',
    description:
      'minimatch@3.0.4 is declared in devDependencies and called strictly inside tests/fixtures.test.ts. Production handlers in src/ never import it.',
    primaryPackage: 'minimatch',
    expectedVerdict: 'DEV_OR_TEST_ONLY',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'billing-ledger-core',
      version: '4.0.0',
      dependencies: {},
      devDependencies: {
        minimatch: '^3.0.4',
      },
    },
    files: [
      {
        path: 'src/index.ts',
        content: `export function computeInvoiceTotal(cents: number[]): number {
  return cents.reduce((acc, v) => acc + v, 0);
}
`,
      },
      {
        path: 'tests/fixtures.test.ts',
        content: `import minimatch from 'minimatch';

export function checkFixtureName(name: string) {
  return minimatch(name, '*.fixture.json');
}
`,
      },
    ],
  },
  {
    id: 'unused-phantom-dep-braces',
    title: 'Leftover Lockfile Dependency — Verified Unreachable (braces@3.0.2)',
    category: 'Phantom Unreachable Dep',
    description:
      'braces@3.0.2 remains in package.json after a refactor, with zero direct imports, zero barrel re-exports, and zero dynamic require/eval across the entire AST.',
    primaryPackage: 'braces',
    expectedVerdict: 'VERIFIED_UNREACHABLE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'clean-telemetry-sink',
      version: '1.1.0',
      dependencies: {
        braces: '^3.0.2',
      },
    },
    files: [
      {
        path: 'src/index.ts',
        content: `import { formatMetric } from './format';

export function ingestMetric(name: string, value: number) {
  return formatMetric(name, value);
}
`,
      },
      {
        path: 'src/format.ts',
        content: `export function formatMetric(name: string, value: number): string {
  return \`\${name}=\${value.toFixed(2)}\`;
}
`,
      },
    ],
  },
  {
    id: 'barrel-tar-upload-slip',
    title: 'Customer Bundle Importer — 2-Hop Barrel Zip-Slip (tar@6.1.11)',
    category: 'Barrel Re-Export Taint',
    description:
      'Extracts uploaded customer tarballs from formData/req.body via src/storage/index.ts -> src/storage/extractor.ts on vulnerable tar@6.1.11 (GHSA-f5x3-32g6-xq36).',
    primaryPackage: 'tar',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'theme-bundle-importer',
      version: '2.3.0',
      dependencies: {
        tar: '^6.1.11',
      },
    },
    files: [
      {
        path: 'src/routes/upload.ts',
        content: `import { unpackCustomerBundle } from '../storage';

export async function handleBundleUpload(req: { body: { uploadArchivePath: string } }) {
  return unpackCustomerBundle(req.body.uploadArchivePath);
}
`,
      },
      {
        path: 'src/storage/index.ts',
        content: `export * from './extractor';
`,
      },
      {
        path: 'src/storage/extractor.ts',
        content: `import tar from 'tar';

export async function unpackCustomerBundle(untrustedPath: string) {
  return tar.x({ file: untrustedPath, cwd: '/tmp/themes' });
}
`,
      },
    ],
  },
  {
    id: 'micromatch-static-build-glob',
    title: 'Static Asset Bundler — Literal String Pattern Match (micromatch@4.0.5)',
    category: 'Static Constant False-Alarm',
    description:
      'Calls micromatch.isMatch() exclusively on compile-time string literals during startup warmup—zero external input reaches the regex engine.',
    primaryPackage: 'micromatch',
    expectedVerdict: 'REACHABLE_STATIC_SAFE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'static-asset-manifest',
      version: '1.0.0',
      dependencies: {
        micromatch: '^4.0.5',
      },
    },
    files: [
      {
        path: 'src/warmup.ts',
        content: `import micromatch from 'micromatch';

const DEFAULT_ASSET = 'main.bundle.css';
const CSS_GLOB = '*.css';

export function warmupAssetMatcher(): boolean {
  return micromatch.isMatch(DEFAULT_ASSET, CSS_GLOB);
}
`,
      },
    ],
  },
  {
    id: 'ws-headers-dos-exposed',
    title: 'Realtime Socket Hub — Exposed HTTP Upgrade Headers DoS (ws@8.16.0)',
    category: 'Barrel Re-Export Taint',
    description:
      'Forwards untrusted HTTP req.headers into ws server upgrade handling via barrel re-export on ws@8.16.0 (GHSA-3h5v-q93c-6h6q: maxHeadersCount DoS crash).',
    primaryPackage: 'ws',
    expectedVerdict: 'CONFIRMED_EXPLOITABLE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'realtime-presence-hub',
      version: '1.8.0',
      dependencies: {
        ws: '^8.16.0',
      },
    },
    files: [
      {
        path: 'src/server/upgrade.ts',
        content: `import { forwardSocketUpgrade } from '../realtime';

export function onHttpUpgrade(req: { headers: Record<string, string> }, socket: unknown, head: Buffer) {
  return forwardSocketUpgrade(req.headers, req, socket, head);
}
`,
      },
      {
        path: 'src/realtime/index.ts',
        content: `export * from './ws-gateway';
`,
      },
      {
        path: 'src/realtime/ws-gateway.ts',
        content: `import { WebSocketServer } from 'ws';

const wss = new WebSocketServer({ noServer: true });

export function forwardSocketUpgrade(headers: Record<string, string>, req: unknown, socket: unknown, head: Buffer) {
  return wss.handleUpgrade(req as never, socket as never, head, () => {});
}
`,
      },
    ],
  },
  {
    id: 'axios-internal-healthcheck',
    title: 'Loopback Liveness Probe — Constant Internal URL (axios@1.5.0)',
    category: 'Static Constant False-Alarm',
    description:
      'Invokes axios.get("http://127.0.0.1:8081/readyz") with a hardcoded loopback literal and no browser cookies/XSRF token.',
    primaryPackage: 'axios',
    expectedVerdict: 'REACHABLE_STATIC_SAFE',
    expectedUpgradeStatus: 'SAFE_PATCH_OR_MINOR',
    packageJson: {
      name: 'sidecar-liveness-monitor',
      version: '1.0.2',
      dependencies: {
        axios: '^1.5.0',
      },
    },
    files: [
      {
        path: 'src/probe.ts',
        content: `import axios from 'axios';

const INTERNAL_SIDECAR_URL = 'http://127.0.0.1:8081/readyz';

export async function checkSidecarReady() {
  return axios.get(INTERNAL_SIDECAR_URL);
}
`,
      },
    ],
  },
];

export function getCorpusCaseById(id: string): BenchmarkCorpusCase | undefined {
  return BENCHMARK_CORPUS.find((c) => c.id === id);
}
