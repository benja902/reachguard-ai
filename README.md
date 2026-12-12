# ReachGuard AI

**Self-verifying 3-agent JS/TS vulnerability exploitability & breaking-change auditor instrumented end-to-end with Sentry Agent Tracing (`@sentry/nextjs` v11), Conversations, `gen_ai.decide`, and distributed MCP server tracing (`mcp.server`).**

Built on a strict **$0.00 free-tier infrastructure budget** by sharding open-weight inference workloads across **Cloudflare Workers AI** (`@cf/zai-org/glm-4.7-flash`, `@cf/google/gemma-4-26b-a4b-it`) and **Groq** (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.8-27b`) while querying live **Google OSV.dev**, **npm Registry**, and **GitHub REST APIs**.

- **Live Zero-Login Workbench:** https://reachguard-ai.vercel.app
- **1080p Video Walkthrough (YouTube):** https://youtu.be/WvLXu0QxN3M
- **StreamableHTTP MCP Server:** https://reachguard-ai.vercel.app/api/mcp
- **DEV.to Challenge Post:** https://dev.to/benja902/one-delivery-one-snapshot-3mhn

---

## Why ReachGuard AI Exists

Standard `npm audit` and static reachability scanners suffer from three costly blind spots:

1. **`Reachable ≠ Exploitable`:** Static call-graph checkers flag functions called solely with compile-time constants (`semver.satisfies(process.version, '>=20.11.0')`), flooding teams with non-exploitable alerts.
2. **Silent False-Safes (`0 matches ≠ Safe`):** Single-pass AI agents equate empty grep results with safety—missing 2-hop barrel `export * from` re-exports or runtime `require(pluginName)` loaders while returning HTTP 200 and zero exceptions.
3. **Upgrade Traps:** Recommending `npm update` on advisories with **no upstream npm patch** (`ip@2.0.0` `GHSA-2p57-rm9w-gvfp`) or across **major semver breaking boundaries** (`jsonwebtoken` v8 → v9, `path-to-regexp` v6 → v8) breaks builds or leaves services exposed.

---

## Architecture & Distributed Sentry Span Hierarchy

```text
POST /api/audit (Sentry Distributed Trace)
 └── gen_ai.invoke_agent ReachGuardOrchestrator (gen_ai.conversation.id)
      ├── gen_ai.invoke_agent SecurityScannerAgent
      │    ├── gen_ai.execute_tool fetch_repo_manifest ──► mcp.server (StreamableHTTP)
      │    ├── gen_ai.execute_tool query_osv_advisories ─► mcp.server ──► api.osv.dev
      │    └── gen_ai.chat @cf/zai-org/glm-4.7-flash (Cloudflare Workers AI Neurons)
      ├── gen_ai.invoke_agent AdversarialVerifierAgent
      │    ├── gen_ai.execute_tool trace_js_symbol_exposure (parallel AST + Taint) ──► mcp.server
      │    ├── gen_ai.chat openai/gpt-oss-120b (Groq reasoning_tokens + text parts)
      │    └── gen_ai.decide exposureVerdict (ChoiceQuestion probabilities + NoulQuestion)
      └── gen_ai.invoke_agent RemediationArchitectAgent
           ├── gen_ai.execute_tool check_upgrade_breaking_changes ──► mcp.server ──► registry.npmjs.org
           └── gen_ai.chat openai/gpt-oss-20b (Groq separate 8,000 TPM quota pool)
```

---

## Three Tracked Releases (`V1` → `V2` → `V3`)

- **`reachguard@1.0.0-baseline` (`V1`):** Single unverified agent. Exposes unstripped `^` semver schema faults against OSV, raw OSV JSON token bloat, and silent HTTP 200 False-Safe verdicts on barrel re-exports and dynamic loaders.
- **`reachguard@2.0.0-verified` (`V2`):** Introduces the 3-agent TypeScript AST + taint + Epistemic Gate pipeline. Eliminates silent False-Safes, **but** triggers a severe token & p95 latency regression by crowding all 3 agents onto a single Groq `8,000 TPM` free-tier bucket with sequential MCP calls and cumulative transcript handoffs.
- **`reachguard@3.0.0-optimized` (`V3`):** Guided by Sentry Agent Tracing waterfalls and token/tool breakdowns:
  - Shards agents across Cloudflare Free Neurons + two independent Groq `8,000 TPM` model buckets with instant cross-provider 429 spillover.
  - Batches OSV lookups (`/v1/querybatch`), prunes advisory bloat (~88%), and runs parallel AST/npm MCP checks using `Sentry.withActiveSpan` parent binding.
  - Replaces raw transcript forwarding with typed `EvidencePacket` handoffs.

---

## Quick Start

```bash
cp .env.example .env.local
# Add SENTRY_DSN, GROQ_API_KEY, CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID

pnpm install
pnpm test               # Run Vitest AST, epistemic gate, PII scrubber & MCP tests
pnpm dev                # Launch Workbench + StreamableHTTP MCP Server at http://localhost:3040
pnpm benchmark:sentry   # Execute 36-run V1/V2/V3 corpus benchmark + multi-turn Conversations to Sentry
pnpm mcp:standalone     # Optional: run standalone StreamableHTTP MCP server on port 4410
```
