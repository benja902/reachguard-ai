# ReachGuard AI — Design System (`Operate` Mode)

## Purpose & Scene
ReachGuard AI is an adversarial vulnerability exploitability and breaking-change workbench operated by security and platform engineers in bright or mixed studio lighting on high-DPI displays. Clarity, tabular alignment, and unambiguous epistemic state outrank ornament.

## Color Tokens
- **Command Rail (`--bg-navy`):** `#0F2236` (`--bg-navy-elevated`: `#17304A`)
- **Inspection Ground (`--bg-ground`):** `#F2F5F8`
- **Panel Surface (`--bg-panel`):** `#FFFFFF` with `1px solid #CFDBE6` hairline elevation (no ghost shadows)
- **Primary Action (`--accent-cobalt`):** `#175CD3` (`#E7F0FD` selection tint)
- **Semantic Verdict States:**
  - `CONFIRMED_EXPLOITABLE` / Silent False-Safe: `#C42B23` on `#FDECEB`
  - `INSUFFICIENT_EVIDENCE` / `MAJOR_BREAKING_CHANGE`: `#A35908` on `#FEF4E6`
  - `REACHABLE_STATIC_SAFE` / `VERIFIED_UNREACHABLE`: `#11724D` on `#E7F6EF`

## Typography & Numerals
- **UI Voice:** System workhorse sans (`Segoe UI`, `-apple-system`, `Roboto`) with tight heading tracking (`-0.02em`)
- **Code, Trace IDs & Metrics:** Monospace (`Cascadia Code`, `Consolas`, `SFMono-Regular`) with `font-variant-numeric: tabular-nums` enforced across all latency, token, Neuron, and accuracy tables.
- **Browser Surfaces:** Themed `::selection` (`#175CD3`), custom thin scrollbars, and `2px` cobalt `:focus-visible` outlines.

## Signature Interaction
- **Three-Release Engine Strip (`V1 · Baseline` | `V2 · Verified` | `V3 · Optimized`)** paired with **Compare V1 vs V2 vs V3 Live**, rendering side-by-side verdict accuracy, token deltas, Cloudflare Neurons, Groq 8,000-TPM bucket pressure, and proportional Sentry `gen_ai.*` + `mcp.server` span waterfalls alongside an embedded multi-turn **Adversarial Copilot (`Sentry Conversations`)**.
