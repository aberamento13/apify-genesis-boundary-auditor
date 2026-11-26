# GENESIS URL/YAML SSRF Boundary & Automatism Auditor

Batch security & algorithmic-automatism auditor built for **DevOps pipelines, AI agents (MCP), and security teams**.

## What it detects
1. **Cross-Parser URL `HOST_SPLIT` / SSRF Bypasses:** Tests every URL across `urllib.parse`, `httpx`, `yarl` (aiohttp), and `pydantic_core` (Rust) to catch validator-vs-client host discrepancies (e.g. `https://trusted.com\@evil.com/path`).
2. **YAML Configuration Hazards:** Detects silent duplicate mapping keys, YAML 1.1 vs 1.2 boolean traps (`Norway problem`), and anchor/alias expansion bombs.
3. **Algorithmic Automatism Score (`H_HO` via `zlib`):** Compares text/feed compression against randomized surrogates to flag repetitive bot/template output without LLM token costs.

## Pricing
Pay-per-event (`audit-item`), zero browser/proxy overhead — executes in milliseconds.
