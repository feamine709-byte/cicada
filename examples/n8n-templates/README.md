# 20 Free Production n8n Workflow Templates (MIT License)

Ready-to-import, zero-bloat **n8n** workflow JSON templates for AI agents, customer support, B2B lead enrichment, RAG pipelines, invoice verification, DevOps monitoring, and content automation.

Every template:
- Uses standard built-in n8n nodes (`Webhook`, `Schedule Trigger`, `HTTP Request`, `Code`, `IF`, `Respond to Webhook`) - **no paid third-party community plugins required**.
- Contains **zero hardcoded secrets** (all keys use `$env.*` environment variables).
- Includes built-in **Cicada / Pulpo local guardrail proxy** headers (`X-Shield-Channel`, `X-Session-Id`, `X-Shield-Key`) and works seamlessly with either `http://127.0.0.1:8069/v1` (local proxy) or `https://api.openai.com/v1` via `$env.LLM_BASE_URL`.
- Is **100% free and MIT-licensed** for personal and agency client deployments.

---

## Template Catalog (20 Workflows)

### A. AI Agent Safety, Guardrails & Multi-Provider Resilience (01 - 05)

| # | Template File | What It Solves |
| :---: | :--- | :--- |
| 01 | [01-cicada-n8n-loop-429-shield.json](01-cicada-n8n-loop-429-shield.json) | Routes LLM calls through local proxy with clean `HTTP 429` loop-kill error-output branch (replaces brittle `Wait` nodes). |
| 02 | [02-cicada-multiclient-whatsapp-isolation.json](02-cicada-multiclient-whatsapp-isolation.json) | Dynamic per-client (`X-Shield-Channel`) and per-phone (`X-Session-Id`) isolation for multi-tenant agency WhatsApp bots. |
| 03 | [03-pulpo-daily-shadow-savings-report.json](03-pulpo-daily-shadow-savings-report.json) | Scheduled 08:00 daily digest querying `/report` and sending USD savings + loop-block totals to Slack/Telegram/Webhook. |
| 04 | [04-llm-multi-provider-fallback-router.json](04-llm-multi-provider-fallback-router.json) | Automatic OpenAI -> OpenRouter/Anthropic fallback router with `provider_used` and `latency_ms` telemetry. |
| 05 | [05-ai-prompt-injection-and-pii-dlp-gate.json](05-ai-prompt-injection-and-pii-dlp-gate.json) | Pre-LLM deterministic PII/secret scrubber (`[REDACTED]`) + prompt-injection blocker (GDPR/PDPA friendly). |

### B. Customer Support, Messaging & B2B Sales (06 - 10)

| # | Template File | What It Solves |
| :---: | :--- | :--- |
| 06 | [06-telegram-ai-assistant-with-session-memory.json](06-telegram-ai-assistant-with-session-memory.json) | Telegram webhook AI assistant with per-chat `X-Session-Id` isolation and graceful rate-limit fallback notice. |
| 07 | [07-gmail-ai-inbox-triage-and-draft-responder.json](07-gmail-ai-inbox-triage-and-draft-responder.json) | Email priority classifier (`urgent_vip`, `sales_lead`, `support`, `billing`) + human-in-the-loop draft reply + VIP Slack alert. |
| 08 | [08-b2b-lead-enrichment-and-icp-scorer.json](08-b2b-lead-enrichment-and-icp-scorer.json) | Extracts corporate domain, scrapes company homepage context, scores ICP fit (`0-100`), and returns tailored sales opener. |
| 09 | [09-support-ticket-auto-router-and-sla-escalator.json](09-support-ticket-auto-router-and-sla-escalator.json) | Classifies support tickets by department & sentiment (`angry`/`security` auto-escalated immediately with SLA target). |
| 10 | [10-voice-note-transcription-to-action-items.json](10-voice-note-transcription-to-action-items.json) | Converts voice-note transcripts into prioritized tasks, owners, key decisions, and clean Markdown for Notion/Linear/Todoist. |

### C. RAG, Documents, Finance & Legal Triage (11 - 14)

| # | Template File | What It Solves |
| :---: | :--- | :--- |
| 11 | [11-invoice-receipt-structured-json-extractor.json](11-invoice-receipt-structured-json-extractor.json) | Extracts structured invoice JSON + runs deterministic JS math check (`subtotal + tax == total`) to catch LLM hallucinations. |
| 12 | [12-website-to-markdown-rag-chunker.json](12-website-to-markdown-rag-chunker.json) | Scrapes any URL, strips HTML noise, splits into overlapping chunks (`800/150`), and batches `/v1/embeddings` for Qdrant/pgvector. |
| 13 | [13-meeting-transcript-to-crm-and-followup-email.json](13-meeting-transcript-to-crm-and-followup-email.json) | Extracts deal signals, objections, and next steps from Zoom/Meet/Fireflies transcripts + drafts ready-to-send follow-up email. |
| 14 | [14-contract-pdf-clause-risk-scanner.json](14-contract-pdf-clause-risk-scanner.json) | Flags high-risk B2B MSA clauses (unlimited liability, auto-renewal, IP traps, Net-90 terms) with zero-retention local proxying. |

### D. DevOps, Security & Engineering Automation (15 - 17)

| # | Template File | What It Solves |
| :---: | :--- | :--- |
| 15 | [15-github-pr-ai-security-and-code-reviewer.json](15-github-pr-ai-security-and-code-reviewer.json) | GitHub `pull_request` webhook -> fetches diff -> audits for SQLi/XSS/SSRF/logic bugs -> posts review comment directly on PR. |
| 16 | [16-uptime-ssl-api-watchdog-with-ai-triage.json](16-uptime-ssl-api-watchdog-with-ai-triage.json) | Self-hosted 5-minute multi-endpoint uptime & latency (`>2000ms`) monitor with Slack/Discord/Telegram incident alerts. |
| 17 | [17-server-error-log-anomaly-summarizer.json](17-server-error-log-anomaly-summarizer.json) | Strips DB passwords/tokens from error stack traces locally before generating P1/P2/P3 root-cause + immediate fix card. |

### E. Content, News & Competitive Intelligence (18 - 20)

| # | Template File | What It Solves |
| :---: | :--- | :--- |
| 18 | [18-rss-ai-news-curator-and-daily-briefing.json](18-rss-ai-news-curator-and-daily-briefing.json) | Scheduled 07:30 Hacker News / tech briefing pulling top 20 stories (zero API key needed) and delivering 5-bullet digest. |
| 19 | [19-blog-post-to-linkedin-x-newsletter-repurposer.json](19-blog-post-to-linkedin-x-newsletter-repurposer.json) | Turns 1 technical article into a verified `<=280`-char X thread, LinkedIn post, and newsletter teaser in a single call. |
| 20 | [20-competitor-pricing-and-changelog-monitor.json](20-competitor-pricing-and-changelog-monitor.json) | Daily competitor page monitor using deterministic FNV-1a content hashing - calls LLM ONLY when real changes occur (zero wasted tokens). |

---

## 2-Minute Quick Import Guide

1. Open your self-hosted **n8n** instance -> **Workflows** -> **Add Workflow** -> menu (`...`) -> **Import from File**.
2. Select any `.json` file from this folder.
3. Configure the environment variables your chosen workflow uses (in n8n Docker `.env`):
   - `LLM_BASE_URL` - defaults to `http://127.0.0.1:8069/v1` (local Cicada/Pulpo proxy) or set to `https://api.openai.com/v1`.
   - `OPENAI_API_KEY` - your upstream OpenAI-compatible API key.
   - `PULPO_AUTH_KEY` or `CICADA_API_KEY` - local guard proxy secret when running behind Cicada/Pulpo.
   - `NOTIFY_WEBHOOK_URL` - Slack, Discord, or custom webhook URL for alerts/digests.
   - Optional workflow-specific vars: `FALLBACK_BASE_URL`, `FALLBACK_API_KEY`, `TELEGRAM_BOT_TOKEN`, `GITHUB_TOKEN`, `WATCHDOG_URLS`, `COMPETITOR_URL`.
4. Need a sidecar container setup? See [docker-compose.n8n-cicada.yml](docker-compose.n8n-cicada.yml).

---

## Built for Safe Production AI Automation

- **Free MIT Open-Source Core ([Cicada](https://github.com/feamine709-byte/cicada)):** Zero-dependency pure Rust (`#![forbid(unsafe_code)]`) execution firewall, universal MCP proxy, 3-strike loop circuit breaker, `[REDACTED]` DLP scrubber, and `SHA-256` flight recorder.
- **Commercial Production Agency Edition ([Pulpo](https://feamine709-byte.github.io)):** Single `~677 KB` Linux / `~520 KB` Windows binary (`0.89-1.14 MB` RAM) with `<4ms` hit-3 mutating loop kill, Boiling-Frog EMA latency failover, Zero-Prompt Disk Storage (GDPR/PDPA ZDR), and Shadow Mode (`--simulate`) included in the `$300` 30-Day Production Pilot (100% credited toward `$2,400/yr`).
