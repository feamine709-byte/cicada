# 20 Free Production n8n Templates (MIT License) + Zero-Dependency Rust AI Guardrails

If you self-host **n8n** workflows for AI agents, customer support, B2B lead enrichment, RAG pipelines, or DevOps monitoring, we just published a free **20-template MIT-licensed production library** ready to import directly into n8n with zero paid community plugins and zero hardcoded credentials.

## What Is Included (20 Importable JSON Workflows)

1. **AI Agent Safety & Resilience (01-05):** Loop & `429` Shield, Multi-Client WhatsApp Session Isolation (`X-Shield-Channel` + `X-Session-Id`), Daily Shadow Savings Digest, Multi-Provider OpenAI -> Anthropic/OpenRouter Fallback Router, and Pre-LLM Prompt Injection & PII DLP Redaction Gate.
2. **Support, Messaging & Sales (06-10):** Telegram AI Assistant with Per-Chat Isolation, AI Email Triage & Draft Responder, B2B Lead Enrichment & ICP Scorer, Support Ticket Auto-Router & SLA Escalator, and Voice Note -> Action Items Extractor.
3. **RAG, Finance & Legal (11-14):** Invoice JSON Extractor with Deterministic Math Verification, Website -> Overlap-Chunked RAG & Embeddings Pipeline, Meeting Transcript -> CRM Notes & Follow-Up Email, and B2B Contract Clause Risk Scanner.
4. **DevOps & Security (15-17):** Automated GitHub PR Security & Diff Reviewer, Multi-Endpoint Uptime & Latency Watchdog, and Error Log Stack-Trace Root-Cause Triage with Local Secret Scrubbing.
5. **Growth & Intelligence (18-20):** Daily Hacker News / Tech Briefing Curator, Article -> X Thread / LinkedIn / Newsletter Repurposer, and Competitor Pricing & Changelog Monitor (FNV-1a hash diffing so zero LLM tokens are wasted on unchanged pages).

Plus a minimal 10-line `docker-compose.n8n-cicada.yml` sidecar setup.

## Browse & Import Free (MIT License)

- **All 20 Templates + Setup Guide:** https://github.com/feamine709-byte/cicada/tree/main/examples/n8n-templates
- **Free MIT Rust Core (Cicada):** https://github.com/feamine709-byte/cicada

---

*Note for production automation agencies:* If you manage paying clients and need `<4ms` hit-3 mutating loop killing, automatic multi-provider `429`/`5xx` + Boiling-Frog EMA latency failover, Zero-Prompt Disk Storage (GDPR/PDPA ZDR), offline-verifiable `SHA-256` audit logs, and passive Shadow Mode (`--simulate`), see **[Pulpo](https://feamine709-byte.github.io)** (`$300` 30-Day Production Pilot, 100% credited toward `$2,400/yr`) and our honest comparison against LiteLLM, agentgateway, and Bifrost: https://feamine709-byte.github.io/pulpo-vs-litellm.html
