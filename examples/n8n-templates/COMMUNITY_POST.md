# Free n8n Templates: Stop Mutating AI Agent Loops & Isolate Multi-Client Workflows (Zero-Dependency Rust)

If you self-host **n8n** workflows with AI Agents or OpenAI-compatible HTTP nodes, two failure modes tend to show up in production:

1. **Mutating retry loops:** An agent repeats a slightly modified failing tool call or prompt over and over. Static `Wait` nodes do not stop the loop, and your API balance drains silently overnight.
2. **Cross-client blast radius:** When one client's WhatsApp or lead-qualification workflow starts failing or looping, shared rate limiters can throttle healthy workflows or false-block short human replies like `"yes"` or `"ok"`.

We built two importable n8n workflow templates paired with **Cicada** (free, MIT-licensed, `0` external crates, `#![forbid(unsafe_code)]` Rust binary):

- **Template 1 (`01-cicada-n8n-loop-429-shield.json`):** Routes LLM calls through a local `http://127.0.0.1:8069/v1/chat/completions` proxy with an explicit error-output branch that catches `HTTP 429` guardrail blocks cleanly without brittle `Wait` nodes.
- **Template 2 (`02-cicada-multiclient-whatsapp-isolation.json`):** Dynamically injects `X-Shield-Channel` (per client ID) and `X-Session-Id` (per user/phone ID) so each client workflow has its own isolated loop state and short user confirmations are never false-blocked across sessions.
- **Sidecar Setup (`docker-compose.n8n-cicada.yml`):** A minimal 10-line Docker Compose file to run n8n and the local guard side by side on a single VPS.

## Quick Setup

1. Download or build free MIT Cicada from GitHub:
   https://github.com/feamine709-byte/cicada
2. Import `01-cicada-n8n-loop-429-shield.json` or `02-cicada-multiclient-whatsapp-isolation.json` into n8n (`Workflows -> Import from File`).
3. Set `CICADA_API_KEY` (or `PULPO_AUTH_KEY`) in your n8n environment variables and test the webhook endpoint.

All templates and Docker Compose configs are MIT-licensed and available here:
https://github.com/feamine709-byte/cicada/tree/main/examples/n8n-templates

---

*Note for production automation agencies:* If you also need automatic multi-provider LLM failover on `429/5xx`, Boiling-Frog EMA latency drift detection, Zero-Prompt Disk Storage (GDPR/PDPA ZDR), offline-verifiable `SHA-256` client audit logs, and passive `--simulate` USD savings reports, we built a commercial production edition called **Pulpo** (~677 KB Linux binary, 0.89-1.14 MB RAM). You can read an honest side-by-side comparison against LiteLLM, agentgateway, and Bifrost here: https://feamine709-byte.github.io/pulpo-vs-litellm.html
