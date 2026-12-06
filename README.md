# MekoShield — Remember the Attacker

**Live Production Demo:** https://mekoshield-contextcon.onrender.com/  
**Health Endpoint:** https://mekoshield-contextcon.onrender.com/health

> **ContextCon Hackathon Submission** — Combining **Track 3: Agentic Fraud Detection** (*"Remember the Attacker"*), **Track 7: Best Auditability** (*"Show Your Work"*), and **Track 8: Token Efficiency** (*"Do More with Fewer Tokens"*).

**MekoShield** is a zero-dependency, production-ready multi-agent fraud defense platform built on **YugabyteDB Meko** governed datapacks. Three specialized agents share verified attacker intelligence across two strictly isolated datapacks (`raw-fraud-signals` and `confirmed-attacker-patterns`), turning Wave 1 cold-start investigations into immediate, zero-reinvestigation blocks when returning attackers mutate IPs, devices, User-Agents, and transfer thresholds in Waves 2 and 3.

---

## Live Production Screenshots

| 1. 2-Datapack Governance & Self-Learning (`58.3% → 100%`) | 2. `<2-Minute` Audit Trace Replay (Track 7) |
| --- | --- |
| ![Governance & Self-Learning](docs/screenshots/01-governance-self-learning.png) | ![Audit Trace Replay](docs/screenshots/02-audit-trace-replay.png) |

| 3. 10 vs 10 Token Efficiency Benchmark (`-67.7%` Tokens) | 4. Verified Meko Cloud REST & MCP Streamable HTTP |
| --- | --- |
| ![10v10 Token Benchmark](docs/screenshots/03-benchmark-10v10-charts.png) | ![Meko Cloud Sync](docs/screenshots/04-meko-cloud-sync-log.png) |

---

## Architecture

```mermaid
flowchart LR
    subgraph Telemetry["2,000 Synthetic Fraud Events (RFC 5737 TEST-NET · Zero PII)"]
        W1["Wave 1 (700)<br/>Cold Start Baseline"]
        W2["Wave 2 (650)<br/>Mutated IP &amp; UA"]
        W3["Wave 3 (650)<br/>Adaptive Structured ATO"]
    end

    subgraph Agents["3 Specialized Defense Agents"]
        A1["1. SignalIngestorAgent<br/>Extracts TTP indicators"]
        A2["2. PatternMemoryAgent<br/>Runs context_search + Gap Analysis"]
        A3["3. EscalationAuditorAgent<br/>Policy Gate · &lt;2-Min Brief · Trace Replay"]
    end

    subgraph Governance["Meko 2-Datapack Governance Layer"]
        DPA[("Datapack A:<br/>raw-fraud-signals<br/>(Unverified · autoDecision=false)")]
        HITL{"Human-in-the-Loop<br/>SOC Analyst Approval<br/>memory_promote"}
        DPB[("Datapack B:<br/>confirmed-attacker-patterns<br/>(Verified Shared Memory · autoDecision=true)")]
    end

    Telemetry --> A1
    A1 -- "Write ONLY raw signals" --> DPA
    A1 --> A2
    DPA -- "Review &amp; Confirm" --> HITL
    HITL -- "Promoted TTPs + KB Vectors" --> DPB
    A2 <-- "context_search (0-1 score + token_savings)" --> DPB
    A2 --> A3
    A3 -- "conversation_add_message + track_token_usage" --> DPB
```

### Dual-Mode Meko Engine (`lib/meko-client.mjs`)
- **Live Meko Cloud / Local Meko Mode:** When `MEKO_TOKEN` (env var) or `X-Meko-Token` (runtime header, never persisted or logged) is provided, MekoShield connects directly to official `yugabyte/meko` REST (`/api/v1`) and MCP Streamable HTTP (`/mcp`) endpoints.
- **Deterministic Local Meko Mirror (`local-meko-mirror`):** When no token is supplied, MekoShield runs an honest, transparently-labeled zero-key in-memory mirror implementing Meko's hybrid vector/keyword/entity reranking, quality score bands (`high >= 0.75`, `mid >= 0.50`, `low < 0.50`), Context Gaps (`empty` / `weak`), collective memory promotion, and Meko `token_savings` accounting so judges can test all 2,000 events immediately without API keys.

---

## Verified Official `yugabyte/meko` Endpoints Used

Every route and MCP tool payload in [`lib/meko-client.mjs`](lib/meko-client.mjs) was verified directly against `yugabyte/meko` (`src/meko/internal/rest/rest.go`, `src/meko/internal/mcp/*.go`, `src/meko/internal/cloudlink/cloudlink.go`):

| Surface | Default Endpoint | Verified Routes / Tools |
|---|---|---|
| **Meko REST API** | `https://cloud.mekodata.ai/api/v1` (configurable via `MEKO_BASE_URL`, e.g. `https://api.mekodata.ai/api/v1` or `http://127.0.0.1:7777/api/v1`) | `GET /datapacks`, `POST /datapacks`, `GET /datapacks/:id`, `GET /datapacks/:id/metrics`, `GET /datapacks/:id/token-savings`, `GET /datapacks/:id/questions`, `GET /memories`, `POST /promote-memories`, `GET /promoted-memories` |
| **Meko MCP Streamable HTTP** | `https://mcp.mekodata.ai/mcp` (configurable via `MEKO_MCP_URL`) | JSON-RPC 2.0 `initialize` + `tools/call`: `context_search`, `memory_add`, `memory_search`, `memory_promote`, `conversation_create`, `conversation_add_message` |

---

## Quick Start

### 1. Run Locally (Zero External Dependencies — Node.js 22+)
```bash
node server.mjs
```
Open `http://127.0.0.1:8080` in your browser. Health check is at `GET /health`.

### 2. Connect Live Meko Cloud (Optional)
```bash
export MEKO_TOKEN="your-meko-api-token"
export MEKO_BASE_URL="https://cloud.mekodata.ai/api/v1"   # or http://127.0.0.1:7777/api/v1
export MEKO_MCP_URL="https://mcp.mekodata.ai/mcp"
node server.mjs
```
You can also connect per-session in the web UI via **Connect Meko Cloud** (transmitted strictly in-memory via `X-Meko-Token`; never logged or written to disk).

### 3. Deploy to Render.com (Free Tier)
Includes [`render.yaml`](render.yaml) configured with zero-dependency Node runtime, `0.0.0.0:$PORT` binding, and `/health` probe.

### 4. Run Automated Tests
```bash
node --test "tests/*.test.mjs"
```

---

## Verified Quantitative Results

### Track 3 — Wave-by-Wave Self-Learning Fraud Detection (2,000 Synthetic Events)
Four planted multi-stage Account Takeover (ATO) campaigns (`CAMP-CRED-RING`, `CAMP-SIM-SWAP`, `CAMP-DORMANT-MULE`, `CAMP-REPEAT-PHANTOM`) span 3 waves with mutated RFC 5737 IPs, rotated devices, spoofed User-Agents, and structured micro-payouts alongside 1,790 benign/look-alike baseline events:

| Wave | Events (ATO / Triaged) | Datapack B Patterns | Recall | Precision | Memory Catches | Context Gaps | Total Tokens | Tokens Saved vs Raw |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Wave 1** — Cold Start (`198.51.100.0/24`) | 700 (60 / 88) | 0 (Empty) | **58.3%** | 100.0% | 0 | 88 | 385,582 | 0.0% |
| *Human-in-the-Loop Promotion (A &rarr; B)* | *4 campaigns confirmed* | *4 promoted* | — | — | — | *Resolved* | — | — |
| **Wave 2** — Mutated IP/UA (`203.0.113.0/24`) | 650 (72 / 94) | 4 Promoted | **100.0%** (+41.7 pts) | 100.0% | **72 / 72** | 22 (benign) | 160,046 | **-66.2%** (313,749) |
| **Wave 3** — Structured ATO (`192.0.2.0/24`) | 650 (78 / 107) | 4 Promoted | **100.0%** (+41.7 pts) | 100.0% | **78 / 78** | 29 (benign) | 158,809 | **-69.9%** (369,086) |

### Track 8 — 10 Stateless Baseline vs 10 Meko Shared-Memory Benchmark (`track_token_usage`)
Measured across 10 deterministic incident batches (20 total runs) using reference Sonnet-class pricing (`$3.00 / 1M` input, `$15.00 / 1M` output):

| Metric | 10 Stateless Baseline Runs | 10 Meko Shared-Memory Runs | Delta / Improvement |
|---|---:|---:|---:|
| **Total Tokens (All 10 Runs)** | 1,783,130 | **576,530** | **-67.7%** (1,206,600 saved) |
| **Returning Waves (W2 & W3, 8 Runs)** | 1,263,556 | **229,370** | **-81.8%** (1,034,186 saved) |
| **Estimated LLM Cost (USD)** | \$7.973 | **\$2.873** | **-64.0%** (\$5.100 saved) |
| **Total Pipeline Latency** | 309,101 ms | **106,871 ms** | **-65.4%** faster |
| **Average Precision** | 100.0% | **100.0%** | Parity met |
| **Average Recall** | 56.2% (Wave 3: 25.0%) | **91.7%** (Wave 3: **100.0%**) | **+35.5 pts** higher |
| **Average F1 Score** | 61.8% (Wave 3: 26.6%) | **94.7%** (Wave 3: **100.0%**) | **+32.9 pts** higher |

---

## Judging Criteria Mapping

| ContextCon Criterion | How MekoShield Delivers |
|---|---|
| **Track 3: Remember the Attacker** | 3 specialized agents (`SignalIngestorAgent`, `PatternMemoryAgent`, `EscalationAuditorAgent`) sharing governed memory across `raw-fraud-signals` and `confirmed-attacker-patterns`. Strict ACL guard blocks unverified writes (`DATAPACK_WRITE_FORBIDDEN`) until Human-in-the-Loop promotion. |
| **Track 7: Best Auditability** | 12 reproducible multi-agent decision traces (`TRACE-W1-*` .. `TRACE-W3-*`), each with a non-technical **<2-Minute Decision Explanation** card, step-by-step checkpoint hashes, deterministic full replay & mid-trace checkpoint resume (`POST /api/traces/:id/replay`), and downloadable JSON & Markdown Audit Reports. |
| **Track 8: Token Efficiency** | Live runnable 10v10 benchmark (`GET/POST /api/benchmark`) with SVG comparison charts and `track_token_usage` telemetry demonstrating **-67.7% overall (-81.8% returning-wave) token reduction** while raising F1 from **61.8% to 94.7%**. |
| **Transparency & Honesty** | Zero hidden fabrication: UI status bar clearly distinguishes `Local Meko Mirror (Zero-Key Judge Sandbox)` vs `Live Meko Cloud Connected`, and Tab 4 displays every sanitized REST/MCP payload with Bearer tokens strictly redacted. |

---

## Privacy & Synthetic Data Safety Attestation
- **100% Defensive & Synthetic:** All 2,000 events use synthetic accounts (`ACCT-0001`..`ACCT-2000`), synthetic devices (`DEV-xxxx`), RFC 5737 TEST-NET documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and RFC 5398 documentation ASNs (`ASN-TEST-64496`..`64511`).
- **Zero PII:** No real names, personal email addresses, phone numbers, or wallet addresses exist anywhere in the codebase, datasets, or documentation.
- **Zero Secret Persistence:** `MEKO_TOKEN` and `X-Meko-Token` are held exclusively in memory and redacted (`***REDACTED***`) from all protocol logs.
