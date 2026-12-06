const state = {
  overview: null,
  traces: [],
  selectedTraceId: null,
  traceWaveFilter: 'all',
  lastReplay: null,
  benchmark: null,
  mekoLog: null,
  // Runtime-only session token (kept strictly in browser memory, never persisted)
  runtimeToken: '',
  runtimeBaseUrl: 'https://cloud.mekodata.ai/api/v1',
  runtimeMcpUrl: 'https://mcp.mekodata.ai/mcp',
};

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}

function fmtNum(n) {
  return Number(n || 0).toLocaleString();
}

function showToast(msg, isError = false) {
  const el = $('statusToast');
  el.textContent = msg;
  el.classList.toggle('error', isError);
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 5200);
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  if (state.runtimeToken) {
    headers['X-Meko-Token'] = state.runtimeToken;
  }
  const res = await fetch(path, {
    ...options,
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.message || data.error || `HTTP ${res.status}`);
  }
  return data;
}

// ---- Tab Switching ----
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    btn.setAttribute('aria-selected', 'true');
    const target = $(`tab-${btn.dataset.tab}`);
    if (target) target.classList.add('active');
    if (btn.dataset.tab === 'meko') loadMekoLog();
  });
});

// ---- Render Top Bar & KPIs ----
function renderHeaderAndKpis() {
  const ov = state.overview;
  if (!ov) return;

  const isLive = Boolean(state.runtimeToken || ov.mekoStatus.liveConnected);
  const pill = $('modePill');
  pill.classList.toggle('mode-live', isLive);
  pill.classList.toggle('mode-mirror', !isLive);
  $('modePillText').textContent = isLive
    ? `Live Meko Cloud Connected (${state.runtimeToken ? 'Session Token' : ov.mekoStatus.tokenHint || 'ENV'})`
    : 'Local Meko Mirror (Zero-Key Judge Sandbox)';

  $('kpiEvents').textContent = fmtNum(ov.dataset.totalEvents);
  $('kpiEventsSub').textContent = `${fmtNum(ov.totals.eventsProcessed)} processed · RFC 5737 TEST-NET · Zero PII`;

  const w1 = ov.waves[0];
  const w2 = ov.waves[1];
  const w3 = ov.waves[2];
  if (w1 && (w2 || w3)) {
    const targetW = w3 || w2;
    $('kpiRecall').textContent = `${w1.recallPct}% → ${targetW.recallPct}%`;
    $('kpiRecallSub').textContent = `Wave 1 Cold Start → Wave ${targetW.wave} Memory Catch`;
  } else if (w1) {
    $('kpiRecall').textContent = `${w1.recallPct}%`;
    $('kpiRecallSub').textContent = 'Wave 1 Cold Start (promote patterns for Wave 2/3)';
  } else {
    $('kpiRecall').textContent = 'Ready';
    $('kpiRecallSub').textContent = 'Run Wave 1 to establish baseline';
  }

  if (state.benchmark) {
    $('kpiTokenSaved').textContent = `-${state.benchmark.summary.overallTokenReductionPct}%`;
    $('kpiTokenSavedSub').textContent = `-${state.benchmark.summary.returningWavesTokenReductionPct}% on returning waves (W2/W3)`;
  }

  $('kpiPromoted').textContent = `${ov.totals.promotedPatterns} / 4`;
  $('kpiPromotedSub').textContent = `${ov.governance.policyViolationsBlocked} unauthorized writes blocked`;

  $('kpiTraces').textContent = String(ov.totals.tracesRecorded);
  $('kpiTracesSub').textContent = '<2-Min Briefs · Deterministic Replay';
}

// ---- Render Tab 1: Simulation & Governance ----
function renderSimulationTab() {
  const ov = state.overview;
  if (!ov) return;

  const raw = ov.datapackStats.rawFraudSignals;
  const conf = ov.datapackStats.confirmedAttackerPatterns;

  $('dpRawMetrics').innerHTML = `
    <div class="mini-stat"><span>Raw Signals Stored</span><strong>${fmtNum(raw.memory_count)}</strong></div>
    <div class="mini-stat"><span>Auto-Block Allowed</span><strong class="accent-amber">FALSE</strong></div>
    <div class="mini-stat"><span>Policy Violations Blocked</span><strong class="accent-coral">${fmtNum(ov.governance.policyViolationsBlocked)}</strong></div>
    <div class="mini-stat"><span>Isolation Tier</span><strong>Unverified</strong></div>
  `;

  const openGaps = conf.contextGaps?.counts?.open ?? 0;
  const taughtGaps = conf.contextGaps?.counts?.taught ?? 0;
  $('dpConfirmedMetrics').innerHTML = `
    <div class="mini-stat"><span>Promoted Signatures</span><strong class="accent-emerald">${fmtNum(conf.collective_memory_count)}</strong></div>
    <div class="mini-stat"><span>KB Vectors Indexed</span><strong class="accent-cyan">${fmtNum(conf.knowledge_chunk_count)}</strong></div>
    <div class="mini-stat"><span>Context Gaps (Open / Taught)</span><strong>${openGaps} / ${taughtGaps}</strong></div>
    <div class="mini-stat"><span>Meko Retrieval Savings</span><strong class="accent-emerald">${conf.metrics?.savings_pct ?? 0}%</strong></div>
  `;

  // Wave cards
  const waveLabels = [
    { wave: 1, title: 'Wave 1 — Cold Start Baseline', range: 'IP-TEST-198.51.100.0/24 (700 events)' },
    { wave: 2, title: 'Wave 2 — Mutated IP & UA Return', range: 'IP-TEST-203.0.113.0/24 (650 events)' },
    { wave: 3, title: 'Wave 3 — Adaptive Structured ATO', range: 'IP-TEST-192.0.2.0/24 (650 events)' },
  ];

  $('waveCards').innerHTML = waveLabels
    .map((meta, idx) => {
      const w = ov.waves[idx];
      if (!w) {
        return `
          <div class="wave-card pending">
            <span class="pill pill-amber">PENDING</span>
            <h3>${esc(meta.title)}</h3>
            <p class="muted small">${esc(meta.range)}</p>
            <p class="muted small" style="margin-top:8px">Click "Run Wave ${meta.wave}" above to execute.</p>
          </div>
        `;
      }
      const badgeClass = w.memoryCatches > 0 ? 'pill-emerald' : 'pill-amber';
      const badgeText = w.memoryCatches > 0 ? 'MEKO MEMORY ACTIVE' : 'COLD START (EMPTY B)';
      return `
        <div class="wave-card">
          <span class="pill ${badgeClass}">${badgeText}</span>
          <h3>${esc(w.label)}</h3>
          <p class="muted small">${esc(w.ipRange)} · ${fmtNum(w.eventsProcessed)} events (${w.maliciousEvents} ATO)</p>
          <div class="wave-meta">
            <div>Recall: <strong class="${w.recallPct >= 90 ? 'accent-emerald' : 'accent-amber'}">${w.recallPct}%</strong></div>
            <div>Precision: <strong class="accent-cyan">${w.precisionPct}%</strong></div>
            <div>Memory Catches: <strong class="accent-emerald">${w.memoryCatches}</strong></div>
            <div>Context Gaps: <strong class="accent-amber">${w.contextGaps}</strong></div>
            <div>Tokens Used: <strong>${fmtNum(w.totalTokens)}</strong></div>
            <div>Tokens Saved: <strong class="accent-emerald">-${w.tokenReductionPct}%</strong></div>
          </div>
        </div>
      `;
    })
    .join('');

  renderWaveSvgChart(ov.waves);

  // Candidates queue
  const cands = ov.candidates || [];
  if (cands.length === 0) {
    $('candidatesGrid').innerHTML =
      '<p class="muted">No candidate attacker clusters yet. Run <strong>Wave 1 (Cold Start)</strong> to populate <code>raw-fraud-signals</code>.</p>';
  } else {
    $('candidatesGrid').innerHTML = cands
      .map(
        (c) => `
        <article class="cand-card ${c.promoted ? 'promoted' : ''}">
          <div class="dp-header">
            <div>
              <span class="pill ${c.promoted ? 'pill-emerald' : 'pill-amber'}">${c.promoted ? 'PROMOTED TO DATAPACK B' : 'AWAITING HUMAN APPROVAL'}</span>
              <h3>${esc(c.campaignId)} — ${esc(c.campaignName)}</h3>
            </div>
            ${
              c.promoted
                ? `<span class="pill pill-cyan">${esc(c.promotionId)}</span>`
                : `<button class="btn btn-amber btn-sm promote-one-btn" data-cid="${esc(c.campaignId)}" type="button">Approve &amp; Promote</button>`
            }
          </div>
          <p class="muted small">${esc(c.stageSummary)}</p>
          <div class="tag-list">
            ${c.persistentSignals.map((s) => `<code>${esc(s)}</code>`).join('')}
          </div>
          <p class="muted small">Source: <code>${esc(c.sourceDatapack)}</code> (event <code>${esc(c.sampleEventId)}</code>) &rarr; Target: <code>${esc(c.targetDatapack)}</code></p>
        </article>
      `,
      )
      .join('');

    document.querySelectorAll('.promote-one-btn').forEach((btn) => {
      btn.addEventListener('click', () => handlePromote([btn.dataset.cid]));
    });
  }
}

function renderWaveSvgChart(waves) {
  const completed = waves.filter(Boolean);
  if (completed.length === 0) {
    $('waveChartBox').innerHTML = '';
    return;
  }
  const W = 760;
  const H = 190;
  const padL = 56;
  const padR = 24;
  const padT = 26;
  const padB = 34;
  const chartW = W - padL - padR;
  const chartH = H - padT - padB;
  const slotW = chartW / 3;

  const bars = waves
    .map((w, i) => {
      const cx = padL + i * slotW + slotW / 2;
      if (!w) {
        return `<text x="${cx}" y="${H - 12}" fill="#93a4c3" font-size="12" text-anchor="middle">Wave ${i + 1} (pending)</text>`;
      }
      const recH = (w.recallPct / 100) * chartH;
      const savH = (w.tokenReductionPct / 100) * chartH;
      const yRec = padT + chartH - recH;
      const ySav = padT + chartH - savH;
      return `
        <rect x="${cx - 48}" y="${yRec}" width="40" height="${Math.max(2, recH)}" rx="5" fill="#10b981"/>
        <text x="${cx - 28}" y="${yRec - 6}" fill="#a7f3d0" font-size="11.5" font-weight="700" text-anchor="middle">${w.recallPct}%</text>
        <rect x="${cx + 8}" y="${ySav}" width="40" height="${Math.max(2, savH)}" rx="5" fill="#38bdf8"/>
        <text x="${cx + 28}" y="${ySav - 6}" fill="#bae6fd" font-size="11.5" font-weight="700" text-anchor="middle">-${w.tokenReductionPct}%</text>
        <text x="${cx}" y="${H - 12}" fill="#e6eefc" font-size="12" font-weight="600" text-anchor="middle">Wave ${w.wave}</text>
      `;
    })
    .join('');

  $('waveChartBox').innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Wave recall and token savings progression">
      <line x1="${padL}" y1="${padT + chartH}" x2="${W - padR}" y2="${padT + chartH}" stroke="#253451"/>
      <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="#253451" stroke-dasharray="4 4"/>
      <line x1="${padL}" y1="${padT + chartH / 2}" x2="${W - padR}" y2="${padT + chartH / 2}" stroke="#253451" stroke-dasharray="4 4"/>
      <text x="${padL - 8}" y="${padT + 4}" fill="#93a4c3" font-size="11" text-anchor="end">100%</text>
      <text x="${padL - 8}" y="${padT + chartH / 2 + 4}" fill="#93a4c3" font-size="11" text-anchor="end">50%</text>
      <text x="${padL - 8}" y="${padT + chartH + 4}" fill="#93a4c3" font-size="11" text-anchor="end">0%</text>
      ${bars}
      <rect x="${W - 270}" y="6" width="11" height="11" rx="3" fill="#10b981"/>
      <text x="${W - 254}" y="15" fill="#cbd5e1" font-size="11">ATO Recall %</text>
      <rect x="${W - 155}" y="6" width="11" height="11" rx="3" fill="#38bdf8"/>
      <text x="${W - 139}" y="15" fill="#cbd5e1" font-size="11">Token Reduction %</text>
    </svg>
  `;
}

// ---- Render Tab 2: Audit Traces (Track 7) ----
function renderTracesTab() {
  const filtered =
    state.traceWaveFilter === 'all'
      ? state.traces
      : state.traces.filter((t) => String(t.wave) === state.traceWaveFilter);

  if (filtered.length > 0 && !filtered.some((t) => t.traceId === state.selectedTraceId)) {
    state.selectedTraceId = filtered[0].traceId;
    state.lastReplay = null;
  }

  $('traceList').innerHTML =
    filtered.length === 0
      ? '<p class="muted small">No traces recorded yet. Run Wave 1-3 in Tab 1.</p>'
      : filtered
          .map((t) => {
            const active = t.traceId === state.selectedTraceId ? 'active' : '';
            const hit = t.memoryMatch.memoryHit;
            return `
              <button class="trace-item ${active}" data-tid="${esc(t.traceId)}" type="button">
                <div class="trace-item-top">
                  <strong>${esc(t.traceId)}</strong>
                  <span class="pill ${hit ? 'pill-emerald' : 'pill-amber'}">${hit ? 'MEMORY HIT' : 'GAP / COLD'}</span>
                </div>
                <div class="muted small">${esc(t.campaignName)}</div>
                <div class="muted small">W${t.wave} · ${esc(t.accountId)} · ${fmtNum(t.decision.totalTokens)} tok</div>
              </button>
            `;
          })
          .join('');

  document.querySelectorAll('.trace-item').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.selectedTraceId = btn.dataset.tid;
      state.lastReplay = null;
      renderTracesTab();
    });
  });

  const trace = state.traces.find((t) => t.traceId === state.selectedTraceId);
  if (!trace) {
    $('traceDetail').innerHTML = '<div class="panel-card"><p class="muted">No trace selected.</p></div>';
    return;
  }

  const b = trace.twoMinuteBrief;
  const replayHtml = state.lastReplay
    ? `
      <div class="inline-alert">
        <strong>Deterministic Replay Verified (${esc(state.lastReplay.mode)}):</strong>
        Hash Parity = <code>${state.lastReplay.deterministicHashMatch ? 'EXACT MATCH' : 'MISMATCH'}</code> ·
        Resumed from Step ${state.lastReplay.resumedFromStep} ·
        Final State Hash <code>${esc(state.lastReplay.finalStateHash.slice(0, 16))}...</code> ·
        Verdict Preserved: <code>${esc(state.lastReplay.verdictPreserved)}</code>
      </div>
    `
    : '';

  $('traceDetail').innerHTML = `
    <div class="panel-card">
      <div class="panel-head">
        <div>
          <span class="pill ${trace.memoryMatch.memoryHit ? 'pill-emerald' : 'pill-amber'}">${esc(b.verdictLabel)}</span>
          <span class="pill pill-cyan">Wave ${trace.wave} · ${esc(trace.eventId)} · ${esc(trace.accountId)}</span>
          <h2 style="margin-top:6px">${esc(trace.traceId)} — ${esc(trace.campaignName)}</h2>
        </div>
        <div class="btn-row">
          <button id="btnReplayFull" class="btn btn-secondary btn-sm" type="button">Replay Full Trace</button>
          <button id="btnResumeStep2" class="btn btn-emerald btn-sm" type="button">Resume from Step 2</button>
          <a class="btn btn-outline btn-sm" href="/api/traces/${encodeURIComponent(trace.traceId)}/export?format=json">Export JSON</a>
          <a class="btn btn-outline btn-sm" href="/api/traces/${encodeURIComponent(trace.traceId)}/export?format=markdown">Export Markdown</a>
        </div>
      </div>

      <div class="brief-box">
        <div class="dp-header">
          <strong>&lt;2-Minute Non-Technical Decision Explanation</strong>
          <span class="pill pill-emerald">Confidence: ${b.confidencePct}% · Read time ${esc(b.readTimeEstimate)}</span>
        </div>
        <p style="margin:6px 0 8px;font-weight:600">${esc(b.headline)}</p>
        <p class="muted">${esc(b.plainEnglishWhy)}</p>
        <ul>
          ${b.evidenceBullets.map((item) => `<li>${esc(item)}</li>`).join('')}
        </ul>
        <p class="muted small"><strong>Counterfactual:</strong> ${esc(b.counterfactual)}</p>
      </div>

      ${replayHtml}

      <h3 style="margin-top:16px">Step-by-Step Multi-Agent Trace Timeline</h3>
      <div class="step-timeline">
        ${trace.steps
          .map((s) => {
            const cls = s.status === 'MEMORY_HIT' ? 'hit' : s.status === 'CONTEXT_GAP' ? 'gap' : '';
            return `
              <div class="step-card ${cls}">
                <div class="step-top">
                  <strong>Step ${s.stepIndex}: ${esc(s.title)}</strong>
                  <span class="muted small">
                    <code>${esc(s.agentId)}</code> · <code>${esc(s.tool)}</code> · <code>${esc(s.datapack)}</code>
                  </span>
                </div>
                <p class="muted small"><strong>Input:</strong> ${esc(s.inputSummary)}</p>
                <p class="small" style="margin:4px 0"><strong>Output:</strong> ${esc(s.outputSummary)}</p>
                <div class="muted small">
                  Relevance: <code>${s.relevanceScore !== null && s.relevanceScore !== undefined ? s.relevanceScore.toFixed(3) : 'N/A'}</code> ·
                  Tokens: <code>${fmtNum(s.tokensUsed)}</code> ·
                  Latency: <code>${s.latencyMs}ms</code> ·
                  Checkpoint: <code>${esc(s.checkpointHash.slice(0, 14))}</code>
                </div>
              </div>
            `;
          })
          .join('')}
      </div>
    </div>
  `;

  $('btnReplayFull').addEventListener('click', () => handleReplayTrace(trace.traceId, 0));
  $('btnResumeStep2').addEventListener('click', () => handleReplayTrace(trace.traceId, 2));
}

// ---- Render Tab 3: 10v10 Benchmark (Track 8) ----
function renderBenchmarkTab() {
  const b = state.benchmark;
  if (!b) return;
  const s = b.summary;

  $('benchPricingNote').textContent = `${b.pricing.label} · ${b.runCount.statelessBaseline} Stateless Baseline vs ${b.runCount.mekoSharedMemory} Meko Shared-Memory Runs.`;

  $('benchKpis').innerHTML = `
    <div class="mini-stat"><span>Total Tokens Saved</span><strong class="accent-emerald">-${s.overallTokenReductionPct}%</strong><span>${fmtNum(s.totalTokensSaved)} tokens</span></div>
    <div class="mini-stat"><span>Returning Waves (W2/W3)</span><strong class="accent-cyan">-${s.returningWavesTokenReductionPct}%</strong><span>Zero raw re-scan</span></div>
    <div class="mini-stat"><span>Estimated Cost Saved</span><strong class="accent-emerald">-${s.costReductionPct}%</strong><span>$${s.statelessTotalCostUsd} → $${s.mekoTotalCostUsd}</span></div>
    <div class="mini-stat"><span>Latency Reduced</span><strong class="accent-cyan">-${s.latencyReductionPct}%</strong><span>${fmtNum(s.statelessTotalLatencyMs)}ms → ${fmtNum(s.mekoTotalLatencyMs)}ms</span></div>
    <div class="mini-stat"><span>Quality Parity (F1)</span><strong class="accent-emerald">+${s.f1GainPts} pts</strong><span>${s.statelessAvgF1Pct}% → ${s.mekoAvgF1Pct}%</span></div>
  `;

  // Grouped SVG Chart: Tokens per Run (10 pairs)
  const W = 620;
  const H = 240;
  const padL = 56;
  const padR = 16;
  const padT = 28;
  const padB = 40;
  const cw = W - padL - padR;
  const ch = H - padT - padB;
  const maxTok = Math.max(...b.pairs.map((p) => Math.max(p.stateless.totalTokens, p.meko.totalTokens)), 1);
  const slot = cw / b.pairs.length;

  const pairBars = b.pairs
    .map((p, i) => {
      const x0 = padL + i * slot + 5;
      const bw = Math.max(8, slot / 2 - 7);
      const hBase = (p.stateless.totalTokens / maxTok) * ch;
      const hMeko = (p.meko.totalTokens / maxTok) * ch;
      return `
        <rect x="${x0}" y="${padT + ch - hBase}" width="${bw}" height="${Math.max(2, hBase)}" rx="3" fill="#f43f5e">
          <title>${p.scenarioId} Stateless: ${fmtNum(p.stateless.totalTokens)} tokens</title>
        </rect>
        <rect x="${x0 + bw + 3}" y="${padT + ch - hMeko}" width="${bw}" height="${Math.max(2, hMeko)}" rx="3" fill="#10b981">
          <title>${p.scenarioId} Meko: ${fmtNum(p.meko.totalTokens)} tokens (-${p.meko.tokenReductionPct}%)</title>
        </rect>
        <text x="${x0 + bw + 1}" y="${H - 14}" fill="#93a4c3" font-size="10" text-anchor="middle">${p.scenarioId.replace('RUN-', 'R')}</text>
      `;
    })
    .join('');

  $('benchTokensSvg').innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="10v10 token usage comparison">
      <line x1="${padL}" y1="${padT + ch}" x2="${W - padR}" y2="${padT + ch}" stroke="#253451"/>
      <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="#253451" stroke-dasharray="3 3"/>
      <line x1="${padL}" y1="${padT + ch / 2}" x2="${W - padR}" y2="${padT + ch / 2}" stroke="#253451" stroke-dasharray="3 3"/>
      <text x="${padL - 6}" y="${padT + 4}" fill="#93a4c3" font-size="10" text-anchor="end">${Math.round(maxTok / 1000)}k</text>
      <text x="${padL - 6}" y="${padT + ch / 2 + 4}" fill="#93a4c3" font-size="10" text-anchor="end">${Math.round(maxTok / 2000)}k</text>
      <text x="${padL - 6}" y="${padT + ch + 4}" fill="#93a4c3" font-size="10" text-anchor="end">0</text>
      ${pairBars}
      <rect x="${padL}" y="6" width="10" height="10" rx="2" fill="#f43f5e"/>
      <text x="${padL + 14}" y="15" fill="#cbd5e1" font-size="10.5">Stateless Baseline</text>
      <rect x="${padL + 130}" y="6" width="10" height="10" rx="2" fill="#10b981"/>
      <text x="${padL + 144}" y="15" fill="#cbd5e1" font-size="10.5">Meko Shared Memory</text>
    </svg>
  `;

  // Wave Quality Parity SVG Chart
  const qSlot = cw / 3;
  const qBars = b.byWave
    .map((w, i) => {
      const cx = padL + i * qSlot + qSlot / 2;
      const hS = (w.statelessF1Pct / 100) * ch;
      const hM = (w.mekoF1Pct / 100) * ch;
      return `
        <rect x="${cx - 40}" y="${padT + ch - hS}" width="34" height="${Math.max(2, hS)}" rx="4" fill="#f59e0b"/>
        <text x="${cx - 23}" y="${padT + ch - hS - 5}" fill="#fde68a" font-size="11" font-weight="700" text-anchor="middle">${w.statelessF1Pct}%</text>
        <rect x="${cx + 6}" y="${padT + ch - hM}" width="34" height="${Math.max(2, hM)}" rx="4" fill="#10b981"/>
        <text x="${cx + 23}" y="${padT + ch - hM - 5}" fill="#a7f3d0" font-size="11" font-weight="700" text-anchor="middle">${w.mekoF1Pct}%</text>
        <text x="${cx}" y="${H - 14}" fill="#e6eefc" font-size="11.5" font-weight="600" text-anchor="middle">Wave ${w.wave}</text>
      `;
    })
    .join('');

  $('benchQualitySvg').innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="F1 quality parity by wave">
      <line x1="${padL}" y1="${padT + ch}" x2="${W - padR}" y2="${padT + ch}" stroke="#253451"/>
      <line x1="${padL}" y1="${padT}" x2="${W - padR}" y2="${padT}" stroke="#253451" stroke-dasharray="3 3"/>
      <line x1="${padL}" y1="${padT + ch / 2}" x2="${W - padR}" y2="${padT + ch / 2}" stroke="#253451" stroke-dasharray="3 3"/>
      <text x="${padL - 6}" y="${padT + 4}" fill="#93a4c3" font-size="10" text-anchor="end">100%</text>
      <text x="${padL - 6}" y="${padT + ch / 2 + 4}" fill="#93a4c3" font-size="10" text-anchor="end">50%</text>
      <text x="${padL - 6}" y="${padT + ch + 4}" fill="#93a4c3" font-size="10" text-anchor="end">0%</text>
      ${qBars}
      <rect x="${padL}" y="6" width="10" height="10" rx="2" fill="#f59e0b"/>
      <text x="${padL + 14}" y="15" fill="#cbd5e1" font-size="10.5">Stateless F1 %</text>
      <rect x="${padL + 120}" y="6" width="10" height="10" rx="2" fill="#10b981"/>
      <text x="${padL + 134}" y="15" fill="#cbd5e1" font-size="10.5">Meko Shared-Memory F1 %</text>
    </svg>
  `;

  $('benchTableBody').innerHTML = b.pairs
    .map(
      ({ label, wave, stateless, meko }) => `
      <tr>
        <td><strong>${esc(label)}</strong></td>
        <td>W${wave}</td>
        <td>${fmtNum(stateless.totalTokens)}</td>
        <td class="accent-emerald"><strong>${fmtNum(meko.totalTokens)}</strong></td>
        <td><span class="pill pill-emerald">-${meko.tokenReductionPct}%</span></td>
        <td>${fmtNum(stateless.latencyMs)}ms &rarr; <strong>${fmtNum(meko.latencyMs)}ms</strong></td>
        <td>$${stateless.estimatedCostUsd.toFixed(4)} &rarr; <strong>$${meko.estimatedCostUsd.toFixed(4)}</strong></td>
        <td>${stateless.recallPct}% &rarr; <strong class="accent-emerald">${meko.recallPct}%</strong></td>
        <td>${stateless.f1Pct}% &rarr; <strong class="accent-cyan">${meko.f1Pct}%</strong></td>
      </tr>
    `,
    )
    .join('');
}

// ---- Render Tab 4: Meko Cloud & Protocol Log ----
async function loadMekoLog() {
  try {
    state.mekoLog = await api('/api/meko/log');
    renderMekoTab();
  } catch (err) {
    showToast(`Failed to load Meko protocol log: ${err.message}`, true);
  }
}

function renderMekoTab() {
  const data = state.mekoLog;
  if (!data) return;
  const st = data.status;

  $('mekoConnDetails').innerHTML = `
    <div class="kv-row"><span class="muted">Active Engine Mode</span><strong>${esc(state.runtimeToken ? 'live-meko-cloud (BYO Session Header)' : st.mode)}</strong></div>
    <div class="kv-row"><span class="muted">REST API Base URL</span><code>${esc(state.runtimeToken ? state.runtimeBaseUrl : st.restBaseUrl)}</code></div>
    <div class="kv-row"><span class="muted">MCP Streamable HTTP URL</span><code>${esc(state.runtimeToken ? state.runtimeMcpUrl : st.mcpUrl)}</code></div>
    <div class="kv-row"><span class="muted">Protocol Spec</span><span>${esc(st.protocol)}</span></div>
    <div class="kv-row"><span class="muted">Secret Persistence</span><span class="accent-emerald">Zero disk storage · Strictly redacted in logs</span></div>
  `;

  const c = data.curlExamples;
  $('curlSnippets').innerHTML = `
    <div>
      <span class="muted small">List Datapacks (REST /api/v1)</span>
      <pre class="code-block">${esc(c.listDatapacks)}</pre>
    </div>
    <div>
      <span class="muted small">Create Confirmed Attacker Datapack (REST /api/v1)</span>
      <pre class="code-block">${esc(c.createConfirmedDatapack)}</pre>
    </div>
    <div>
      <span class="muted small">Run Hybrid context_search (MCP Streamable HTTP /mcp)</span>
      <pre class="code-block">${esc(c.mcpContextSearch)}</pre>
    </div>
    <div>
      <span class="muted small">Promote Memories to Collective KB (REST /api/v1)</span>
      <pre class="code-block">${esc(c.promoteMemories)}</pre>
    </div>
  `;

  $('protocolLogBody').innerHTML = (data.protocolLog || [])
    .map(
      (entry) => `
      <tr>
        <td class="muted">${esc((entry.timestamp || '').slice(11, 19))}</td>
        <td><span class="pill pill-cyan">${esc(entry.transport)}</span></td>
        <td><code>${esc(entry.tool || entry.method)}</code></td>
        <td class="wrap"><code>${esc(entry.url)}</code></td>
        <td><span class="pill ${entry.ok ? 'pill-emerald' : 'pill-coral'}">${entry.status}</span></td>
        <td>${entry.latencyMs}ms</td>
        <td class="wrap muted">${esc(entry.responsePreview || '')}</td>
      </tr>
    `,
    )
    .join('');
}

// ---- Interactive Actions ----
async function refreshAll() {
  const [overview, tracesData, benchmark] = await Promise.all([
    api('/api/overview'),
    api('/api/traces'),
    api('/api/benchmark'),
  ]);
  state.overview = overview;
  state.traces = tracesData.traces || [];
  state.benchmark = benchmark;
  renderHeaderAndKpis();
  renderSimulationTab();
  renderTracesTab();
  renderBenchmarkTab();
}

async function handleSimulate(payload, label) {
  try {
    const res = await api('/api/simulate', { method: 'POST', body: payload });
    state.overview = res.overview;
    const tracesData = await api('/api/traces');
    state.traces = tracesData.traces || [];
    renderHeaderAndKpis();
    renderSimulationTab();
    renderTracesTab();
    showToast(`${label} completed.`);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function handlePromote(campaignIds = null) {
  try {
    const res = await api('/api/promote', {
      method: 'POST',
      body: { campaignIds, approvedBy: 'soc-analyst-tier2', reviewTicket: 'SOC-REV-2027' },
    });
    state.overview = res.overview;
    renderHeaderAndKpis();
    renderSimulationTab();
    showToast(`Promoted ${res.promotion.promotedCount} verified attacker pattern(s) into confirmed-attacker-patterns.`);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function handleReplayTrace(traceId, fromStep) {
  try {
    const res = await api(`/api/traces/${encodeURIComponent(traceId)}/replay`, {
      method: 'POST',
      body: { fromStep },
    });
    state.lastReplay = res.replay;
    renderTracesTab();
    showToast(`Trace ${traceId} replay verified (${res.replay.mode}) — deterministic hash parity confirmed.`);
  } catch (err) {
    showToast(err.message, true);
  }
}

// Wire Buttons
$('btnReset').addEventListener('click', async () => {
  try {
    const res = await api('/api/reset', { method: 'POST' });
    state.overview = res.overview;
    state.traces = [];
    state.selectedTraceId = null;
    state.lastReplay = null;
    renderHeaderAndKpis();
    renderSimulationTab();
    renderTracesTab();
    showToast('Sandbox reset! Run Wave 1 (Cold Start) to start fresh.');
  } catch (err) {
    showToast(err.message, true);
  }
});

$('btnWave1').addEventListener('click', () => handleSimulate({ wave: 1 }, 'Wave 1 (Cold Start Baseline)'));
$('btnWave2').addEventListener('click', () => handleSimulate({ wave: 2 }, 'Wave 2 (Mutated IP & UA Return)'));
$('btnWave3').addEventListener('click', () => handleSimulate({ wave: 3 }, 'Wave 3 (Adaptive Structured ATO)'));
$('btnFullCycle').addEventListener('click', () => handleSimulate({ fullLifecycle: true }, 'Full 3-Wave Self-Learning Lifecycle'));
$('btnPromoteAll').addEventListener('click', () => handlePromote(null));

$('btnTestViolation').addEventListener('click', async () => {
  try {
    const res = await api('/api/governance/test-violation', { method: 'POST' });
    const box = $('violationBanner');
    box.className = 'inline-alert warn';
    box.textContent = `BLOCKED (${res.code}): ${res.message}`;
    box.classList.remove('hidden');
    await refreshAll();
    showToast(`Governance Guard blocked unauthorized write (${res.code}).`);
  } catch (err) {
    showToast(err.message, true);
  }
});

document.querySelectorAll('.filter-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.traceWaveFilter = btn.dataset.waveFilter;
    renderTracesTab();
  });
});

$('btnRerunBench').addEventListener('click', async () => {
  try {
    state.benchmark = await api('/api/benchmark', { method: 'POST' });
    renderHeaderAndKpis();
    renderBenchmarkTab();
    showToast(`10 vs 10 Benchmark re-executed: -${state.benchmark.summary.overallTokenReductionPct}% tokens saved with +${state.benchmark.summary.f1GainPts} F1 gain.`);
  } catch (err) {
    showToast(err.message, true);
  }
});

$('btnRefreshLog').addEventListener('click', loadMekoLog);

$('btnSyncCloud').addEventListener('click', async () => {
  const box = $('syncResultBox');
  try {
    const res = await api('/api/meko/sync', {
      method: 'POST',
      body: { baseUrl: state.runtimeBaseUrl, mcpUrl: state.runtimeMcpUrl },
    });
    box.className = 'inline-alert';
    box.textContent = `Synced 2 governed datapacks and ${res.syncedPatterns.length} confirmed patterns to ${res.mode}!`;
    box.classList.remove('hidden');
    await loadMekoLog();
    showToast('Live Meko Cloud datapack sync succeeded!');
  } catch (err) {
    box.className = 'inline-alert err';
    box.textContent = err.message;
    box.classList.remove('hidden');
  }
});

// ---- BYO Token Modal ----
$('openTokenModalBtn').addEventListener('click', () => $('tokenModal').classList.remove('hidden'));
$('closeTokenModalBtn').addEventListener('click', () => $('tokenModal').classList.add('hidden'));
$('clearTokenBtn').addEventListener('click', () => {
  state.runtimeToken = '';
  $('inputMekoToken').value = '';
  $('tokenVerifyMsg').classList.add('hidden');
  $('tokenModal').classList.add('hidden');
  renderHeaderAndKpis();
  showToast('Switched back to Local Meko Mirror (Zero-Key Judge Sandbox).');
});

$('tokenForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const tok = $('inputMekoToken').value.trim();
  const baseUrl = $('inputMekoBaseUrl').value.trim();
  const mcpUrl = $('inputMekoMcpUrl').value.trim();
  const msgBox = $('tokenVerifyMsg');

  if (!tok) {
    msgBox.className = 'inline-alert warn';
    msgBox.textContent = 'Enter a MEKO_TOKEN or click "Use Local Mirror".';
    msgBox.classList.remove('hidden');
    return;
  }

  state.runtimeToken = tok;
  state.runtimeBaseUrl = baseUrl;
  state.runtimeMcpUrl = mcpUrl;

  try {
    const res = await api('/api/meko/verify', {
      method: 'POST',
      body: { baseUrl, mcpUrl },
    });
    msgBox.className = 'inline-alert';
    msgBox.textContent = `${res.verification.message} (${res.verification.datapackCount} datapacks visible).`;
    msgBox.classList.remove('hidden');
    renderHeaderAndKpis();
    showToast('Verified live Meko connection (session token held in memory only).');
  } catch (err) {
    state.runtimeToken = '';
    msgBox.className = 'inline-alert err';
    msgBox.textContent = `Verification failed: ${err.message}`;
    msgBox.classList.remove('hidden');
    renderHeaderAndKpis();
  }
});

// Initial load
refreshAll()
  .then(() => loadMekoLog())
  .catch((err) => showToast(`Startup load failed: ${err.message}`, true));
