import assert from 'node:assert/strict';
import test from 'node:test';

import { createAppState, createMekoShieldServer } from '../server.mjs';

test('live HTTP API endpoints return 200 OK with valid payloads and clean 4xx error handling', async (t) => {
  const state = await createAppState({ token: '', preloadDemo: true });
  const server = createMekoShieldServer(state);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());

  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  // 1. /health
  const healthRes = await fetch(`${base}/health`);
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.ok, true);
  assert.equal(health.mode, 'local-meko-mirror');

  // 2. /api/overview
  const ovRes = await fetch(`${base}/api/overview`);
  assert.equal(ovRes.status, 200);
  const ov = await ovRes.json();
  assert.equal(ov.dataset.totalEvents, 2000);
  assert.equal(ov.totals.promotedPatterns, 4);
  assert.equal(ov.totals.tracesRecorded, 12);

  // 3. /api/traces + replay + JSON/Markdown export
  const tracesRes = await fetch(`${base}/api/traces`);
  assert.equal(tracesRes.status, 200);
  const tracesData = await tracesRes.json();
  assert.equal(tracesData.count, 12);
  const firstId = tracesData.traces[0].traceId;

  const replayRes = await fetch(`${base}/api/traces/${encodeURIComponent(firstId)}/replay`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ fromStep: 1 }),
  });
  assert.equal(replayRes.status, 200);
  const replayData = await replayRes.json();
  assert.equal(replayData.replay.deterministicHashMatch, true);

  const mdExport = await fetch(`${base}/api/traces/${encodeURIComponent(firstId)}/export?format=markdown`);
  assert.equal(mdExport.status, 200);
  const mdText = await mdExport.text();
  assert.match(mdText, /MekoShield Decision Audit Report/);

  const jsonExport = await fetch(`${base}/api/traces/${encodeURIComponent(firstId)}/export?format=json`);
  assert.equal(jsonExport.status, 200);
  const jsonObj = await jsonExport.json();
  assert.equal(jsonObj.trace.traceId, firstId);

  // 4. /api/benchmark
  const benchRes = await fetch(`${base}/api/benchmark`);
  assert.equal(benchRes.status, 200);
  const bench = await benchRes.json();
  assert.equal(bench.runCount.totalRuns, 20);
  assert.equal(bench.summary.qualityParityMet, true);

  // 5. /api/governance/test-violation
  const govRes = await fetch(`${base}/api/governance/test-violation`, { method: 'POST' });
  assert.equal(govRes.status, 200);
  const gov = await govRes.json();
  assert.equal(gov.blocked, true);
  assert.equal(gov.code, 'DATAPACK_WRITE_FORBIDDEN');

  // 6. Interactive /api/reset -> /api/simulate (wave 1) -> /api/promote -> /api/simulate (wave 2)
  const resetRes = await fetch(`${base}/api/reset`, { method: 'POST' });
  assert.equal(resetRes.status, 200);

  const w1Res = await fetch(`${base}/api/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wave: 1 }),
  });
  assert.equal(w1Res.status, 200);
  const w1Data = await w1Res.json();
  assert.equal(w1Data.waveResult.wave, 1);

  const promRes = await fetch(`${base}/api/promote`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ approvedBy: 'soc-analyst-tier2' }),
  });
  assert.equal(promRes.status, 200);
  const promData = await promRes.json();
  assert.equal(promData.promotion.promotedCount, 4);

  const w2Res = await fetch(`${base}/api/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wave: 2 }),
  });
  assert.equal(w2Res.status, 200);
  const w2Data = await w2Res.json();
  assert.ok(w2Data.waveResult.recallPct >= 95);

  // 7. Static web UI root
  const uiRes = await fetch(`${base}/`);
  assert.equal(uiRes.status, 200);
  const html = await uiRes.text();
  assert.match(html, /MekoShield/);

  // 8. Clean 4xx errors on invalid wave & missing trace
  const badWave = await fetch(`${base}/api/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wave: 99 }),
  });
  assert.equal(badWave.status, 400);

  const missingTrace = await fetch(`${base}/api/traces/TRACE-DOES-NOT-EXIST`);
  assert.equal(missingTrace.status, 404);
});
