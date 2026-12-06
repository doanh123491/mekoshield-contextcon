import assert from 'node:assert/strict';
import test from 'node:test';

import { runTokenEfficiencyBenchmark } from '../lib/benchmark.mjs';

test('10 vs 10 token-efficiency benchmark verifies major token/cost/latency reduction with stronger quality parity', async () => {
  const report = await runTokenEfficiencyBenchmark();

  assert.equal(report.runCount.statelessBaseline, 10);
  assert.equal(report.runCount.mekoSharedMemory, 10);
  assert.equal(report.runCount.totalRuns, 20);
  assert.equal(report.pairs.length, 10);
  assert.equal(report.byWave.length, 3);

  const s = report.summary;
  assert.ok(s.statelessTotalTokens > s.mekoTotalTokens, 'Meko must use fewer total tokens than stateless baseline');
  assert.ok(s.overallTokenReductionPct >= 55, `Expected overall token reduction >= 55%, got ${s.overallTokenReductionPct}%`);
  assert.ok(
    s.returningWavesTokenReductionPct >= 70,
    `Expected Wave 2/3 token reduction >= 70%, got ${s.returningWavesTokenReductionPct}%`,
  );
  assert.ok(s.costReductionPct >= 55, `Expected cost reduction >= 55%, got ${s.costReductionPct}%`);
  assert.ok(s.latencyReductionPct >= 45, `Expected latency reduction >= 45%, got ${s.latencyReductionPct}%`);
  assert.equal(s.qualityParityMet, true, 'Meko must meet or exceed stateless F1 & recall quality');
  assert.ok(s.mekoAvgRecallPct > s.statelessAvgRecallPct, 'Meko recall must exceed stateless baseline');
  assert.ok(s.mekoAvgF1Pct > s.statelessAvgF1Pct, 'Meko F1 must exceed stateless baseline');
});
