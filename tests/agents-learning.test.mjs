import assert from 'node:assert/strict';
import test from 'node:test';

import { MekoShieldEngine } from '../lib/agents.mjs';
import { renderAuditReportMarkdown, replayDecisionTrace } from '../lib/audit-report.mjs';
import { LocalMekoMirror } from '../lib/local-meko-mirror.mjs';
import { MekoClient } from '../lib/meko-client.mjs';

test('demonstrates Wave 1 -> Human Promotion -> Wave 2/3 self-learning recall gain and trace replay/resume', async () => {
  const client = new MekoClient({ token: '', mirror: new LocalMekoMirror() });
  const engine = new MekoShieldEngine(client);

  // Wave 1: Cold Start (Datapack B is empty)
  const w1 = await engine.simulateWave(1);
  assert.equal(w1.eventsProcessed, 700);
  assert.equal(w1.memoryCatches, 0);
  assert.ok(w1.contextGaps > 0, 'Wave 1 cold start must log Context Gaps');
  assert.ok(w1.recallPct >= 45 && w1.recallPct <= 75, `Expected realistic Wave 1 cold-start recall (45-75%), got ${w1.recallPct}%`);
  assert.ok(w1.suspiciousTriaged > w1.maliciousEvents, 'Benign look-alike events should enter triage and pass without false blocks');
  assert.equal(engine.candidatePatterns.size, 4, 'All 4 planted campaigns queued for analyst review');
  assert.equal(engine.getTraces().length, 4);

  // Human-in-the-Loop Promotion (Datapack A -> Datapack B)
  const promo = await engine.promoteCandidates({
    approvedBy: 'soc-analyst-tier2',
    reviewTicket: 'SOC-TEST-01',
  });
  assert.equal(promo.promotedCount, 4);
  assert.equal(promo.totalConfirmedPatterns, 4);

  // Wave 2: Returning attackers with mutated IPs & User-Agents
  const w2 = await engine.simulateWave(2);
  assert.equal(w2.eventsProcessed, 650);
  assert.ok(w2.memoryCatches >= 70, `Expected immediate memory catches in Wave 2, got ${w2.memoryCatches}`);
  assert.ok(w2.recallPct >= 95, `Expected Wave 2 recall >= 95%, got ${w2.recallPct}%`);
  assert.ok(w2.recallPct - w1.recallPct >= 25, `Expected >=25pt recall gain from Wave 1 (${w1.recallPct}%) to Wave 2 (${w2.recallPct}%)`);
  assert.ok(w2.precisionPct >= 95, `Expected Wave 2 precision >= 95%, got ${w2.precisionPct}%`);
  assert.ok(w2.tokenReductionPct >= 50, `Expected Wave 2 token reduction >= 50%, got ${w2.tokenReductionPct}%`);

  // Wave 3: Adaptive low-and-slow structured ATO
  const w3 = await engine.simulateWave(3);
  assert.equal(w3.eventsProcessed, 650);
  assert.ok(w3.memoryCatches >= 75, `Expected immediate memory catches in Wave 3, got ${w3.memoryCatches}`);
  assert.ok(w3.recallPct >= 95, `Expected Wave 3 recall >= 95%, got ${w3.recallPct}%`);
  assert.ok(w3.recallPct - w1.recallPct >= 25, `Expected >=25pt recall gain from Wave 1 (${w1.recallPct}%) to Wave 3 (${w3.recallPct}%)`);
  assert.ok(w3.precisionPct >= 95, `Expected Wave 3 precision >= 95%, got ${w3.precisionPct}%`);
  assert.ok(w3.tokenReductionPct >= 50, `Expected Wave 3 token reduction >= 50%, got ${w3.tokenReductionPct}%`);

  // Verify 12 reproducible decision traces & deterministic replay/resume
  const traces = engine.getTraces();
  assert.equal(traces.length, 12);

  const w2Trace = traces.find((t) => t.wave === 2);
  assert.ok(w2Trace);
  assert.equal(w2Trace.memoryMatch.memoryHit, true);
  assert.ok(w2Trace.memoryMatch.relevanceScore >= 0.75);
  assert.ok(w2Trace.twoMinuteBrief.headline.length > 20);

  const fullReplay = replayDecisionTrace(w2Trace, { fromStep: 0 });
  assert.equal(fullReplay.deterministicHashMatch, true);
  assert.equal(fullReplay.finalStateHash, w2Trace.finalStateHash);
  assert.equal(fullReplay.mode, 'FULL_REPLAY');

  const checkpointResume = replayDecisionTrace(w2Trace, { fromStep: 2 });
  assert.equal(checkpointResume.deterministicHashMatch, true);
  assert.equal(checkpointResume.finalStateHash, w2Trace.finalStateHash);
  assert.equal(checkpointResume.resumedFromStep, 2);
  assert.equal(checkpointResume.steps[0].replayStatus, 'RESTORED_FROM_CHECKPOINT');
  assert.equal(checkpointResume.steps[2].replayStatus, 'RESUMED_FROM_CHECKPOINT');

  const md = renderAuditReportMarkdown(w2Trace);
  assert.match(md, /# MekoShield Decision Audit Report/);
  assert.match(md, /<2-Minute Executive Decision Explanation/);
  assert.match(md, new RegExp(w2Trace.traceId));
});
