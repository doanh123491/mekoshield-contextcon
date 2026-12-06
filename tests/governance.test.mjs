import assert from 'node:assert/strict';
import test from 'node:test';

import { AGENT_IDS, DATAPACK_NAMES, GovernanceGuard, GovernanceViolationError } from '../lib/governance.mjs';
import { LocalMekoMirror } from '../lib/local-meko-mirror.mjs';
import { MekoClient } from '../lib/meko-client.mjs';

test('strictly isolates raw-fraud-signals from confirmed-attacker-patterns', async () => {
  const client = new MekoClient({ token: '', mirror: new LocalMekoMirror() });
  const guard = new GovernanceGuard(client);
  const { rawDatapackId, confirmedDatapackId } = await guard.initializeDatapacks();

  assert.notEqual(rawDatapackId, confirmedDatapackId);

  // 1. SignalIngestorAgent CAN write to raw-fraud-signals
  const rawRes = await guard.guardedMemoryAdd({
    datapackName: DATAPACK_NAMES.RAW,
    agentId: AGENT_IDS.INGESTOR,
    text: 'UNVERIFIED SIGNAL: FP-CANVAS-9F4A JA3-SYNTH-8812 ASN-TEST-64508',
    metadata: { campaignId: 'CAMP-CRED-RING' },
  });
  const sourceMemoryId = rawRes.results[0].id;
  assert.ok(sourceMemoryId);

  // 2. SignalIngestorAgent CANNOT write directly to confirmed-attacker-patterns
  await assert.rejects(
    () =>
      guard.guardedMemoryAdd({
        datapackName: DATAPACK_NAMES.CONFIRMED,
        agentId: AGENT_IDS.INGESTOR,
        text: 'Attempted leak into confirmed patterns',
      }),
    (err) => err instanceof GovernanceViolationError && err.code === 'DATAPACK_WRITE_FORBIDDEN',
  );

  // 3. GovernancePromoter CANNOT write to confirmed-attacker-patterns without human approval metadata
  await assert.rejects(
    () =>
      guard.guardedMemoryAdd({
        datapackName: DATAPACK_NAMES.CONFIRMED,
        agentId: AGENT_IDS.GOVERNANCE_PROMOTER,
        text: 'Missing human review ticket',
        approval: null,
      }),
    (err) => err instanceof GovernanceViolationError && err.code === 'HUMAN_APPROVAL_REQUIRED',
  );

  // 4. Cannot promote a fabricated sourceMemoryId that does not exist in raw-fraud-signals
  await assert.rejects(
    () =>
      guard.promotePatternToConfirmed({
        campaignId: 'CAMP-FAKE',
        sourceMemoryId: '00000000-0000-4000-8000-000000000000',
        patternText: 'Fabricated pattern',
        approvedBy: 'soc-analyst-tier2',
        reviewTicket: 'REV-FAKE',
      }),
    (err) => err instanceof GovernanceViolationError && err.code === 'UNVERIFIED_SOURCE_MEMORY',
  );

  // 5. Verified Human-in-the-Loop promotion succeeds and indexes collective memory in Datapack B
  const promoted = await guard.promotePatternToConfirmed({
    campaignId: 'CAMP-CRED-RING',
    sourceMemoryId,
    patternText: 'CONFIRMED: FP-CANVAS-9F4A JA3-SYNTH-8812 ASN-TEST-64508 token_export_burst',
    indicators: ['FP-CANVAS-9F4A', 'JA3-SYNTH-8812', 'ASN-TEST-64508'],
    approvedBy: 'soc-analyst-tier2',
    reviewTicket: 'SOC-REV-001',
  });
  assert.equal(promoted.sourceDatapack, DATAPACK_NAMES.RAW);
  assert.equal(promoted.targetDatapack, DATAPACK_NAMES.CONFIRMED);
  assert.equal(promoted.mekoPromoteResult.inserted_ids.length, 1);

  const summary = guard.getGovernanceSummary();
  assert.equal(summary.promotedCount, 1);
  assert.equal(summary.policyViolationsBlocked, 3);
});
