import assert from 'node:assert/strict';
import test from 'node:test';

import { CAMPAIGNS, generateSyntheticDataset } from '../lib/synthetic-data.mjs';

const RFC5737_IP_REGEX = /^IP-TEST-(192\.0\.2|198\.51\.100|203\.0\.113)\.([1-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$/;
const RFC5398_ASN_REGEX = /^ASN-TEST-(6449[6-9]|6450[0-9]|6451[01])$/;
const EMAIL_REGEX = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/;
const WALLET_REGEX = /\b0x[a-fA-F0-9]{40}\b|\bbc1[a-z0-9]{25,}\b/;
const PHONE_REGEX = /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/;

test('generates exactly 2,000 deterministic synthetic events across 3 waves', () => {
  const dsA = generateSyntheticDataset();
  const dsB = generateSyntheticDataset(20270117);

  assert.equal(dsA.events.length, 2000);
  assert.equal(dsA.summary.totalEvents, 2000);
  assert.deepEqual(dsA.events[0], dsB.events[0]);
  assert.deepEqual(dsA.events[1999], dsB.events[1999]);

  const w1 = dsA.events.filter((e) => e.wave === 1);
  const w2 = dsA.events.filter((e) => e.wave === 2);
  const w3 = dsA.events.filter((e) => e.wave === 3);
  assert.equal(w1.length, 700);
  assert.equal(w2.length, 650);
  assert.equal(w3.length, 650);

  // Account IDs strictly ACCT-0001..ACCT-2000
  assert.equal(dsA.events[0].accountId, 'ACCT-0001');
  assert.equal(dsA.events[1999].accountId, 'ACCT-2000');
});

test('embeds all 4 planted multi-stage ATO campaigns across all 3 waves', () => {
  const { events } = generateSyntheticDataset();
  for (const camp of Object.values(CAMPAIGNS)) {
    for (const wave of [1, 2, 3]) {
      const count = events.filter((e) => e.campaignId === camp.id && e.wave === wave).length;
      assert.equal(count, camp.waveCounts[wave], `Expected ${camp.waveCounts[wave]} events for ${camp.id} in wave ${wave}`);
    }
  }
  const totalMalicious = events.filter((e) => e.isMalicious).length;
  assert.equal(totalMalicious, 210);
});

test('enforces RFC 5737 TEST-NET IPs, RFC 5398 documentation ASNs, and zero PII across all 2,000 events', () => {
  const { events } = generateSyntheticDataset();
  for (const evt of events) {
    assert.match(evt.sourceIp, RFC5737_IP_REGEX, `Non-RFC5737 IP detected: ${evt.sourceIp}`);
    assert.match(evt.asn, RFC5398_ASN_REGEX, `Non-RFC5398 ASN detected: ${evt.asn}`);
    assert.match(evt.accountId, /^ACCT-\d{4}$/);
    assert.match(evt.deviceId, /^DEV-\d{4}$/);
  }

  const serialized = JSON.stringify(events);
  assert.equal(EMAIL_REGEX.test(serialized), false, 'Found email-like PII in synthetic dataset');
  assert.equal(WALLET_REGEX.test(serialized), false, 'Found wallet-like address in synthetic dataset');
  assert.equal(PHONE_REGEX.test(serialized), false, 'Found phone-like PII in synthetic dataset');
});
