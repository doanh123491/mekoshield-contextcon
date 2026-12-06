import { createPrng, pick, randInt } from './prng.mjs';

/**
 * RFC 5737 TEST-NET documentation CIDR prefixes ONLY.
 * Zero routable or real IP addresses exist anywhere in MekoShield.
 */
export const RFC5737_PREFIXES = Object.freeze([
  'IP-TEST-192.0.2.',
  'IP-TEST-198.51.100.',
  'IP-TEST-203.0.113.',
]);

/**
 * RFC 5398 documentation ASNs (64496-64511) ONLY.
 */
const DOC_ASNS_BENIGN = ['ASN-TEST-64496', 'ASN-TEST-64497', 'ASN-TEST-64498', 'ASN-TEST-64499', 'ASN-TEST-64500'];

const BENIGN_USER_AGENTS = [
  'UA-SynthDesktop/12.0 (TestHarness)',
  'UA-SynthMobile/8.4 (TestHarness)',
  'UA-SynthTablet/6.1 (TestHarness)',
  'UA-SynthBrowser/14.2 (TestHarness)',
];

const BENIGN_GEO_ZONES = ['GEO-ZONE-A', 'GEO-ZONE-B', 'GEO-ZONE-C'];

/**
 * Four planted multi-stage Account Takeover (ATO) campaigns.
 * Wave 1 establishes baseline sightings; Wave 2 & Wave 3 mutate IPs, devices,
 * and user-agents while retaining subtle behavioral and fingerprint TTPs
 * that Meko shared memory recalls without raw-log re-investigation.
 */
export const CAMPAIGNS = Object.freeze({
  'CAMP-CRED-RING': {
    id: 'CAMP-CRED-RING',
    name: 'Credential Stuffing Velocity Ring',
    stageSummary: 'Burst failed logins -> password-reset bypass -> rapid external transfer',
    mitreStyleTag: 'ATO-CRED-VELOCITY',
    severity: 'CRITICAL',
    persistentSignals: ['FP-CANVAS-9F4A', 'JA3-SYNTH-8812', 'ASN-TEST-64508', 'token_export_burst'],
    promotedPatternText:
      'CONFIRMED ATTACKER PATTERN [CAMP-CRED-RING]: Credential stuffing velocity ring reusing headless canvas hash FP-CANVAS-9F4A and TLS fingerprint JA3-SYNTH-8812 from ASN-TEST-64508. Even when source IP and User-Agent rotate across waves, attacks chain rapid failed logins with token_export_burst and immediate wire payout.',
    waveCounts: { 1: 18, 2: 20, 3: 22 },
  },
  'CAMP-SIM-SWAP': {
    id: 'CAMP-SIM-SWAP',
    name: 'SIM-Swap + Rapid Beneficiary Takeover',
    stageSummary: 'SIM-token rebind -> SMS MFA downgrade -> beneficiary add <240s -> instant wire',
    mitreStyleTag: 'ATO-SIM-BENEFICIARY',
    severity: 'CRITICAL',
    persistentSignals: ['SIM-SWAP-REBIND', 'SMS_FALLBACK', 'CORRIDOR-SYNTH-09', 'ASN-TEST-64509'],
    promotedPatternText:
      'CONFIRMED ATTACKER PATTERN [CAMP-SIM-SWAP]: SIM-swap takeover chain combining SIM-SWAP-REBIND, MFA downgrade to SMS_FALLBACK, and rapid external beneficiary addition routing through CORRIDOR-SYNTH-09 via ASN-TEST-64509 within 240 seconds. Attackers rotate devices and IPs in later waves and split wire amounts.',
    waveCounts: { 1: 14, 2: 18, 3: 18 },
  },
  'CAMP-DORMANT-MULE': {
    id: 'CAMP-DORMANT-MULE',
    name: 'Dormant-Account Mule Ring',
    stageSummary: '180+ day dormant reactivation -> emulated device login -> fan-out to mule cluster',
    mitreStyleTag: 'ATO-DORMANT-MULE',
    severity: 'HIGH',
    persistentSignals: ['FP-EMU-3C21', 'MULE-CLUSTER-04', 'dormant_reactivation_fanout', 'ASN-TEST-64510'],
    promotedPatternText:
      'CONFIRMED ATTACKER PATTERN [CAMP-DORMANT-MULE]: Dormant account reactivation (>180 days inactive) from Android emulator signature FP-EMU-3C21 routing fan-out ledger transfers into MULE-CLUSTER-04 via ASN-TEST-64510. Later waves structure amounts below $1,000 while keeping dormant_reactivation_fanout cadence.',
    waveCounts: { 1: 16, 2: 18, 3: 20 },
  },
  'CAMP-REPEAT-PHANTOM': {
    id: 'CAMP-REPEAT-PHANTOM',
    name: 'Returning Mutated-IP Session Replay',
    stageSummary: 'Stolen session replay -> impossible geo-hop -> clipboard API scope escalation',
    mitreStyleTag: 'ATO-SESSION-REPLAY',
    severity: 'CRITICAL',
    persistentSignals: ['SESS-REPLAY-SIG-55', 'GEO-HOP-IMPOSSIBLE', 'clipboard_scope_escalation', 'ASN-TEST-64511'],
    promotedPatternText:
      'CONFIRMED ATTACKER PATTERN [CAMP-REPEAT-PHANTOM]: Returning session-hijack attacker reusing cookie replay signature SESS-REPLAY-SIG-55 with GEO-HOP-IMPOSSIBLE transition and headless clipboard_scope_escalation from ASN-TEST-64511. Rotates IPs across RFC5737 test ranges and mutates User-Agent every wave.',
    waveCounts: { 1: 12, 2: 16, 3: 18 },
  },
});

export const WAVE_SPECS = Object.freeze([
  {
    wave: 1,
    label: 'Wave 1 — Cold Start Baseline',
    totalEvents: 700,
    ipPrefix: 'IP-TEST-198.51.100.',
    startIso: '2026-11-01T08:00:00.000Z',
    description: 'Initial multi-stage ATO emergence while confirmed-attacker-patterns datapack is empty.',
  },
  {
    wave: 2,
    label: 'Wave 2 — Mutated IP & User-Agent Return',
    totalEvents: 650,
    ipPrefix: 'IP-TEST-203.0.113.',
    startIso: '2026-11-08T08:00:00.000Z',
    description: 'Returning attackers rotate IPs, devices, and User-Agents while keeping core TTP fingerprints.',
  },
  {
    wave: 3,
    label: 'Wave 3 — Adaptive Low-and-Slow Structuring',
    totalEvents: 650,
    ipPrefix: 'IP-TEST-192.0.2.',
    startIso: '2026-11-15T08:00:00.000Z',
    description: 'Attackers structure transfers below static thresholds and rotate proxies to evade stateless rules.',
  },
]);

function pad4(n) {
  return String(n).padStart(4, '0');
}

function buildMaliciousEvent(rng, { eventNumber, accountNum, wave, ipPrefix, timestamp, campaignId, indexInWave }) {
  const evtId = `EVT-${pad4(eventNumber)}`;
  const acctId = `ACCT-${pad4(accountNum)}`;

  if (campaignId === 'CAMP-CRED-RING') {
    const uas = {
      1: 'UA-HeadlessProbe/1.0 (TestBot)',
      2: 'UA-MobileWrapper/4.2 (MutatedBot)',
      3: 'UA-WebViewProxy/5.0 (AdaptiveBot)',
    };
    const devBase = wave === 1 ? 8800 : wave === 2 ? 8840 : 8880;
    // Wave 1 mixes loud bursts (first half) with stealthier probes (second half) so cold-start recall is realistic (~60%)
    const isStealthWave1 = wave === 1 && indexInWave % 5 >= 3;
    const failedLogins =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 9, 14)
          : randInt(rng, 20, 34)
        : wave === 2
          ? randInt(rng, 8, 14)
          : randInt(rng, 5, 9);
    const amountUsd =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 1800, 3200)
          : randInt(rng, 4400, 9800)
        : wave === 2
          ? randInt(rng, 1800, 3400)
          : randInt(rng, 780, 1420);
    const ipOctet = 10 + (indexInWave % 25);
    return {
      eventId: evtId,
      wave,
      timestamp,
      accountId: acctId,
      deviceId: `DEV-${devBase + (indexInWave % 6)}`,
      sourceIp: `${ipPrefix}${ipOctet}`,
      asn: 'ASN-TEST-64508',
      userAgent: uas[wave],
      geoZone: 'GEO-ZONE-D',
      eventType: 'CREDENTIAL_RESET_PAYOUT',
      amountUsd,
      failedLogins5m: failedLogins,
      simSwapAgeSec: null,
      mfaChannel: 'PASSWORD_RESET_BYPASS',
      beneficiaryId: `BEN-SYNTH-EXT-${810 + (indexInWave % 5)}`,
      beneficiaryCorridor: 'CORRIDOR-SYNTH-02',
      dormantDays: randInt(rng, 2, 40),
      geoHopMinutes: randInt(rng, 45, 220),
      canvasHash: 'FP-CANVAS-9F4A',
      ja3Cluster: 'JA3-SYNTH-8812',
      emulatorSig: null,
      sessionReplaySig: null,
      behaviorTags: ['burst_failed_login', 'token_export_burst', wave > 1 ? 'ip_ua_mutated' : 'initial_probe'],
      isMalicious: true,
      campaignId,
      mutationNotes:
        wave === 1
          ? 'Initial wave: high failed-login velocity from TEST-NET-2'
          : wave === 2
            ? 'Mutated IP to TEST-NET-3, rotated device & UA, lowered login burst below static threshold'
            : 'Adaptive TEST-NET-1 proxy rotation + structured payout below $1,500',
    };
  }

  if (campaignId === 'CAMP-SIM-SWAP') {
    const uas = {
      1: 'UA-CarrierRelay/2.0 (TestBot)',
      2: 'UA-SynthBrowser/14.2 (Spoofed)',
      3: 'UA-SynthMobile/8.4 (Spoofed)',
    };
    const devBase = wave === 1 ? 7710 : wave === 2 ? 7740 : 7780;
    const isStealthWave1 = wave === 1 && indexInWave % 2 === 0;
    const simSwapAgeSec =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 130, 185)
          : randInt(rng, 35, 110)
        : wave === 2
          ? randInt(rng, 125, 195)
          : randInt(rng, 165, 235);
    const amountUsd =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 1900, 3300)
          : randInt(rng, 5500, 12400)
        : wave === 2
          ? randInt(rng, 2100, 3900)
          : randInt(rng, 920, 1480);
    const ipOctet = 70 + (indexInWave % 25);
    return {
      eventId: evtId,
      wave,
      timestamp,
      accountId: acctId,
      deviceId: `DEV-${devBase + (indexInWave % 5)}`,
      sourceIp: `${ipPrefix}${ipOctet}`,
      asn: 'ASN-TEST-64509',
      userAgent: uas[wave],
      geoZone: 'GEO-ZONE-B',
      eventType: 'SIM_SWAP_BENEFICIARY_WIRE',
      amountUsd,
      failedLogins5m: randInt(rng, 0, 2),
      simSwapAgeSec,
      simTokenId: `SIM-TOKEN-${7000 + indexInWave}`,
      mfaChannel: 'SMS_FALLBACK',
      beneficiaryId: `BEN-SYNTH-MULE-${75 + (indexInWave % 4)}`,
      beneficiaryCorridor: 'CORRIDOR-SYNTH-09',
      dormantDays: randInt(rng, 1, 25),
      geoHopMinutes: randInt(rng, 90, 400),
      canvasHash: `FP-CANVAS-7B${10 + (indexInWave % 9)}`,
      ja3Cluster: 'JA3-SYNTH-4401',
      emulatorSig: null,
      sessionReplaySig: null,
      behaviorTags: ['SIM-SWAP-REBIND', 'SMS_FALLBACK', 'rapid_beneficiary_add', 'CORRIDOR-SYNTH-09'],
      isMalicious: true,
      campaignId,
      mutationNotes:
        wave === 1
          ? 'SIM-token rebind + beneficiary wire under 120s'
          : wave === 2
            ? 'Rotated IP/device/UA and stretched SIM-to-wire delay past 120s static window'
            : 'Structured transfer below $1,500 with spoofed mobile UA and delayed beneficiary activation',
    };
  }

  if (campaignId === 'CAMP-DORMANT-MULE') {
    const uas = {
      1: 'UA-AndroidEmu/1.4 (TestBot)',
      2: 'UA-SynthMobile/8.4 (EmuMask)',
      3: 'UA-SynthTablet/6.1 (EmuMask)',
    };
    const devBase = wave === 1 ? 6600 : wave === 2 ? 6640 : 6680;
    const isStealthWave1 = wave === 1 && indexInWave % 2 === 0;
    const dormantDays =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 182, 204)
          : randInt(rng, 225, 420)
        : randInt(rng, 185, 290);
    const amountUsd =
      wave === 1
        ? isStealthWave1
          ? randInt(rng, 1600, 2600)
          : randInt(rng, 3400, 6800)
        : wave === 2
          ? randInt(rng, 1450, 2400)
          : randInt(rng, 680, 960);
    const ipOctet = 120 + (indexInWave % 25);
    return {
      eventId: evtId,
      wave,
      timestamp,
      accountId: acctId,
      deviceId: `DEV-${devBase + (indexInWave % 6)}`,
      sourceIp: `${ipPrefix}${ipOctet}`,
      asn: 'ASN-TEST-64510',
      userAgent: uas[wave],
      geoZone: 'GEO-ZONE-C',
      eventType: 'DORMANT_MULE_FANOUT',
      amountUsd,
      failedLogins5m: randInt(rng, 1, 3),
      simSwapAgeSec: null,
      mfaChannel: 'DEVICE_RECOVERY_LINK',
      beneficiaryId: `BEN-SYNTH-MULE-${41 + (indexInWave % 4)}`,
      beneficiaryCorridor: 'MULE-CLUSTER-04',
      dormantDays,
      geoHopMinutes: randInt(rng, 180, 600),
      canvasHash: 'FP-CANVAS-3C21',
      ja3Cluster: 'JA3-SYNTH-6610',
      emulatorSig: 'FP-EMU-3C21',
      sessionReplaySig: null,
      behaviorTags: ['dormant_reactivation_fanout', 'FP-EMU-3C21', 'MULE-CLUSTER-04'],
      isMalicious: true,
      campaignId,
      mutationNotes:
        wave === 1
          ? 'Dormant account (>220d) reactivated via emulator to mule cluster'
          : wave === 2
            ? 'Rotated IP/device/UA with lower transfer sizes to evade static value rules'
            : 'Structured micro-payouts ($680-$960) retaining FP-EMU-3C21 + MULE-CLUSTER-04',
    };
  }

  // CAMP-REPEAT-PHANTOM
  const uas = {
    1: 'UA-ReplayClient/3.0 (TestBot)',
    2: 'UA-ChromiumFork/9.1 (MutatedReplay)',
    3: 'UA-StealthAgent/11.0 (AdaptiveReplay)',
  };
  const devBase = wave === 1 ? 5500 : wave === 2 ? 5540 : 5580;
  const isStealthWave1 = wave === 1 && indexInWave % 3 === 1;
  const geoHopMinutes =
    wave === 1
      ? isStealthWave1
        ? randInt(rng, 7, 14)
        : randInt(rng, 1, 4)
      : wave === 2
        ? randInt(rng, 5, 11)
        : randInt(rng, 9, 16);
  const amountUsd =
    wave === 1
      ? isStealthWave1
        ? randInt(rng, 1750, 3100)
        : randInt(rng, 4500, 8900)
      : wave === 2
        ? randInt(rng, 1700, 3100)
        : randInt(rng, 820, 1390);
  const ipOctet = 195 + (indexInWave % 25);
  return {
    eventId: evtId,
    wave,
    timestamp,
    accountId: acctId,
    deviceId: `DEV-${devBase + (indexInWave % 5)}`,
    sourceIp: `${ipPrefix}${ipOctet}`,
    asn: 'ASN-TEST-64511',
    userAgent: uas[wave],
    geoZone: 'GEO-ZONE-D',
    eventType: 'SESSION_REPLAY_ESCALATION',
    amountUsd,
    failedLogins5m: 0,
    simSwapAgeSec: null,
    mfaChannel: 'STOLEN_SESSION_COOKIE',
    beneficiaryId: `BEN-SYNTH-EXT-${910 + (indexInWave % 4)}`,
    beneficiaryCorridor: 'CORRIDOR-SYNTH-11',
    dormantDays: randInt(rng, 0, 18),
    geoHopMinutes,
    canvasHash: 'FP-CANVAS-55E0',
    ja3Cluster: 'JA3-SYNTH-5519',
    emulatorSig: null,
    sessionReplaySig: 'SESS-REPLAY-SIG-55',
    behaviorTags: ['SESS-REPLAY-SIG-55', 'GEO-HOP-IMPOSSIBLE', 'clipboard_scope_escalation'],
    isMalicious: true,
    campaignId,
    mutationNotes:
      wave === 1
        ? 'Impossible geo-hop (<5m) + stolen session cookie replay'
        : wave === 2
          ? 'Returning attacker rotated IP to TEST-NET-3 & mutated UA to ChromiumFork'
          : 'Returning attacker rotated IP to TEST-NET-1 & paced geo-hop while reusing SESS-REPLAY-SIG-55',
  };
}

function buildBenignEvent(rng, { eventNumber, accountNum, wave, ipPrefix, timestamp }) {
  const evtId = `EVT-${pad4(eventNumber)}`;
  const acctId = `ACCT-${pad4(accountNum)}`;
  const roll = rng();

  // ~6% benign "look-alike" edge cases (legit travel, legit payroll wire, legit password typo)
  // to stress-test precision and prove low false positives.
  let eventType = 'STANDARD_TRANSFER';
  let failedLogins5m = randInt(rng, 0, 2);
  let amountUsd = randInt(rng, 25, 1600);
  let dormantDays = randInt(rng, 0, 45);
  let geoHopMinutes = randInt(rng, 240, 2400);
  let behaviorTags = ['trusted_device_session', 'normal_velocity'];
  let mfaChannel = 'PASSKEY_FIDO2';

  if (roll < 0.025) {
    eventType = 'LEGIT_TRAVEL_LOGIN';
    geoHopMinutes = randInt(rng, 95, 220);
    amountUsd = randInt(rng, 1900, 3100);
    failedLogins5m = randInt(rng, 4, 6);
    behaviorTags = ['trusted_device_session', 'airline_geo_transition'];
  } else if (roll < 0.048) {
    eventType = 'LEGIT_HIGH_VALUE_PAYROLL';
    amountUsd = randInt(rng, 4500, 9200);
    failedLogins5m = randInt(rng, 4, 5);
    behaviorTags = ['trusted_device_session', 'pre_registered_beneficiary'];
  } else if (roll < 0.068) {
    eventType = 'LEGIT_PASSWORD_TYPO';
    failedLogins5m = randInt(rng, 8, 10);
    amountUsd = randInt(rng, 40, 420);
    behaviorTags = ['trusted_device_session', 'mfa_verified_recovery'];
  }

  return {
    eventId: evtId,
    wave,
    timestamp,
    accountId: acctId,
    deviceId: `DEV-${1000 + (accountNum % 3500)}`,
    sourceIp: `${ipPrefix}${randInt(rng, 1, 254)}`,
    asn: pick(rng, DOC_ASNS_BENIGN),
    userAgent: pick(rng, BENIGN_USER_AGENTS),
    geoZone: pick(rng, BENIGN_GEO_ZONES),
    eventType,
    amountUsd,
    failedLogins5m,
    simSwapAgeSec: null,
    mfaChannel,
    beneficiaryId: `BEN-SYNTH-TRUSTED-${100 + (accountNum % 80)}`,
    beneficiaryCorridor: 'CORRIDOR-SYNTH-DOMESTIC',
    dormantDays,
    geoHopMinutes,
    canvasHash: `FP-CANVAS-OK-${pad4(accountNum % 900)}`,
    ja3Cluster: `JA3-SYNTH-OK-${10 + (accountNum % 20)}`,
    emulatorSig: null,
    sessionReplaySig: null,
    behaviorTags,
    isMalicious: false,
    campaignId: null,
    mutationNotes: null,
  };
}

let cachedDataset = null;

/**
 * Generates the complete 2,000-event synthetic fraud telemetry dataset deterministically.
 * All identifiers are 100% synthetic (ACCT-0001..ACCT-2000, RFC 5737 TEST-NET IPs, RFC 5398 ASNs).
 */
export function generateSyntheticDataset(seed = 20270117) {
  if (seed === 20270117 && cachedDataset) {
    return cachedDataset;
  }

  const rng = createPrng(seed);
  const events = [];
  let globalIndex = 0;

  for (const spec of WAVE_SPECS) {
    const startMs = Date.parse(spec.startIso);
    const waveMaliciousPlan = [];

    for (const campaign of Object.values(CAMPAIGNS)) {
      const count = campaign.waveCounts[spec.wave];
      for (let i = 0; i < count; i++) {
        waveMaliciousPlan.push({ campaignId: campaign.id, indexInWave: i });
      }
    }

    // Spread malicious events deterministically across the wave timeline
    const maliciousSlots = new Map();
    const stride = Math.floor(spec.totalEvents / waveMaliciousPlan.length);
    for (let i = 0; i < waveMaliciousPlan.length; i++) {
      const slot = Math.min(spec.totalEvents - 1, i * stride + ((i * 3) % Math.max(1, stride - 1)));
      // Ensure unique slot
      let cursor = slot;
      while (maliciousSlots.has(cursor)) {
        cursor = (cursor + 1) % spec.totalEvents;
      }
      maliciousSlots.set(cursor, waveMaliciousPlan[i]);
    }

    for (let i = 0; i < spec.totalEvents; i++) {
      globalIndex += 1;
      const timestamp = new Date(startMs + i * 37_000).toISOString();
      const planted = maliciousSlots.get(i);
      if (planted) {
        events.push(
          buildMaliciousEvent(rng, {
            eventNumber: globalIndex,
            accountNum: globalIndex,
            wave: spec.wave,
            ipPrefix: spec.ipPrefix,
            timestamp,
            campaignId: planted.campaignId,
            indexInWave: planted.indexInWave,
          }),
        );
      } else {
        events.push(
          buildBenignEvent(rng, {
            eventNumber: globalIndex,
            accountNum: globalIndex,
            wave: spec.wave,
            ipPrefix: spec.ipPrefix,
            timestamp,
          }),
        );
      }
    }
  }

  const summary = {
    totalEvents: events.length,
    totalMalicious: events.filter((e) => e.isMalicious).length,
    totalBenign: events.filter((e) => !e.isMalicious).length,
    byWave: WAVE_SPECS.map((w) => {
      const wEvents = events.filter((e) => e.wave === w.wave);
      return {
        wave: w.wave,
        label: w.label,
        total: wEvents.length,
        malicious: wEvents.filter((e) => e.isMalicious).length,
        benign: wEvents.filter((e) => !e.isMalicious).length,
        ipRange: `${w.ipPrefix}0/24 (RFC 5737 TEST-NET)`,
      };
    }),
    campaigns: Object.values(CAMPAIGNS).map((c) => ({
      id: c.id,
      name: c.name,
      severity: c.severity,
      totalEvents: c.waveCounts[1] + c.waveCounts[2] + c.waveCounts[3],
      waveCounts: c.waveCounts,
    })),
  };

  const result = { events, summary, campaigns: CAMPAIGNS, waves: WAVE_SPECS };
  if (seed === 20270117) {
    cachedDataset = result;
  }
  return result;
}
