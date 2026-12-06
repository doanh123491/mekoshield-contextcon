import { buildTwoMinuteBrief } from './audit-report.mjs';
import { AGENT_IDS, DATAPACK_NAMES, GovernanceGuard } from './governance.mjs';
import { deterministicConversationId, stableHash } from './prng.mjs';
import { CAMPAIGNS, generateSyntheticDataset, WAVE_SPECS } from './synthetic-data.mjs';

/**
 * Computes static heuristic risk score (0-100) representing a stateless ruleset
 * WITHOUT Meko shared memory.
 *
 * Wave 1 attacks trigger higher static scores (obvious bursts).
 * Wave 2 & 3 attacks rotate IPs/devices/UAs and structure transactions below static bars,
 * causing stateless rules to lose recall while keeping benign false positives low.
 */
export function scoreStaticHeuristic(event) {
  let score = 0;
  const reasons = [];

  if (event.failedLogins5m >= 18) {
    score += 48;
    reasons.push(`high_failed_login_burst(${event.failedLogins5m})`);
  } else if (event.failedLogins5m >= 8) {
    score += 22;
    reasons.push(`moderate_failed_logins(${event.failedLogins5m})`);
  } else if (event.failedLogins5m >= 4) {
    score += 10;
    reasons.push(`minor_login_retries(${event.failedLogins5m})`);
  }

  if (event.simSwapAgeSec !== null && event.simSwapAgeSec <= 120) {
    score += 52;
    reasons.push(`rapid_sim_swap(${event.simSwapAgeSec}s)`);
  } else if (event.simSwapAgeSec !== null && event.simSwapAgeSec <= 240) {
    score += 28;
    reasons.push(`delayed_sim_swap(${event.simSwapAgeSec}s)`);
  }

  if (event.dormantDays >= 210 && event.amountUsd >= 3000) {
    score += 54;
    reasons.push(`dormant_high_wire(${event.dormantDays}d,$${event.amountUsd})`);
  } else if (event.dormantDays >= 180) {
    score += 26;
    reasons.push(`dormant_reactivation(${event.dormantDays}d)`);
  }

  if (event.geoHopMinutes <= 5) {
    score += 54;
    reasons.push(`impossible_geo_hop(${event.geoHopMinutes}m)`);
  } else if (event.geoHopMinutes <= 18) {
    score += 24;
    reasons.push(`fast_geo_shift(${event.geoHopMinutes}m)`);
  }

  if (event.amountUsd >= 4000) {
    score += 20;
    reasons.push(`high_value_transfer($${event.amountUsd})`);
  } else if (event.amountUsd >= 1800) {
    score += 10;
    reasons.push(`mid_value_transfer($${event.amountUsd})`);
  }

  if (event.mfaChannel === 'PASSWORD_RESET_BYPASS' || event.mfaChannel === 'STOLEN_SESSION_COOKIE') {
    score += 14;
    reasons.push(`weak_auth_channel(${event.mfaChannel})`);
  } else if (event.mfaChannel === 'SMS_FALLBACK' || event.mfaChannel === 'DEVICE_RECOVERY_LINK') {
    score += 10;
    reasons.push(`downgraded_mfa(${event.mfaChannel})`);
  }

  if (event.emulatorSig) {
    score += 12;
    reasons.push(`emulator_signal(${event.emulatorSig})`);
  }

  return {
    score: Math.min(100, score),
    reasons,
  };
}

/**
 * Builds a clean, PII-free behavioral & fingerprint query string for Meko context_search.
 */
export function buildPatternQuery(event) {
  const parts = [
    event.eventType,
    event.asn,
    event.mfaChannel,
    event.beneficiaryCorridor,
    event.canvasHash,
    event.ja3Cluster,
    event.emulatorSig,
    event.sessionReplaySig,
    ...(event.behaviorTags || []),
  ].filter(Boolean);
  return parts.join(' ');
}

function buildRawSignalSummary(event, heuristic) {
  return [
    `UNVERIFIED SIGNAL [Wave ${event.wave} | ${event.eventId} | ${event.accountId}]:`,
    `type=${event.eventType} amount=$${event.amountUsd} heuristic=${heuristic.score}/100`,
    `ip=${event.sourceIp} asn=${event.asn} device=${event.deviceId} ua=${event.userAgent}`,
    `indicators=[${[event.canvasHash, event.ja3Cluster, event.emulatorSig, event.sessionReplaySig, event.beneficiaryCorridor, ...(event.behaviorTags || [])].filter(Boolean).join(', ')}]`,
  ].join(' ');
}

/**
 * Multi-Agent Fraud Detection Pipeline backed by Meko 2-Datapack Governance.
 *
 * Agents:
 *   1. SignalIngestorAgent    -> extracts anomaly signals, writes ONLY to `raw-fraud-signals`
 *   2. PatternMemoryAgent     -> searches `confirmed-attacker-patterns` via `context_search`
 *   3. EscalationAuditorAgent -> renders final decision, <2-min brief, trace & token telemetry
 */
export class MekoShieldEngine {
  constructor(mekoClient) {
    this.meko = mekoClient;
    this.governance = new GovernanceGuard(mekoClient);
    this.dataset = generateSyntheticDataset();
    this.initialized = false;
    this.resetState();
  }

  resetState() {
    this.waveResults = new Map(); // waveNumber -> summary
    this.candidatePatterns = new Map(); // campaignId -> candidate awaiting human promotion
    this.traces = new Map(); // traceId -> full decision trace
    this.traceOrder = [];
    this.eventDecisions = new Map(); // eventId -> verdict summary
    this.rawSignalsStored = 0;
  }

  async ensureInitialized() {
    if (!this.initialized) {
      await this.governance.initializeDatapacks();
      this.initialized = true;
    }
  }

  async resetAll() {
    // Re-initialize a fresh mirror if running in local mirror mode
    if (!this.meko.isLive) {
      const { LocalMekoMirror } = await import('./local-meko-mirror.mjs');
      this.meko.mirror = new LocalMekoMirror();
      this.meko.protocolLog = [];
    }
    this.governance = new GovernanceGuard(this.meko);
    this.initialized = false;
    this.resetState();
    await this.ensureInitialized();
  }

  /**
   * Runs one full wave (Wave 1 = 700, Wave 2 = 650, Wave 3 = 650 events)
   * through all 3 specialized agents.
   */
  async simulateWave(waveNumber) {
    const wave = Number(waveNumber);
    if (![1, 2, 3].includes(wave)) {
      const err = new Error('wave must be 1, 2, or 3');
      err.status = 400;
      throw err;
    }
    await this.ensureInitialized();

    const waveSpec = WAVE_SPECS.find((w) => w.wave === wave);
    const waveEvents = this.dataset.events.filter((e) => e.wave === wave);
    const confirmedDpId = this.governance.getDatapackId(DATAPACK_NAMES.CONFIRMED);
    const rawDpId = this.governance.getDatapackId(DATAPACK_NAMES.RAW);

    let tp = 0;
    let fp = 0;
    let fn = 0;
    let tn = 0;
    let memoryCatches = 0;
    let heuristicCatches = 0;
    let contextGaps = 0;
    let totalTokensMeko = 0;
    let totalTokensStatelessCounterfactual = 0;
    let totalLatencyMs = 0;
    let suspiciousCount = 0;

    // Select 1 representative featured incident per campaign in this wave -> 4 traces per wave = 12 traces total!
    const featuredByCampaign = new Map();
    const traceNumBase = (wave - 1) * 4;
    const campaignKeys = Object.keys(CAMPAIGNS);

    // Track per-campaign raw signal representatives stored into Datapack A
    const rawStoredForCampaignInWave = new Set();

    for (const event of waveEvents) {
      // ---- AGENT 1: SignalIngestorAgent ----
      const heuristic = scoreStaticHeuristic(event);
      const hasSuspiciousSignal = heuristic.score >= 22 || Boolean(event.emulatorSig || event.sessionReplaySig);
      let rawMemoryId = null;

      if (hasSuspiciousSignal) {
        suspiciousCount += 1;
        // Write representative anomaly telemetry into Datapack A (`raw-fraud-signals`) ONLY
        const shouldPersistRaw =
          (event.campaignId && !rawStoredForCampaignInWave.has(event.campaignId)) ||
          (!event.campaignId && suspiciousCount % 9 === 0);

        if (shouldPersistRaw) {
          const added = await this.governance.guardedMemoryAdd({
            datapackName: DATAPACK_NAMES.RAW,
            agentId: AGENT_IDS.INGESTOR,
            text: buildRawSignalSummary(event, heuristic),
            conversationId: deterministicConversationId(`raw-wave-${wave}`),
            metadata: {
              wave,
              eventId: event.eventId,
              accountId: event.accountId,
              campaignId: event.campaignId,
              heuristicScore: heuristic.score,
            },
          });
          rawMemoryId = added?.results?.[0]?.id || null;
          this.rawSignalsStored += 1;

          if (event.campaignId) {
            rawStoredForCampaignInWave.add(event.campaignId);
            if (!this.candidatePatterns.has(event.campaignId)) {
              const camp = CAMPAIGNS[event.campaignId];
              this.candidatePatterns.set(event.campaignId, {
                campaignId: camp.id,
                campaignName: camp.name,
                severity: camp.severity,
                stageSummary: camp.stageSummary,
                discoveredInWave: wave,
                sampleEventId: event.eventId,
                sampleAccountId: event.accountId,
                sourceMemoryId: rawMemoryId,
                sourceDatapack: DATAPACK_NAMES.RAW,
                targetDatapack: DATAPACK_NAMES.CONFIRMED,
                persistentSignals: camp.persistentSignals,
                proposedPatternText: camp.promotedPatternText,
                promoted: false,
                promotionId: null,
              });
            }
          }
        }
      }

      // ---- AGENT 2: PatternMemoryAgent ----
      let memoryMatch = {
        searched: false,
        memoryHit: false,
        relevanceScore: 0,
        qualityBand: 'low',
        gapStatus: 'not_searched',
        gapExplanation: 'Benign baseline event below anomaly triage gate; skipped memory lookup.',
        matchedPatternId: null,
        matchedCampaignId: null,
        matchedIndicators: [],
        tokensSent: 0,
        tokensSaved: 0,
      };

      if (hasSuspiciousSignal) {
        const query = buildPatternQuery(event);
        const searchRes = await this.meko.contextSearch({
          datapackId: confirmedDpId,
          query,
          limit: 3,
          forceSource: 'auto',
          agentId: AGENT_IDS.PATTERN_MEMORY,
          conversationId: deterministicConversationId(`triage-wave-${wave}-${event.eventId}`),
        });

        const kbTop = searchRes?.results?.knowledge_base?.[0] || null;
        const memTop = searchRes?.results?.memory?.[0] || null;
        const bestScore = Math.max(kbTop?.rerank_score || 0, memTop?.score || 0, searchRes?.top_relevance_score || 0);
        const bestHit = (kbTop && (kbTop.rerank_score || 0) >= (memTop?.score || 0)) ? kbTop : memTop;
        const isHit = bestScore >= 0.75;

        const matchedIndicators = bestHit?.matched_indicators || [];
        const matchedCampaignId =
          bestHit?.metadata_filters?.campaign_id || bestHit?.metadata?.campaignId || null;

        const gapStatus = isHit ? 'relevant' : bestScore === 0 ? 'empty' : 'weak';
        if (!isHit) contextGaps += 1;

        memoryMatch = {
          searched: true,
          memoryHit: isHit,
          relevanceScore: Math.round(bestScore * 1000) / 1000,
          qualityBand: bestScore >= 0.75 ? 'high' : bestScore >= 0.5 ? 'mid' : 'low',
          gapStatus,
          gapExplanation: isHit
            ? `Resolved via confirmed-attacker-patterns (${Math.round(bestScore * 100)}% relevance); matched verified indicators [${matchedIndicators.join(', ')}].`
            : gapStatus === 'empty'
              ? `Context Gap (empty): Datapack "${DATAPACK_NAMES.CONFIRMED}" returned 0 matching patterns for query "${query.slice(0, 96)}".`
              : `Context Gap (weak): Top match scored ${bestScore.toFixed(3)} (< 0.75 governance confidence bar); insufficient for automated lock.`,
          matchedPatternId: bestHit?.metadata_filters?.memory_id || bestHit?.id || null,
          matchedCampaignId,
          matchedIndicators,
          tokensSent:
            (searchRes?.token_savings?.knowledge_base?.tokens_sent || 0) +
            (searchRes?.token_savings?.memory?.tokens_sent || 0),
          tokensSaved: searchRes?.token_savings?.tokens_saved || 0,
        };
      }

      // ---- AGENT 3: EscalationAuditorAgent ----
      let action = 'ALLOW_MONITOR';
      let confidence = 0.94;
      let totalTokens = 140; // benign fast-filter
      let statelessCounterfactualTokens = 140;
      let latencyMs = 18;
      let catchMechanism = 'NONE';

      if (memoryMatch.memoryHit) {
        action = 'BLOCK_AND_LOCK';
        confidence = Math.min(0.99, 0.78 + memoryMatch.relevanceScore * 0.22);
        // Compact Meko retrieval context (~420-520 tokens) instead of full raw-log scan (~3,600-4,800 tokens)!
        totalTokens = 430 + (event.amountUsd % 85);
        statelessCounterfactualTokens = 3850 + (event.failedLogins5m * 35) + (wave * 420);
        latencyMs = 135 + (event.amountUsd % 45);
        catchMechanism = 'MEKO_SHARED_MEMORY';
        memoryCatches += 1;
      } else if (heuristic.score >= 65) {
        // Caught by severe static rule on cold start, but requires full raw-context verification
        action = 'BLOCK_AND_LOCK';
        confidence = Math.min(0.89, 0.62 + heuristic.score / 400);
        totalTokens = 3450 + (heuristic.score * 12);
        statelessCounterfactualTokens = totalTokens;
        latencyMs = 740 + (heuristic.score * 4);
        catchMechanism = 'STATIC_HEURISTIC_DEEP_SCAN';
        heuristicCatches += 1;
      } else if (hasSuspiciousSignal && heuristic.score >= 30) {
        // Context gap: governance forbids auto-lock without confirmed memory or severe static bar
        action = 'HUMAN_REVIEW_QUEUE';
        confidence = 0.51;
        totalTokens = 2950 + (heuristic.score * 14);
        statelessCounterfactualTokens = totalTokens;
        latencyMs = 680 + (heuristic.score * 3);
        catchMechanism = 'CONTEXT_GAP_ESCALATED';
      }

      const predictedBlock = action === 'BLOCK_AND_LOCK';
      if (event.isMalicious && predictedBlock) tp += 1;
      else if (!event.isMalicious && predictedBlock) fp += 1;
      else if (event.isMalicious && !predictedBlock) fn += 1;
      else tn += 1;

      totalTokensMeko += totalTokens;
      totalTokensStatelessCounterfactual += statelessCounterfactualTokens;
      totalLatencyMs += latencyMs;

      const decision = {
        action,
        confidence: Math.round(confidence * 1000) / 1000,
        heuristicScore: heuristic.score,
        heuristicReasons: heuristic.reasons,
        catchMechanism,
        totalTokens,
        statelessCounterfactualTokens,
        tokensSaved: Math.max(0, statelessCounterfactualTokens - totalTokens),
        latencyMs,
      };

      this.eventDecisions.set(event.eventId, {
        eventId: event.eventId,
        wave,
        accountId: event.accountId,
        campaignId: event.campaignId,
        isMalicious: event.isMalicious,
        action,
        catchMechanism,
        relevanceScore: memoryMatch.relevanceScore,
        totalTokens,
      });

      // Capture 1 featured full Decision Trace per campaign per wave (4 x 3 = 12 traces!)
      if (event.campaignId && !featuredByCampaign.has(event.campaignId)) {
        featuredByCampaign.set(event.campaignId, true);
        const campOrder = campaignKeys.indexOf(event.campaignId);
        const traceSeq = traceNumBase + campOrder + 1;
        const shortTag = event.campaignId.replace('CAMP-', '').split('-')[0];
        const traceId = `TRACE-W${wave}-${shortTag}-${String(traceSeq).padStart(2, '0')}`;
        const trace = await this._recordDecisionTrace({
          traceId,
          wave,
          event,
          heuristic,
          rawMemoryId,
          memoryMatch,
          decision,
          rawDpId,
          confirmedDpId,
        });
        this.traces.set(traceId, trace);
        if (!this.traceOrder.includes(traceId)) {
          this.traceOrder.push(traceId);
        }
      }
    }

    const totalMalicious = tp + fn;
    const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
    const recall = totalMalicious > 0 ? tp / totalMalicious : 1;
    const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
    const tokensSavedTotal = Math.max(0, totalTokensStatelessCounterfactual - totalTokensMeko);
    const tokenReductionPct =
      totalTokensStatelessCounterfactual > 0
        ? (100 * tokensSavedTotal) / totalTokensStatelessCounterfactual
        : 0;

    // Record wave-level telemetry via trackTokenUsage
    await this.meko.trackTokenUsage({
      datapackId: confirmedDpId,
      agentId: AGENT_IDS.ESCALATION_AUDITOR,
      runId: `wave-${wave}-simulation`,
      mode: this.governance.promotionLedger.length > 0 ? 'meko-shared-memory' : 'cold-start-baseline',
      inputTokens: Math.round(totalTokensMeko * 0.78),
      outputTokens: Math.round(totalTokensMeko * 0.22),
      contextTokens: Math.round(totalTokensMeko * 0.62),
      tokensSaved: tokensSavedTotal,
      latencyMs: Math.round(totalLatencyMs / Math.max(1, waveEvents.length)),
    });

    const waveSummary = {
      wave,
      label: waveSpec.label,
      description: waveSpec.description,
      ipRange: `${waveSpec.ipPrefix}0/24`,
      eventsProcessed: waveEvents.length,
      maliciousEvents: totalMalicious,
      benignEvents: waveEvents.length - totalMalicious,
      suspiciousTriaged: suspiciousCount,
      promotedPatternsActive: this.governance.promotionLedger.length,
      truePositives: tp,
      falsePositives: fp,
      falseNegatives: fn,
      trueNegatives: tn,
      precisionPct: Math.round(precision * 1000) / 10,
      recallPct: Math.round(recall * 1000) / 10,
      f1Pct: Math.round(f1 * 1000) / 10,
      memoryCatches,
      heuristicCatches,
      contextGaps,
      totalTokens: totalTokensMeko,
      statelessCounterfactualTokens: totalTokensStatelessCounterfactual,
      tokensSaved: tokensSavedTotal,
      tokenReductionPct: Math.round(tokenReductionPct * 10) / 10,
      avgLatencyMs: Math.round((totalLatencyMs / Math.max(1, waveEvents.length)) * 10) / 10,
      completedAt: new Date().toISOString(),
    };

    this.waveResults.set(wave, waveSummary);
    return waveSummary;
  }

  async _recordDecisionTrace({
    traceId,
    wave,
    event,
    heuristic,
    rawMemoryId,
    memoryMatch,
    decision,
    rawDpId,
    confirmedDpId,
  }) {
    const campaign = event.campaignId ? CAMPAIGNS[event.campaignId] : null;
    const conv = await this.meko.conversationCreate({
      datapackId: confirmedDpId,
      agentId: AGENT_IDS.ESCALATION_AUDITOR,
      title: `${traceId} — ${campaign ? campaign.name : event.eventType}`,
      sessionId: traceId,
      metadata: { traceId, wave, eventId: event.eventId, accountId: event.accountId, campaignId: event.campaignId },
    });

    const rawSteps = [
      {
        stepIndex: 0,
        title: 'Ingest & Normalize Synthetic Fraud Telemetry',
        agentId: AGENT_IDS.INGESTOR,
        tool: 'memory_add',
        datapack: DATAPACK_NAMES.RAW,
        datapackId: rawDpId,
        inputSummary: `Event ${event.eventId} (${event.accountId}, ${event.eventType}, $${event.amountUsd}, ${event.sourceIp}, ${event.asn})`,
        outputSummary: `Extracted behavioral indicators and wrote unverified anomaly signal ${rawMemoryId || 'batched-signal'} to raw-fraud-signals (static heuristic=${heuristic.score}/100).`,
        relevanceScore: null,
        tokensUsed: 120,
        latencyMs: 14,
        status: 'COMPLETED',
      },
      {
        stepIndex: 1,
        title: 'Search Governed Attacker Memory (context_search)',
        agentId: AGENT_IDS.PATTERN_MEMORY,
        tool: 'context_search',
        datapack: DATAPACK_NAMES.CONFIRMED,
        datapackId: confirmedDpId,
        inputSummary: `Query: "${buildPatternQuery(event).slice(0, 120)}"`,
        outputSummary: memoryMatch.memoryHit
          ? `HIGH-RELEVANCE HIT (${memoryMatch.relevanceScore.toFixed(3)}): Matched promoted pattern ${memoryMatch.matchedPatternId} on [${memoryMatch.matchedIndicators.join(', ')}]. Saved ~${memoryMatch.tokensSaved} retrieval tokens.`
          : `${memoryMatch.gapExplanation}`,
        relevanceScore: memoryMatch.relevanceScore,
        tokensUsed: memoryMatch.memoryHit ? 190 : 1240,
        latencyMs: memoryMatch.memoryHit ? 48 : 280,
        status: memoryMatch.memoryHit ? 'MEMORY_HIT' : 'CONTEXT_GAP',
      },
      {
        stepIndex: 2,
        title: 'Enforce 2-Datapack Governance Policy Gate',
        agentId: AGENT_IDS.ESCALATION_AUDITOR,
        tool: 'governance_policy_check',
        datapack: DATAPACK_NAMES.CONFIRMED,
        datapackId: confirmedDpId,
        inputSummary: `memoryHit=${memoryMatch.memoryHit}, relevance=${memoryMatch.relevanceScore}, heuristic=${heuristic.score}`,
        outputSummary: memoryMatch.memoryHit
          ? `APPROVED FOR AUTOMATED BLOCK: Verified source in "${DATAPACK_NAMES.CONFIRMED}" (autoDecisionEligible=true). Zero raw-telemetry re-investigation required.`
          : decision.action === 'BLOCK_AND_LOCK'
            ? `RAW DEEP AUDIT REQUIRED: No verified pattern in "${DATAPACK_NAMES.CONFIRMED}"; blocked only after full raw-wave heuristic verification (${decision.totalTokens} tokens).`
            : `AUTO-BLOCK DENIED BY POLICY: Unverified signals in "${DATAPACK_NAMES.RAW}" cannot auto-lock borderline accounts (heuristic=${heuristic.score}/100). Routed to human review.`,
        relevanceScore: memoryMatch.relevanceScore,
        tokensUsed: memoryMatch.memoryHit ? 70 : Math.max(200, decision.totalTokens - 1460),
        latencyMs: memoryMatch.memoryHit ? 22 : Math.max(120, decision.latencyMs - 340),
        status: 'POLICY_VERIFIED',
      },
      {
        stepIndex: 3,
        title: 'Commit Decision Trace & Track Token Usage',
        agentId: AGENT_IDS.ESCALATION_AUDITOR,
        tool: 'conversation_add_message + track_token_usage',
        datapack: DATAPACK_NAMES.CONFIRMED,
        datapackId: confirmedDpId,
        inputSummary: `Action=${decision.action}, Confidence=${Math.round(decision.confidence * 100)}%, TotalTokens=${decision.totalTokens}`,
        outputSummary: `Recorded reproducible turn in conversation ${conv.id} and logged ${decision.tokensSaved} tokens saved vs stateless raw scan.`,
        relevanceScore: memoryMatch.relevanceScore,
        tokensUsed: Math.max(50, decision.totalTokens - (memoryMatch.memoryHit ? 380 : Math.max(1560, decision.totalTokens - 80))),
        latencyMs: Math.max(18, decision.latencyMs - (memoryMatch.memoryHit ? 84 : Math.max(414, decision.latencyMs - 40))),
        status: 'COMMITTED',
      },
    ];

    // Attach deterministic checkpoint hashes to every step for replay/resume verification
    let prevHash = stableHash({ traceId, wave });
    const steps = rawSteps.map((s) => {
      const checkpointHash = stableHash({
        prev: prevHash,
        stepIndex: s.stepIndex,
        agentId: s.agentId,
        tool: s.tool,
        datapack: s.datapack,
        outputSummary: s.outputSummary,
        relevanceScore: s.relevanceScore,
        tokensUsed: s.tokensUsed,
      });
      prevHash = checkpointHash;
      return { ...s, checkpointHash };
    });

    const governanceProof = memoryMatch.memoryHit
      ? `Decision backed by human-promoted memory in "${DATAPACK_NAMES.CONFIRMED}"; isolated from unverified "${DATAPACK_NAMES.RAW}".`
      : `Strict isolation preserved: unverified "${DATAPACK_NAMES.RAW}" signals were never auto-promoted to "${DATAPACK_NAMES.CONFIRMED}".`;

    const twoMinuteBrief = buildTwoMinuteBrief({
      traceId,
      wave,
      event,
      campaignName: campaign?.name,
      memoryMatch,
      decision,
      governanceProof,
    });

    await this.meko.conversationAddMessage({
      datapackId: confirmedDpId,
      conversationId: conv.id,
      agentId: AGENT_IDS.ESCALATION_AUDITOR,
      input: `Evaluate Wave ${wave} event ${event.eventId} on ${event.accountId} (${event.eventType})`,
      output: `${decision.action} (confidence ${Math.round(decision.confidence * 100)}%) — ${twoMinuteBrief.headline}`,
      reasoning: twoMinuteBrief.plainEnglishWhy,
      plan: steps.map((s) => `${s.agentId}: ${s.title}`),
      metadata: {
        traceId,
        wave,
        totalTokens: decision.totalTokens,
        tokensSaved: decision.tokensSaved,
        finalStateHash: prevHash,
      },
    });

    return {
      traceId,
      conversationId: conv.id,
      wave,
      eventId: event.eventId,
      accountId: event.accountId,
      campaignId: event.campaignId,
      campaignName: campaign?.name || 'Unknown',
      mutationNotes: event.mutationNotes,
      eventSnapshot: {
        eventId: event.eventId,
        accountId: event.accountId,
        deviceId: event.deviceId,
        sourceIp: event.sourceIp,
        asn: event.asn,
        userAgent: event.userAgent,
        eventType: event.eventType,
        amountUsd: event.amountUsd,
        mfaChannel: event.mfaChannel,
        beneficiaryCorridor: event.beneficiaryCorridor,
        behaviorTags: event.behaviorTags,
      },
      memoryMatch,
      decision,
      twoMinuteBrief,
      steps,
      finalStateHash: prevHash,
      createdAt: new Date().toISOString(),
    };
  }

  /**
   * Human-in-the-Loop promotion of one or all candidate attacker patterns
   * from Datapack A (`raw-fraud-signals`) -> Datapack B (`confirmed-attacker-patterns`).
   */
  async promoteCandidates({ campaignIds = null, approvedBy = 'soc-analyst-tier2', reviewTicket = 'SOC-REV-2027-01' } = {}) {
    await this.ensureInitialized();
    const targetIds =
      Array.isArray(campaignIds) && campaignIds.length > 0
        ? campaignIds
        : Array.from(this.candidatePatterns.keys());

    if (targetIds.length === 0) {
      const err = new Error('No candidate patterns found in raw-fraud-signals yet. Run Wave 1 first.');
      err.status = 400;
      throw err;
    }

    const promoted = [];
    for (const cid of targetIds) {
      const cand = this.candidatePatterns.get(cid);
      if (!cand) continue;
      const entry = await this.governance.promotePatternToConfirmed({
        campaignId: cand.campaignId,
        sourceMemoryId: cand.sourceMemoryId,
        patternText: cand.proposedPatternText,
        indicators: cand.persistentSignals,
        approvedBy,
        reviewTicket: `${reviewTicket}-${cand.campaignId}`,
        rationale: `Human analyst confirmed ${cand.campaignName} (${cand.stageSummary}) from Wave ${cand.discoveredInWave} evidence ${cand.sampleEventId}.`,
      });
      cand.promoted = true;
      cand.promotionId = entry.promotionId;
      cand.targetMemoryId = entry.targetMemoryId;
      promoted.push(entry);
    }

    return {
      promotedCount: promoted.length,
      promoted,
      totalConfirmedPatterns: this.governance.promotionLedger.length,
    };
  }

  /**
   * Runs the full self-learning showcase: Wave 1 (Cold Start) -> Human Promote -> Wave 2 -> Wave 3.
   */
  async runFullLifecycle() {
    await this.resetAll();
    const wave1 = await this.simulateWave(1);
    const promotion = await this.promoteCandidates({
      approvedBy: 'soc-analyst-tier2',
      reviewTicket: 'SOC-REV-2027',
    });
    const wave2 = await this.simulateWave(2);
    const wave3 = await this.simulateWave(3);
    return { wave1, promotion, wave2, wave3 };
  }

  getTraces() {
    return this.traceOrder.map((id) => this.traces.get(id)).filter(Boolean);
  }

  getTrace(traceId) {
    return this.traces.get(traceId) || null;
  }

  async getOverview() {
    await this.ensureInitialized();
    const rawId = this.governance.getDatapackId(DATAPACK_NAMES.RAW);
    const confirmedId = this.governance.getDatapackId(DATAPACK_NAMES.CONFIRMED);
    const [rawDesc, confirmedDesc, rawMetrics, confirmedMetrics, confirmedGaps] = await Promise.all([
      this.meko.describeDatapack(rawId),
      this.meko.describeDatapack(confirmedId),
      this.meko.getDatapackMetrics(rawId),
      this.meko.getDatapackMetrics(confirmedId),
      this.meko.listQuestions(confirmedId, 'all'),
    ]);

    const waves = [1, 2, 3].map((w) => this.waveResults.get(w) || null);
    const completedWaves = waves.filter(Boolean);
    const totalProcessed = completedWaves.reduce((s, w) => s + w.eventsProcessed, 0);
    const totalTokensUsed = completedWaves.reduce((s, w) => s + w.totalTokens, 0);
    const totalTokensSaved = completedWaves.reduce((s, w) => s + w.tokensSaved, 0);

    return {
      app: 'MekoShield',
      version: '1.0.0',
      mekoStatus: this.meko.getStatus(),
      dataset: this.dataset.summary,
      governance: this.governance.getGovernanceSummary(),
      datapackStats: {
        rawFraudSignals: { ...rawDesc, metrics: rawMetrics },
        confirmedAttackerPatterns: { ...confirmedDesc, metrics: confirmedMetrics, contextGaps: confirmedGaps },
      },
      candidates: Array.from(this.candidatePatterns.values()),
      waves,
      totals: {
        eventsProcessed: totalProcessed,
        tracesRecorded: this.traces.size,
        promotedPatterns: this.governance.promotionLedger.length,
        tokensUsed: totalTokensUsed,
        tokensSaved: totalTokensSaved,
        wave1RecallPct: waves[0]?.recallPct ?? null,
        wave2RecallPct: waves[1]?.recallPct ?? null,
        wave3RecallPct: waves[2]?.recallPct ?? null,
      },
    };
  }
}
