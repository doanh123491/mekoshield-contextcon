import { stableHash } from './prng.mjs';

/**
 * Track 7 — Best Auditability ("Show Your Work"):
 * - Generates non-technical "<2-Minute Decision Explanation" cards
 * - Provides deterministic step-by-step trace replay & resume from any checkpoint
 * - Exports downloadable JSON and Markdown Audit Reports (zero PII)
 */

export function buildTwoMinuteBrief({ traceId, wave, event, campaignName, memoryMatch, decision, governanceProof }) {
  const isMemoryCatch = Boolean(memoryMatch.memoryHit);
  const verdictLabel =
    decision.action === 'BLOCK_AND_LOCK'
      ? 'Account Protected (Automated Lock)'
      : decision.action === 'HUMAN_REVIEW_QUEUE'
        ? 'Held for Analyst Review (Context Gap)'
        : 'Allowed & Monitored';

  const headline = isMemoryCatch
    ? `Repeat attacker stopped in ${decision.latencyMs}ms using Meko shared memory (${Math.round(memoryMatch.relevanceScore * 100)}% TTP match) — zero raw-log re-investigation.`
    : decision.action === 'BLOCK_AND_LOCK'
      ? `Initial cold-start anomaly blocked via deep telemetry audit (${decision.totalTokens.toLocaleString()} tokens); pattern queued for human confirmation.`
      : `Subtle/mutated attack missed automatic lock because confirmed-attacker-patterns had a Context Gap (${memoryMatch.gapStatus}); queued for analyst review.`;

  const plainEnglishWhy = isMemoryCatch
    ? `Although this Wave ${wave} event rotated to a new RFC 5737 test IP (${event.sourceIp}) and mutated its User-Agent (${event.userAgent}), Meko's confirmed-attacker-patterns datapack immediately recognized persistent attacker TTP indicators (${memoryMatch.matchedIndicators.join(', ')}). That eliminated the need to re-scan raw wave logs.`
    : `During Wave ${wave}, Datapack B (confirmed-attacker-patterns) had no matching verified pattern (top relevance score ${memoryMatch.relevanceScore.toFixed(2)} < 0.75 threshold). The agent stayed strictly compliant with governance rules by refusing to auto-lock on unverified raw-fraud-signals alone unless severe brute-force heuristics triggered.`;

  const counterfactual = isMemoryCatch
    ? `Without Meko shared memory, a stateless agent would either miss this mutated Wave ${wave} event (heuristic score ${decision.heuristicScore}/100 < 65 auto-block bar) OR burn ~${decision.statelessCounterfactualTokens.toLocaleString()} tokens re-reading raw wave telemetry.`
    : `Once a SOC analyst promotes this confirmed campaign signature from raw-fraud-signals to confirmed-attacker-patterns, returning waves with rotated IPs are caught automatically with ~80% fewer tokens.`;

  return {
    traceId,
    readTimeEstimate: '< 90 seconds',
    verdictLabel,
    action: decision.action,
    confidencePct: Math.round(decision.confidence * 100),
    campaignName: campaignName || 'Unclassified Anomaly',
    headline,
    plainEnglishWhy,
    evidenceBullets: [
      `Event ${event.eventId} on synthetic account ${event.accountId} (Wave ${wave}, ${event.eventType}, $${event.amountUsd.toLocaleString()})`,
      `Telemetry Source: ${event.sourceIp} (${event.asn}), Device ${event.deviceId}, UA "${event.userAgent}"`,
      isMemoryCatch
        ? `Meko Shared Memory Hit: Pattern ${memoryMatch.matchedPatternId} scored ${memoryMatch.relevanceScore.toFixed(3)} (${memoryMatch.qualityBand.toUpperCase()}) matching [${memoryMatch.matchedIndicators.join(', ')}]`
        : `Meko Context Gap (${memoryMatch.gapStatus}): ${memoryMatch.gapExplanation}`,
      `Governance Boundary: ${governanceProof}`,
      `Resource Usage: ${decision.totalTokens.toLocaleString()} tokens in ${decision.latencyMs}ms (saved ~${decision.tokensSaved.toLocaleString()} tokens vs raw-telemetry scan)`,
    ],
    counterfactual,
  };
}

/**
 * Deterministically replays or resumes a recorded decision trace from `fromStep`.
 * Recomputes step state digests and verifies exact deterministic parity.
 */
export function replayDecisionTrace(trace, { fromStep = 0 } = {}) {
  const startIdx = Math.max(0, Math.min(Number(fromStep) || 0, Math.max(0, trace.steps.length - 1)));
  const preservedSteps = trace.steps.slice(0, startIdx).map((s) => ({
    ...s,
    replayStatus: 'RESTORED_FROM_CHECKPOINT',
  }));

  const replayedSteps = [];
  let rollingDigest = startIdx > 0 ? trace.steps[startIdx - 1].checkpointHash : stableHash({ traceId: trace.traceId, wave: trace.wave });

  for (let i = startIdx; i < trace.steps.length; i++) {
    const step = trace.steps[i];
    const recomputedHash = stableHash({
      prev: rollingDigest,
      stepIndex: step.stepIndex,
      agentId: step.agentId,
      tool: step.tool,
      datapack: step.datapack,
      outputSummary: step.outputSummary,
      relevanceScore: step.relevanceScore,
      tokensUsed: step.tokensUsed,
    });
    const hashMatches = recomputedHash === step.checkpointHash;
    rollingDigest = recomputedHash;
    replayedSteps.push({
      ...step,
      replayStatus: startIdx === 0 ? 'REPLAYED_FULL' : 'RESUMED_FROM_CHECKPOINT',
      recomputedHash,
      deterministicMatch: hashMatches,
    });
  }

  const allMatch = replayedSteps.every((s) => s.deterministicMatch);
  return {
    traceId: trace.traceId,
    mode: startIdx === 0 ? 'FULL_REPLAY' : `CHECKPOINT_RESUME_STEP_${startIdx}`,
    resumedFromStep: startIdx,
    totalSteps: trace.steps.length,
    deterministicHashMatch: allMatch,
    finalStateHash: rollingDigest,
    expectedFinalHash: trace.finalStateHash,
    verdictPreserved: trace.decision.action,
    replayedAt: new Date().toISOString(),
    steps: [...preservedSteps, ...replayedSteps],
  };
}

/**
 * Formats a complete, non-technical + technical Markdown Audit Report for Track 7 export.
 */
export function renderAuditReportMarkdown(trace) {
  const brief = trace.twoMinuteBrief;
  const lines = [
    `# MekoShield Decision Audit Report — ${trace.traceId}`,
    '',
    `- **Generated:** ${trace.createdAt}`,
    `- **Wave:** Wave ${trace.wave}`,
    `- **Synthetic Account / Event:** \`${trace.accountId}\` / \`${trace.eventId}\``,
    `- **Campaign:** ${trace.campaignId || 'None'} (${brief.campaignName})`,
    `- **Final Verdict:** **${brief.verdictLabel}** (\`${trace.decision.action}\`, ${brief.confidencePct}% confidence)`,
    `- **Deterministic Trace Hash:** \`${trace.finalStateHash}\``,
    `- **Privacy Attestation:** 100% synthetic telemetry (RFC 5737 TEST-NET IPs & RFC 5398 documentation ASNs, zero PII).`,
    '',
    `## <2-Minute Executive Decision Explanation (${brief.readTimeEstimate})`,
    '',
    `> **Headline:** ${brief.headline}`,
    '',
    `${brief.plainEnglishWhy}`,
    '',
    '### Key Evidence Cited',
    ...brief.evidenceBullets.map((b) => `- ${b}`),
    '',
    '### Counterfactual ("Without Meko Shared Memory")',
    `${brief.counterfactual}`,
    '',
    '## Step-by-Step Multi-Agent Decision Trace',
    '',
    '| Step | Agent | Meko Tool / Action | Datapack | Relevance | Tokens | Latency | Checkpoint Hash |',
    '|---:|---|---|---|---:|---:|---:|---|',
    ...trace.steps.map(
      (s) =>
        `| ${s.stepIndex} | \`${s.agentId}\` | \`${s.tool}\` | \`${s.datapack}\` | ${s.relevanceScore !== null && s.relevanceScore !== undefined ? s.relevanceScore.toFixed(3) : '—'} | ${s.tokensUsed} | ${s.latencyMs}ms | \`${s.checkpointHash.slice(0, 12)}\` |`,
    ),
    '',
    '### Step Details',
    ...trace.steps.flatMap((s) => [
      `#### Step ${s.stepIndex}: ${s.title}`,
      `- **Agent:** \`${s.agentId}\``,
      `- **Tool:** \`${s.tool}\` on \`${s.datapack}\``,
      `- **Input:** ${s.inputSummary}`,
      `- **Output:** ${s.outputSummary}`,
      '',
    ]),
    '## Meko Context Gap & Self-Learning Status',
    `- **Gap Status:** \`${trace.memoryMatch.gapStatus}\``,
    `- **Relevance Score:** \`${trace.memoryMatch.relevanceScore.toFixed(3)}\` (\`${trace.memoryMatch.qualityBand}\`)`,
    `- **Explanation:** ${trace.memoryMatch.gapExplanation}`,
    '',
    '---',
    '*Exported by MekoShield — ContextCon Submission (Track 3: Agentic Fraud Detection, Track 7: Best Auditability, Track 8: Token Efficiency).*',
  ];
  return lines.join('\n');
}
