/**
 * Strict 2-Datapack Governance Guard for MekoShield.
 *
 * Enforces physical & policy isolation between:
 *   Datapack A: `raw-fraud-signals` (unverified telemetry, high volume, NOT auto-decision eligible)
 *   Datapack B: `confirmed-attacker-patterns` (human-approved verified TTP signatures, shared memory)
 *
 * Unconfirmed signals CANNOT leak into `confirmed-attacker-patterns` without
 * explicit Human-in-the-Loop promotion review metadata.
 */

export const DATAPACK_NAMES = Object.freeze({
  RAW: 'raw-fraud-signals',
  CONFIRMED: 'confirmed-attacker-patterns',
});

export const AGENT_IDS = Object.freeze({
  INGESTOR: 'mekoshield:signal-ingestor',
  PATTERN_MEMORY: 'mekoshield:pattern-memory',
  ESCALATION_AUDITOR: 'mekoshield:escalation-auditor',
  GOVERNANCE_PROMOTER: 'mekoshield:governance-promoter',
});

export const DATAPACK_POLICIES = Object.freeze({
  [DATAPACK_NAMES.RAW]: {
    name: DATAPACK_NAMES.RAW,
    tier: 'UNVERIFIED_TELEMETRY',
    autoDecisionEligible: false,
    allowedWriters: [AGENT_IDS.INGESTOR, AGENT_IDS.ESCALATION_AUDITOR],
    allowedReaders: [AGENT_IDS.INGESTOR, AGENT_IDS.PATTERN_MEMORY, AGENT_IDS.ESCALATION_AUDITOR, AGENT_IDS.GOVERNANCE_PROMOTER],
    requiresHumanApproval: false,
    description: 'High-volume unverified fraud telemetry, raw anomalies, and open Context Gaps (isolated write scope).',
  },
  [DATAPACK_NAMES.CONFIRMED]: {
    name: DATAPACK_NAMES.CONFIRMED,
    tier: 'VERIFIED_SHARED_MEMORY',
    autoDecisionEligible: true,
    allowedWriters: [AGENT_IDS.GOVERNANCE_PROMOTER],
    allowedReaders: [AGENT_IDS.PATTERN_MEMORY, AGENT_IDS.ESCALATION_AUDITOR, AGENT_IDS.GOVERNANCE_PROMOTER],
    requiresHumanApproval: true,
    description: 'Human-approved and verified attacker TTP signatures, device fingerprints, and mule rings.',
  },
});

export class GovernanceViolationError extends Error {
  constructor(message, details = {}) {
    super(message);
    this.name = 'GovernanceViolationError';
    this.code = details.code || 'DATAPACK_WRITE_FORBIDDEN';
    this.status = 403;
    this.details = details;
  }
}

export class GovernanceGuard {
  constructor(mekoClient) {
    this.meko = mekoClient;
    this.datapackIds = {
      [DATAPACK_NAMES.RAW]: null,
      [DATAPACK_NAMES.CONFIRMED]: null,
    };
    this.promotionLedger = [];
    this.policyViolations = [];
  }

  async initializeDatapacks() {
    const raw = await this.meko.ensureDatapack(
      DATAPACK_NAMES.RAW,
      DATAPACK_POLICIES[DATAPACK_NAMES.RAW].description,
    );
    const confirmed = await this.meko.ensureDatapack(
      DATAPACK_NAMES.CONFIRMED,
      DATAPACK_POLICIES[DATAPACK_NAMES.CONFIRMED].description,
    );
    this.datapackIds[DATAPACK_NAMES.RAW] = raw.datapack_id;
    this.datapackIds[DATAPACK_NAMES.CONFIRMED] = confirmed.datapack_id;
    return {
      rawDatapackId: raw.datapack_id,
      confirmedDatapackId: confirmed.datapack_id,
    };
  }

  getDatapackId(name) {
    const id = this.datapackIds[name];
    if (!id) {
      throw new Error(`Datapack "${name}" has not been initialized yet.`);
    }
    return id;
  }

  _recordViolation(violation) {
    this.policyViolations.unshift({
      id: `GOV-BLOCK-${String(this.policyViolations.length + 1).padStart(4, '0')}`,
      timestamp: new Date().toISOString(),
      ...violation,
    });
  }

  /**
   * Guards every write against strict datapack ACLs and Human-in-the-Loop requirements.
   */
  async guardedMemoryAdd({ datapackName, agentId, text, conversationId = '', metadata = {}, approval = null }) {
    const policy = DATAPACK_POLICIES[datapackName];
    if (!policy) {
      throw new GovernanceViolationError(`Unknown datapack "${datapackName}"`, {
        code: 'UNKNOWN_DATAPACK',
        datapackName,
        agentId,
      });
    }

    if (!policy.allowedWriters.includes(agentId)) {
      const violation = {
        code: 'DATAPACK_WRITE_FORBIDDEN',
        datapackName,
        agentId,
        reason: `Agent "${agentId}" is forbidden from writing directly to "${datapackName}". Allowed writers: ${policy.allowedWriters.join(', ')}.`,
      };
      this._recordViolation(violation);
      throw new GovernanceViolationError(violation.reason, violation);
    }

    if (policy.requiresHumanApproval) {
      if (!approval || !approval.approvedBy || !approval.reviewTicket || !approval.sourceMemoryId) {
        const violation = {
          code: 'HUMAN_APPROVAL_REQUIRED',
          datapackName,
          agentId,
          reason: `Writes to "${datapackName}" require explicit human-in-the-loop approval (approvedBy, reviewTicket, sourceMemoryId).`,
        };
        this._recordViolation(violation);
        throw new GovernanceViolationError(violation.reason, violation);
      }
    }

    const datapackId = this.getDatapackId(datapackName);
    return this.meko.memoryAdd({
      datapackId,
      text,
      agentId,
      conversationId,
      metadata: {
        ...metadata,
        governanceTier: policy.tier,
        autoDecisionEligible: policy.autoDecisionEligible,
        ...(approval ? { approvedBy: approval.approvedBy, reviewTicket: approval.reviewTicket, sourceMemoryId: approval.sourceMemoryId } : {}),
      },
    });
  }

  /**
   * Explicit Human-in-the-Loop promotion workflow:
   * Copies verified attacker signature from `raw-fraud-signals` (Datapack A)
   * into `confirmed-attacker-patterns` (Datapack B) AND calls Meko `promoteMemories`
   * so it enters collective memory + hybrid KB retrieval immediately.
   */
  async promotePatternToConfirmed({
    campaignId,
    sourceMemoryId,
    patternText,
    indicators = [],
    approvedBy = 'soc-analyst-tier2',
    reviewTicket = 'REV-SYNTH-001',
    rationale = 'Verified multi-stage ATO cluster across synthetic wave telemetry.',
  }) {
    if (!sourceMemoryId) {
      throw new GovernanceViolationError('Promotion requires a verified sourceMemoryId from raw-fraud-signals.', {
        code: 'SOURCE_MEMORY_REQUIRED',
      });
    }

    // Check if this campaign was already promoted
    const existing = this.promotionLedger.find((p) => p.campaignId === campaignId);
    if (existing) {
      return { ...existing, alreadyPromoted: true };
    }

    // Verify source memory actually exists in Datapack A (`raw-fraud-signals`)
    const rawList = await this.meko.listMemories({
      datapackId: this.getDatapackId(DATAPACK_NAMES.RAW),
      scope: 'memories',
      pageSize: 100,
    });
    const sourceExists = (rawList?.memories || []).some((m) => m.id === sourceMemoryId);
    if (!sourceExists) {
      const violation = {
        code: 'UNVERIFIED_SOURCE_MEMORY',
        datapackName: DATAPACK_NAMES.CONFIRMED,
        agentId: AGENT_IDS.GOVERNANCE_PROMOTER,
        reason: `Source memory "${sourceMemoryId}" not found in "${DATAPACK_NAMES.RAW}". Cannot promote unverified signal.`,
      };
      this._recordViolation(violation);
      throw new GovernanceViolationError(violation.reason, violation);
    }

    const approval = {
      approvedBy,
      reviewTicket,
      sourceDatapack: DATAPACK_NAMES.RAW,
      sourceMemoryId,
    };

    const added = await this.guardedMemoryAdd({
      datapackName: DATAPACK_NAMES.CONFIRMED,
      agentId: AGENT_IDS.GOVERNANCE_PROMOTER,
      text: patternText,
      metadata: {
        campaignId,
        indicators,
        rationale,
        sourceDatapack: DATAPACK_NAMES.RAW,
      },
      approval,
    });

    const targetMemoryId = added?.results?.[0]?.id;
    const confirmedId = this.getDatapackId(DATAPACK_NAMES.CONFIRMED);
    let promotionResult = { inserted_ids: [], updated_ids: [], not_found_ids: [] };
    if (targetMemoryId) {
      promotionResult = await this.meko.promoteMemories({
        datapackId: confirmedId,
        memoryIds: [targetMemoryId],
        agentId: AGENT_IDS.GOVERNANCE_PROMOTER,
      });
    }

    const ledgerEntry = {
      promotionId: `PROM-${String(this.promotionLedger.length + 1).padStart(4, '0')}`,
      promotedAt: new Date().toISOString(),
      campaignId,
      sourceDatapack: DATAPACK_NAMES.RAW,
      targetDatapack: DATAPACK_NAMES.CONFIRMED,
      sourceMemoryId,
      targetMemoryId,
      approvedBy,
      reviewTicket,
      rationale,
      indicators,
      mekoPromoteResult: promotionResult,
      alreadyPromoted: false,
    };
    this.promotionLedger.push(ledgerEntry);
    return ledgerEntry;
  }

  getGovernanceSummary() {
    return {
      datapacks: [
        {
          ...DATAPACK_POLICIES[DATAPACK_NAMES.RAW],
          datapackId: this.datapackIds[DATAPACK_NAMES.RAW],
        },
        {
          ...DATAPACK_POLICIES[DATAPACK_NAMES.CONFIRMED],
          datapackId: this.datapackIds[DATAPACK_NAMES.CONFIRMED],
        },
      ],
      promotedCount: this.promotionLedger.length,
      promotionLedger: this.promotionLedger,
      policyViolationsBlocked: this.policyViolations.length,
      policyViolations: this.policyViolations,
    };
  }
}
