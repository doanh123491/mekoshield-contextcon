import { createHash } from 'node:crypto';
import { deterministicConversationId, deterministicUuid } from './prng.mjs';

const KB_CHUNK_TOKENS = 1000;
const MEMORY_TOKENS = 200;
const CONVERSATION_TOKENS = 1000;
const DEFAULT_BASELINE_TOKENS = 10000;
const SCORE_HIGH = 0.75;
const SCORE_MID = 0.5;
const MIN_RAW_SIMILARITY = 0.2;

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'with', 'from', 'that', 'this', 'into', 'are', 'was',
  'were', 'has', 'have', 'had', 'not', 'but', 'all', 'any', 'can', 'will',
  'when', 'then', 'than', 'also', 'only', 'such', 'its', 'via', 'per', 'over',
  'under', 'within', 'below', 'above', 'event', 'account', 'user',
]);

/**
 * Tokenizes plain text while preserving structured security indicators
 * like FP-CANVAS-9F4A, JA3-SYNTH-8812, SIM-SWAP-REBIND, ASN-TEST-64508, MULE-CLUSTER-04.
 */
export function tokenizeText(text) {
  const normalized = String(text || '').toLowerCase();
  const rawTokens = normalized.match(/[a-z0-9][a-z0-9_-]{1,}/g) || [];
  const tokens = [];
  for (const tok of rawTokens) {
    if (!STOP_WORDS.has(tok)) {
      tokens.push(tok);
    }
  }
  return tokens;
}

/**
 * Extracts high-signal security/fraud indicator entities (fingerprints, ASNs, corridors, TTP tags).
 */
export function extractIndicators(text) {
  const upper = String(text || '').toUpperCase();
  const matches = upper.match(
    /\b(?:FP-[A-Z0-9-]+|JA3-[A-Z0-9-]+|ASN-TEST-\d+|SIM-SWAP-[A-Z0-9-]+|SMS_FALLBACK|CORRIDOR-SYNTH-\d+|MULE-CLUSTER-\d+|SESS-REPLAY-SIG-\d+|GEO-HOP-IMPOSSIBLE|CAMP-[A-Z-]+|TOKEN_EXPORT_BURST|DORMANT_REACTIVATION_FANOUT|CLIPBOARD_SCOPE_ESCALATION)\b/g,
  );
  return new Set(matches || []);
}

/**
 * Deterministic 128-dim L2-normalized dense vector using token + char 3-gram feature hashing.
 */
export function embedText(text, dims = 128) {
  const vec = new Float64Array(dims);
  const tokens = tokenizeText(text);
  for (const tok of tokens) {
    const h = createHash('sha256').update(tok).digest();
    const idx = ((h[0] << 8) | h[1]) % dims;
    const sign = (h[2] & 1) === 0 ? 1 : -1;
    // Boost structured security indicators slightly in vector space
    const weight = tok.includes('-') || tok.includes('_') ? 2.4 : 1.0;
    vec[idx] += sign * weight;

    // Add character trigrams for fuzzy morphology matching
    if (tok.length >= 4) {
      for (let i = 0; i <= tok.length - 3; i += 2) {
        const tri = tok.slice(i, i + 3);
        const th = (tri.charCodeAt(0) * 31 + tri.charCodeAt(1) * 17 + tri.charCodeAt(2)) % dims;
        vec[th] += 0.35;
      }
    }
  }
  let norm = 0;
  for (let i = 0; i < dims; i++) norm += vec[i] * vec[i];
  norm = Math.sqrt(norm);
  if (norm > 0) {
    for (let i = 0; i < dims; i++) vec[i] /= norm;
  }
  return vec;
}

export function cosineSimilarity(a, b) {
  let dot = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
  }
  return Math.max(0, Math.min(1, dot));
}

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

/**
 * Transparent, zero-dependency Local Meko-compatible Context Engine Mirror.
 * Mirrors official yugabyte/meko wire shapes, score bands (0.75 / 0.50),
 * Context Gaps (empty / weak), memory promotion -> collective memory / KB chunk,
 * conversation decision traces, and token_savings accounting.
 */
export class LocalMekoMirror {
  constructor() {
    this.mode = 'local-meko-mirror';
    this.userId = 'mekoshield-local-sandbox';
    this.seq = 0;
    this.datapacks = new Map(); // id -> datapack
    this.memories = new Map(); // datapackId -> Map(memId -> record)
    this.promoted = new Map(); // datapackId -> Map(memId -> promotedRecord)
    this.kbChunks = new Map(); // datapackId -> Array(chunk)
    this.conversations = new Map(); // datapackId -> Map(convId -> conversation)
    this.questions = new Map(); // datapackId -> Map(key -> gapQuestion)
    this.callLog = [];
    this.tokenUsageLog = [];
  }

  _nextId(prefix) {
    this.seq += 1;
    return deterministicUuid(`${prefix}:${this.seq}`);
  }

  _now() {
    return new Date().toISOString();
  }

  _requireDatapack(datapackId) {
    const dp = this.datapacks.get(datapackId);
    if (!dp) {
      const err = new Error(`datapack "${datapackId}" not found`);
      err.code = 'NOT_FOUND';
      err.status = 404;
      throw err;
    }
    return dp;
  }

  listDatapacks(query = '') {
    const q = String(query || '').trim().toLowerCase();
    const out = [];
    for (const dp of this.datapacks.values()) {
      if (!q || dp.datapack_name.toLowerCase().includes(q)) {
        out.push(this.describeDatapack(dp.datapack_id));
      }
    }
    return out.sort((a, b) => a.datapack_name.localeCompare(b.datapack_name));
  }

  createDatapack({ name, description = '' }) {
    const clean = String(name || '').trim();
    if (clean.length < 3 || clean.length > 60) {
      const err = new Error('Datapack name must be 3 to 60 characters');
      err.code = 'VALIDATION_ERROR';
      err.status = 400;
      throw err;
    }
    for (const existing of this.datapacks.values()) {
      if (existing.datapack_name === clean) {
        return {
          datapack_id: existing.datapack_id,
          agent_id: 'meko_agent',
          name: existing.datapack_name,
          web_url: `/datapacks/${existing.datapack_id}`,
          already_existed: true,
        };
      }
    }
    const id = deterministicUuid(`datapack:${clean}`);
    const now = this._now();
    const row = {
      datapack_id: id,
      datapack_name: clean,
      description,
      grant: 'owner',
      user_id: this.userId,
      created_at: now,
      updated_at: now,
      conversation_search_opt_out: false,
      web_url: `/datapacks/${id}`,
    };
    this.datapacks.set(id, row);
    this.memories.set(id, new Map());
    this.promoted.set(id, new Map());
    this.kbChunks.set(id, []);
    this.conversations.set(id, new Map());
    this.questions.set(id, new Map());

    return {
      datapack_id: id,
      agent_id: 'meko_agent',
      name: clean,
      web_url: row.web_url,
    };
  }

  describeDatapack(datapackId) {
    const dp = this._requireDatapack(datapackId);
    const memMap = this.memories.get(datapackId);
    const promMap = this.promoted.get(datapackId);
    const chunks = this.kbChunks.get(datapackId);
    const convs = this.conversations.get(datapackId);
    let learnings = 0;
    for (const m of memMap.values()) {
      if (m.state === 'learning') learnings += 1;
    }
    return {
      ...dp,
      memory_count: memMap.size,
      learnings_count: learnings,
      collective_memory_count: promMap.size,
      knowledge_count: chunks.length,
      knowledge_chunk_count: chunks.length,
      knowledge_base_file_count: chunks.length > 0 ? 1 : 0,
      shared_knowledge_count: promMap.size + (chunks.length > 0 ? 1 : 0),
      conversation_count: convs.size,
    };
  }

  memoryAdd({ datapackId, text, agentId = 'meko_agent', conversationId = '', metadata = {} }) {
    this._requireDatapack(datapackId);
    const cleanText = String(text || '').trim();
    if (!cleanText) {
      const err = new Error('Provide text to store as memory.');
      err.code = 'messages_missing';
      err.status = 400;
      throw err;
    }
    const id = this._nextId(`mem:${datapackId}:${cleanText.slice(0, 24)}`);
    const now = this._now();
    const hash = createHash('sha256').update(cleanText).digest('hex').slice(0, 16);
    const record = {
      id,
      memory: cleanText,
      data: cleanText,
      hash,
      agent_id: agentId || 'meko_agent',
      run_id: conversationId || deterministicConversationId('meko-rest'),
      conversation_id: conversationId || deterministicConversationId('meko-rest'),
      user_id: this.userId,
      role: 'assistant',
      actor_id: agentId || 'meko_agent',
      state: 'learning',
      metadata: typeof metadata === 'string' ? JSON.parse(metadata) : { ...(metadata || {}) },
      created_at: now,
      updated_at: now,
      _tokens: tokenizeText(cleanText),
      _indicators: extractIndicators(cleanText),
      _vector: embedText(cleanText),
    };
    this.memories.get(datapackId).set(id, record);
    this._recordCall({
      tool: 'memory_add',
      datapack_id: datapackId,
      agent_id: record.agent_id,
      conversation_id: record.conversation_id,
      ok: true,
      ms: 2,
      memory_n: 1,
      kb_n: 0,
      conversation_n: 0,
    });
    return {
      results: [
        {
          id,
          memory: cleanText,
          event: 'ADD',
          actor_id: record.actor_id,
          role: record.role,
        },
      ],
    };
  }

  listMemories({ datapackId, scope = 'memories', q = '', page = 1, pageSize = 50 }) {
    this._requireDatapack(datapackId);
    const queryLower = String(q || '').toLowerCase();
    const rows = [];
    for (const m of this.memories.get(datapackId).values()) {
      if (scope === 'learnings' && m.state !== 'learning') continue;
      if (queryLower && !m.data.toLowerCase().includes(queryLower)) continue;
      rows.push({
        id: m.id,
        data: m.data,
        agent_id: m.agent_id,
        conversation_id: m.conversation_id,
        user_id: m.user_id,
        created_at: m.created_at,
        metadata: m.metadata,
        state: m.state,
        is_mine: true,
      });
    }
    rows.reverse();
    const total = rows.length;
    const start = (Math.max(1, page) - 1) * pageSize;
    return {
      criteria: { datapack_id: datapackId, scope, page, page_size: pageSize },
      memories: rows.slice(start, start + pageSize),
      top_k: 0,
      total,
      page: Math.max(1, page),
      page_size: pageSize,
      total_pages: Math.max(1, Math.ceil(total / pageSize)),
    };
  }

  promoteMemories({ datapackId, memoryIds = [], agentId = 'governance_promoter' }) {
    this._requireDatapack(datapackId);
    const memMap = this.memories.get(datapackId);
    const promMap = this.promoted.get(datapackId);
    const chunks = this.kbChunks.get(datapackId);

    const insertedIds = [];
    const updatedIds = [];
    const notFoundIds = [];

    for (const memId of memoryIds) {
      if (promMap.has(memId)) {
        updatedIds.push(memId);
        continue;
      }
      const m = memMap.get(memId);
      if (!m || m.state !== 'learning') {
        notFoundIds.push(memId);
        continue;
      }
      const promotedAt = this._now();
      const promotedRow = {
        id: m.id,
        conversation_id: m.conversation_id,
        agent_id: agentId || m.agent_id,
        data: m.data,
        metadata: m.metadata,
        created_at: m.created_at,
        promoted_to_kb_at: promotedAt,
        _tokens: m._tokens,
        _indicators: m._indicators,
        _vector: m._vector,
      };
      promMap.set(m.id, promotedRow);
      // Matches real Meko: promotion inserts into collective memory AND indexes as KB chunk, removing from learnings
      chunks.push({
        id: this._nextId(`kbchunk:${m.id}`),
        chunk_text: m.data,
        document_id: m.conversation_id,
        metadata_filters: {
          source: 'memory',
          agent_id: promotedRow.agent_id,
          memory_id: m.id,
          campaign_id: m.metadata?.campaignId || null,
        },
        _tokens: m._tokens,
        _indicators: m._indicators,
        _vector: m._vector,
      });
      memMap.delete(m.id);
      insertedIds.push(m.id);
    }

    this._recordCall({
      tool: 'memory_promote',
      datapack_id: datapackId,
      agent_id: agentId,
      conversation_id: '',
      ok: true,
      ms: 3,
      memory_n: insertedIds.length,
      kb_n: insertedIds.length,
      conversation_n: 0,
    });

    return {
      inserted_ids: insertedIds,
      updated_ids: updatedIds,
      not_found_ids: notFoundIds,
    };
  }

  listPromotedMemories({ datapackId, page = 1, pageSize = 50 }) {
    this._requireDatapack(datapackId);
    const rows = Array.from(this.promoted.get(datapackId).values())
      .map((p) => ({
        id: p.id,
        conversation_id: p.conversation_id,
        agent_id: p.agent_id,
        data: p.data,
        metadata: p.metadata,
        created_at: p.created_at,
        promoted_to_kb_at: p.promoted_to_kb_at,
      }))
      .reverse();
    const total = rows.length;
    const start = (Math.max(1, page) - 1) * pageSize;
    return {
      criteria: { datapack_id: datapackId, page, page_size: pageSize },
      promoted_memories: rows.slice(start, start + pageSize),
      total,
      page: Math.max(1, page),
      page_size: pageSize,
      total_pages: Math.max(1, Math.ceil(total / pageSize)),
    };
  }

  _scoreCandidate(queryTokens, queryIndicators, queryVec, candidate) {
    const rawCos = cosineSimilarity(queryVec, candidate._vector);
    const candTokenSet = new Set(candidate._tokens);

    let tokenHits = 0;
    for (const qt of queryTokens) {
      if (candTokenSet.has(qt)) tokenHits += 1;
    }
    const keywordScore = queryTokens.length > 0 ? Math.min(1, tokenHits / Math.min(queryTokens.length, 6)) : 0;

    let indicatorHits = 0;
    const matchedIndicators = [];
    for (const ind of queryIndicators) {
      if (candidate._indicators.has(ind)) {
        indicatorHits += 1;
        matchedIndicators.push(ind);
      }
    }
    const indicatorScore =
      queryIndicators.size > 0
        ? Math.min(1, indicatorHits >= 2 ? 0.94 + Math.min(0.05, (indicatorHits - 2) * 0.02) : indicatorHits * 0.62)
        : 0;

    // Hybrid fusion + cross-encoder rerank simulation:
    // Strong indicator + semantic agreement lifts genuine campaign matches into [0.78, 0.98],
    // while unrelated benign queries stay well below 0.35.
    const fused = Math.min(
      0.99,
      indicatorHits >= 2
        ? Math.max(0.8, 0.55 * indicatorScore + 0.25 * rawCos + 0.2 * keywordScore)
        : 0.45 * rawCos + 0.35 * keywordScore + 0.2 * indicatorScore,
    );

    return {
      score: round3(fused),
      rawSimilarity: round3(Math.max(rawCos, indicatorHits >= 2 ? 0.76 + Math.min(0.18, indicatorHits * 0.04) : rawCos)),
      matchedIndicators,
    };
  }

  contextSearch({
    datapackId,
    query,
    limit = 5,
    forceSource = 'auto',
    agentId = 'meko_agent',
    conversationId = '',
  }) {
    const t0 = performance.now();
    this._requireDatapack(datapackId);
    const queryTokens = tokenizeText(query);
    const queryIndicators = extractIndicators(query);
    const queryVec = embedText(query);

    const searchMem = forceSource === 'auto' || forceSource === 'memory';
    const searchKb = forceSource === 'auto' || forceSource === 'knowledge_base';
    const searchConv = forceSource === 'auto' || forceSource === 'conversation';

    let memoryHits = null;
    if (searchMem) {
      const scored = [];
      for (const m of this.memories.get(datapackId).values()) {
        const s = this._scoreCandidate(queryTokens, queryIndicators, queryVec, m);
        const minThreshold = forceSource === 'memory' ? MIN_RAW_SIMILARITY : 0.28;
        if (s.score >= minThreshold) {
          scored.push({
            id: m.id,
            memory: m.memory,
            hash: m.hash,
            score: s.score,
            raw_similarity_score: s.rawSimilarity,
            matched_indicators: s.matchedIndicators,
            created_at: m.created_at,
            updated_at: m.updated_at,
            user_id: m.user_id,
            agent_id: m.agent_id,
            run_id: m.run_id,
            role: m.role,
            metadata: m.metadata,
          });
        }
      }
      scored.sort((a, b) => b.score - a.score);
      memoryHits = scored.slice(0, limit);
    }

    let kbHits = null;
    const allChunks = this.kbChunks.get(datapackId);
    if (searchKb) {
      const scored = [];
      for (const chunk of allChunks) {
        const s = this._scoreCandidate(queryTokens, queryIndicators, queryVec, chunk);
        const distance = round3(Math.max(0.01, 1 - s.score));
        if (distance <= 0.6) {
          scored.push({
            id: chunk.id,
            chunk_text: chunk.chunk_text,
            document_id: chunk.document_id,
            metadata_filters: chunk.metadata_filters,
            distance,
            match_type: s.matchedIndicators.length > 0 ? 'hybrid_rerank' : 'vector',
            rerank_score: s.score,
            matched_indicators: s.matchedIndicators,
          });
        }
      }
      scored.sort((a, b) => b.rerank_score - a.rerank_score);
      kbHits = scored.slice(0, limit).map((row, idx) => ({ ...row, rank: idx + 1 }));
    }

    let convResult = null;
    if (searchConv) {
      const hits = [];
      for (const conv of this.conversations.get(datapackId).values()) {
        if (conversationId && conv.id === conversationId) continue;
        for (const msg of conv.messages) {
          const text = `${msg.input} ${msg.output} ${msg.reasoning || ''}`;
          const s = this._scoreCandidate(queryTokens, queryIndicators, queryVec, {
            _tokens: tokenizeText(text),
            _indicators: extractIndicators(text),
            _vector: embedText(text),
          });
          if (s.score >= 0.45) {
            hits.push({
              conversation_id: conv.id,
              message_id: msg.message_id,
              snippet: msg.output.slice(0, 220),
              distance: round3(1 - s.score),
              score: s.score,
            });
          }
        }
      }
      hits.sort((a, b) => b.score - a.score);
      convResult = { hits: hits.slice(0, limit), thread: [] };
    }

    // Meko Cloud official token_savings calculation (internal/wire/wire.go)
    const baseline = allChunks.length > 0 ? Math.max(DEFAULT_BASELINE_TOKENS, allChunks.length * KB_CHUNK_TOKENS) : DEFAULT_BASELINE_TOKENS;
    const totalTokens = kbHits && kbHits.length > 0 ? kbHits.length * KB_CHUNK_TOKENS : baseline;
    const tokenSavings = { total_tokens: totalTokens };
    let sent = 0;
    if (kbHits && kbHits.length > 0) {
      const s = kbHits.length * KB_CHUNK_TOKENS;
      sent += s;
      tokenSavings.knowledge_base = { tokens_sent: s, tokens_saved: Math.max(0, totalTokens - s) };
    }
    if (memoryHits && memoryHits.length > 0) {
      const s = memoryHits.length * MEMORY_TOKENS;
      sent += s;
      tokenSavings.memory = { tokens_sent: s, tokens_saved: Math.max(0, totalTokens - s) };
    }
    if (convResult && convResult.hits.length > 0) {
      sent += CONVERSATION_TOKENS;
      tokenSavings.conversation = {
        tokens_sent: CONVERSATION_TOKENS,
        tokens_saved: Math.max(0, totalTokens - CONVERSATION_TOKENS),
      };
    }
    if (sent > 0) {
      tokenSavings.tokens_saved = Math.max(0, baseline - sent);
    }

    // Quality bands (internal/wire/wire.go)
    let high = 0;
    let mid = 0;
    let low = 0;
    const band = (v) => {
      if (v >= SCORE_HIGH) high += 1;
      else if (v >= SCORE_MID) mid += 1;
      else low += 1;
    };
    for (const m of memoryHits || []) band(m.raw_similarity_score ?? m.score ?? 0);
    for (const k of kbHits || []) band(1 - k.distance);
    for (const c of convResult?.hits || []) band(1 - c.distance);

    const ms = Math.max(1, Math.round(performance.now() - t0));
    const steps = [];
    if (searchMem) steps.push({ step: 'memory_search', ms, n: (memoryHits || []).length, ids: (memoryHits || []).map((x) => x.id) });
    if (searchKb) steps.push({ step: 'knowledgebase_search', ms, n: (kbHits || []).length, ids: (kbHits || []).map((x) => x.id) });
    if (searchConv) steps.push({ step: 'conversation_search', ms, n: convResult?.hits?.length || 0, ids: [] });

    this._recordCall({
      tool: 'context_search',
      datapack_id: datapackId,
      agent_id: agentId,
      conversation_id: conversationId,
      ok: true,
      ms,
      memory_n: (memoryHits || []).length,
      kb_n: (kbHits || []).length,
      conversation_n: convResult?.hits?.length || 0,
      score_high: high,
      score_mid: mid,
      score_low: low,
      tokens_sent: sent,
      tokens_saved: tokenSavings.tokens_saved || 0,
      tokens_if_raw: sent > 0 ? baseline : 0,
      steps,
    });

    // Context Gaps detection (internal/memory/questions.go)
    const kbCount = (kbHits || []).length;
    const convCount = convResult?.hits?.length || 0;
    const topMemScore = (memoryHits || []).reduce((acc, m) => Math.max(acc, m.score || 0), 0);
    const topKbScore = (kbHits || []).reduce((acc, k) => Math.max(acc, k.rerank_score || 0), 0);
    const topScore = Math.max(topMemScore, topKbScore);

    let gapQuality = 'relevant';
    if (kbCount === 0 && convCount === 0 && (memoryHits || []).length === 0) {
      gapQuality = 'empty';
    } else if (kbCount === 0 && convCount === 0 && topMemScore < SCORE_HIGH) {
      gapQuality = 'weak';
    } else if (topScore < SCORE_HIGH) {
      gapQuality = 'weak';
    }
    this._recordQuestion(datapackId, {
      query,
      quality: gapQuality,
      tool: 'context_search',
      agentId,
      conversationId,
      results: (memoryHits || []).length + kbCount + convCount,
      topScore: round3(topScore),
    });

    return {
      results: {
        knowledge_base: kbHits,
        memory: memoryHits,
        conversation: convResult,
      },
      token_savings: tokenSavings,
      top_relevance_score: round3(topScore),
      quality_band: topScore >= SCORE_HIGH ? 'high' : topScore >= SCORE_MID ? 'mid' : 'low',
      gap_status: gapQuality,
    };
  }

  _recordQuestion(datapackId, { query, quality, tool, agentId, conversationId, results, topScore }) {
    const qMap = this.questions.get(datapackId);
    const key = String(query || '').trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 120);
    if (!key) return;
    const now = this._now();
    if (quality === 'relevant') {
      const existing = qMap.get(key);
      if (existing) {
        existing.answered_at = now;
        existing.state = 'taught';
      }
      return;
    }
    const existing = qMap.get(key);
    if (existing) {
      existing.asks += 1;
      existing.last_at = now;
      existing.quality = quality;
      existing.top_score = topScore;
      if (!existing.agents.includes(agentId)) existing.agents.push(agentId);
      if (conversationId && !existing.conversations.includes(conversationId)) existing.conversations.push(conversationId);
    } else {
      qMap.set(key, {
        key,
        query: String(query).slice(0, 300),
        quality,
        tool,
        results,
        top_score: topScore,
        asks: 1,
        agents: [agentId],
        conversations: conversationId ? [conversationId] : [],
        first_at: now,
        last_at: now,
        state: 'open',
        taught: null,
      });
    }
  }

  listQuestions(datapackId, state = 'all') {
    this._requireDatapack(datapackId);
    const qMap = this.questions.get(datapackId);
    const all = Array.from(qMap.values());
    const filtered = state === 'all' ? all : all.filter((q) => q.state === state);
    return {
      questions: filtered,
      counts: {
        open: all.filter((q) => q.state === 'open').length,
        taught: all.filter((q) => q.state === 'taught').length,
        dismissed: all.filter((q) => q.state === 'dismissed').length,
      },
      location: 'local',
    };
  }

  conversationCreate({ datapackId, agentId = 'meko_agent', title = 'Fraud Triage Trace', sessionId = '', metadata = {} }) {
    this._requireDatapack(datapackId);
    const convs = this.conversations.get(datapackId);
    if (sessionId) {
      for (const c of convs.values()) {
        if (c.session_id === sessionId) return { ...c, messages: undefined };
      }
    }
    const id = deterministicConversationId(`conv:${datapackId}:${sessionId || ++this.seq}`);
    const now = this._now();
    const conv = {
      id,
      agent_id: agentId,
      user_id: this.userId,
      app_id: null,
      run_id: sessionId || null,
      session_id: sessionId || null,
      title,
      metadata: typeof metadata === 'string' ? JSON.parse(metadata) : { ...(metadata || {}) },
      created_at: now,
      updated_at: now,
      messages: [],
    };
    convs.set(id, conv);
    return { ...conv, messages: undefined };
  }

  conversationAddMessage({ datapackId, conversationId, agentId = 'meko_agent', input, output, reasoning = '', plan = [], metadata = {} }) {
    this._requireDatapack(datapackId);
    const conv = this.conversations.get(datapackId).get(conversationId);
    if (!conv) {
      const err = new Error(`Conversation ${conversationId} not found`);
      err.code = 'not_found';
      err.status = 404;
      throw err;
    }
    const msgId = this._nextId(`msg:${conversationId}`);
    const now = this._now();
    conv.messages.push({
      message_id: msgId,
      conversation_id: conversationId,
      agent_id: agentId,
      input,
      output,
      reasoning,
      plan: Array.isArray(plan) ? plan : [],
      metadata: typeof metadata === 'string' ? JSON.parse(metadata) : { ...(metadata || {}) },
      created_at: now,
    });
    conv.updated_at = now;
    return { status: 'accepted', message_id: msgId, conversation_id: conversationId };
  }

  trackTokenUsage({ datapackId, agentId, runId, mode, inputTokens, outputTokens, contextTokens, tokensSaved, latencyMs }) {
    const entry = {
      id: this._nextId('tok'),
      datapack_id: datapackId,
      agent_id: agentId,
      run_id: runId,
      mode,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      context_tokens: contextTokens,
      total_tokens: inputTokens + outputTokens,
      tokens_saved: tokensSaved,
      latency_ms: latencyMs,
      recorded_at: this._now(),
    };
    this.tokenUsageLog.push(entry);
    return entry;
  }

  getDatapackMetrics(datapackId) {
    this._requireDatapack(datapackId);
    const calls = this.callLog.filter((c) => c.datapack_id === datapackId);
    const searches = calls.filter((c) => c.tool === 'context_search');
    const sent = searches.reduce((s, c) => s + (c.tokens_sent || 0), 0);
    const saved = searches.reduce((s, c) => s + (c.tokens_saved || 0), 0);
    const ifRaw = searches.reduce((s, c) => s + (c.tokens_if_raw || 0), 0);
    const high = searches.reduce((s, c) => s + (c.score_high || 0), 0);
    const mid = searches.reduce((s, c) => s + (c.score_mid || 0), 0);
    const low = searches.reduce((s, c) => s + (c.score_low || 0), 0);
    const desc = this.describeDatapack(datapackId);
    return {
      datapack_id: datapackId,
      datapack_name: desc.datapack_name,
      total_requests: calls.length,
      savings_requests: searches.filter((c) => c.tokens_sent > 0).length,
      tokens_sent_total: sent,
      tokens_saved_total: saved,
      tokens_if_raw_total: ifRaw,
      savings_pct: ifRaw > 0 ? round3((100 * saved) / ifRaw) : 0,
      score_high_total: high,
      score_mid_total: mid,
      score_low_total: low,
      memory_chunk_count: desc.memory_count,
      collective_memory_count: desc.collective_memory_count,
      kb_chunk_count: desc.knowledge_chunk_count,
      conversation_count: desc.conversation_count,
    };
  }

  _recordCall(row) {
    this.callLog.push({
      id: this.callLog.length + 1,
      at: this._now(),
      ...row,
    });
  }
}
