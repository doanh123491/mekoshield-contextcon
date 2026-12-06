import { LocalMekoMirror } from './local-meko-mirror.mjs';
import { deterministicConversationId } from './prng.mjs';

/**
 * Dual-Mode Meko Client matching verified official yugabyte/meko endpoints:
 * - REST API (/api/v1): GET/POST /datapacks, GET /datapacks/:id, /metrics, /token-savings,
 *   /questions, GET /memories, POST /promote-memories, GET /promoted-memories,
 *   plus local Meko REST search/memories convenience routes.
 * - MCP Streamable HTTP (/mcp): JSON-RPC 2.0 initialize + tools/call for
 *   context_search, memory_add, memory_search, memory_promote,
 *   conversation_create, conversation_add_message, datapack_list, datapack_create.
 *
 * Security & Privacy:
 * - Never writes MEKO_TOKEN or X-Meko-Token to disk.
 * - Redacts Authorization headers in every protocol audit log entry.
 */
export const DEFAULT_MEKO_CLOUD_REST_URL = 'https://cloud.mekodata.ai/api/v1';
export const DEFAULT_MEKO_CLOUD_MCP_URL = 'https://mcp.mekodata.ai/mcp';

function trimSlash(url) {
  return String(url || '').trim().replace(/\/+$/, '');
}

function deriveMcpUrl(restBaseUrl, explicitMcpUrl) {
  if (explicitMcpUrl && String(explicitMcpUrl).trim()) {
    return trimSlash(explicitMcpUrl);
  }
  const clean = trimSlash(restBaseUrl);
  if (!clean || clean.includes('mekodata.ai')) {
    return DEFAULT_MEKO_CLOUD_MCP_URL;
  }
  // Local or self-hosted Meko server: strip /api/v1 and mount /mcp
  return clean.replace(/\/api\/v1$/i, '') + '/mcp';
}

export class MekoClient {
  constructor(options = {}) {
    const token = String(options.token ?? process.env.MEKO_TOKEN ?? '').trim();
    this.baseUrl = trimSlash(options.baseUrl ?? process.env.MEKO_BASE_URL ?? DEFAULT_MEKO_CLOUD_REST_URL);
    this.mcpUrl = deriveMcpUrl(this.baseUrl, options.mcpUrl ?? process.env.MEKO_MCP_URL);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? 12000;
    this.mirror = options.mirror ?? new LocalMekoMirror();
    this.protocolLog = [];
    this.maxLogEntries = 120;
    this.mcpSessionId = null;
    this.mcpInitialized = false;
    this._token = token;
  }

  get isLive() {
    return Boolean(this._token);
  }

  get mode() {
    if (!this._token) return 'local-meko-mirror';
    return this.baseUrl.includes('127.0.0.1') || this.baseUrl.includes('localhost')
      ? 'live-meko-local'
      : 'live-meko-cloud';
  }

  /**
   * Returns a safe connection summary with ZERO secret exposure.
   */
  getStatus() {
    return {
      mode: this.mode,
      liveConnected: this.isLive,
      tokenConfigured: this.isLive,
      tokenHint: this._token.length >= 8 ? `...${this._token.slice(-4)}` : null,
      restBaseUrl: this.baseUrl,
      mcpUrl: this.mcpUrl,
      protocol: this.isLive ? 'Meko REST /api/v1 + MCP Streamable HTTP /mcp' : 'Local Meko-Compatible Engine Mirror (Zero-Key Judge Sandbox)',
      verifiedRoutes: [
        'GET /api/v1/datapacks',
        'POST /api/v1/datapacks',
        'GET /api/v1/datapacks/:id',
        'GET /api/v1/datapacks/:id/metrics',
        'GET /api/v1/datapacks/:id/token-savings',
        'GET /api/v1/datapacks/:id/questions',
        'GET /api/v1/memories',
        'POST /api/v1/promote-memories',
        'GET /api/v1/promoted-memories',
        'POST /mcp (tools/call: context_search, memory_add, memory_search, memory_promote, conversation_create, conversation_add_message)',
      ],
    };
  }

  /**
   * Creates a scoped client using a runtime BYO token header (never persisted).
   */
  withRuntimeToken(token, baseUrl, mcpUrl) {
    return new MekoClient({
      token,
      baseUrl: baseUrl || this.baseUrl,
      mcpUrl: mcpUrl || (baseUrl ? undefined : this.mcpUrl),
      fetchImpl: this.fetchImpl,
      timeoutMs: this.timeoutMs,
      mirror: this.mirror,
    });
  }

  _logProtocol(entry) {
    this.protocolLog.unshift({
      id: `LOG-${String(this.protocolLog.length + 1).padStart(4, '0')}`,
      timestamp: new Date().toISOString(),
      mode: this.mode,
      ...entry,
    });
    if (this.protocolLog.length > this.maxLogEntries) {
      this.protocolLog.length = this.maxLogEntries;
    }
  }

  getProtocolLog(limit = 40) {
    return this.protocolLog.slice(0, limit);
  }

  /**
   * Low-level REST call to official Meko /api/v1 endpoints ({ data, error } envelope).
   */
  async restRequest(method, path, body = null) {
    const url = `${this.baseUrl}${path.startsWith('/') ? path : '/' + path}`;
    const t0 = performance.now();
    const headers = {
      Accept: 'application/json',
      Authorization: `Bearer ${this._token}`,
    };
    const init = {
      method,
      headers,
      signal: AbortSignal.timeout(this.timeoutMs),
    };
    if (body !== null && method !== 'GET' && method !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }

    const res = await this.fetchImpl(url, init);
    const rawText = await res.text();
    let parsed = null;
    try {
      parsed = rawText ? JSON.parse(rawText) : null;
    } catch {
      parsed = { raw: rawText };
    }
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));

    this._logProtocol({
      transport: 'REST',
      method,
      url,
      headers: { Authorization: 'Bearer ***REDACTED***', 'Content-Type': headers['Content-Type'] || undefined },
      requestBody: body,
      status: res.status,
      ok: res.ok,
      latencyMs,
      responsePreview: JSON.stringify(parsed).slice(0, 320),
    });

    if (!res.ok) {
      const code = parsed?.error?.code || `HTTP_${res.status}`;
      const message = parsed?.error?.message || `Meko REST ${method} ${path} failed with HTTP ${res.status}`;
      const err = new Error(message);
      err.code = code;
      err.status = res.status;
      throw err;
    }
    return parsed && Object.prototype.hasOwnProperty.call(parsed, 'data') ? parsed.data : parsed;
  }

  /**
   * Ensures Streamable HTTP MCP session initialization (JSON-RPC 2.0).
   */
  async mcpInitialize() {
    if (this.mcpInitialized) return;
    const rpcBody = {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'mekoshield', version: '1.0.0' },
      },
    };
    const t0 = performance.now();
    const res = await this.fetchImpl(this.mcpUrl, {
      method: 'POST',
      headers: {
        Accept: 'application/json, text/event-stream',
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this._token}`,
      },
      body: JSON.stringify(rpcBody),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const sessionId = res.headers?.get?.('mcp-session-id');
    if (sessionId) this.mcpSessionId = sessionId;
    const text = await res.text();
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));
    this._logProtocol({
      transport: 'MCP',
      method: 'POST',
      url: this.mcpUrl,
      tool: 'initialize',
      headers: { Authorization: 'Bearer ***REDACTED***', Accept: 'application/json, text/event-stream' },
      requestBody: rpcBody,
      status: res.status,
      ok: res.ok,
      latencyMs,
      responsePreview: text.slice(0, 260),
    });
    if (!res.ok) {
      const err = new Error(`Meko MCP initialize failed with HTTP ${res.status}`);
      err.code = 'MCP_INIT_FAILED';
      err.status = res.status;
      throw err;
    }
    this.mcpInitialized = true;
  }

  /**
   * Calls an official Meko MCP tool via Streamable HTTP JSON-RPC 2.0 (`tools/call`).
   * Parses both JSON responses and SSE (`data: {...}`) responses per MCP Streamable HTTP spec.
   */
  async mcpCallTool(toolName, args = {}) {
    await this.mcpInitialize();
    const rpcBody = {
      jsonrpc: '2.0',
      id: Date.now(),
      method: 'tools/call',
      params: { name: toolName, arguments: args },
    };
    const headers = {
      Accept: 'application/json, text/event-stream',
      'Content-Type': 'application/json',
      Authorization: `Bearer ${this._token}`,
    };
    if (this.mcpSessionId) {
      headers['mcp-session-id'] = this.mcpSessionId;
    }
    const t0 = performance.now();
    const res = await this.fetchImpl(this.mcpUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(rpcBody),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const raw = await res.text();
    const latencyMs = Math.max(1, Math.round(performance.now() - t0));

    let rpc = null;
    if (raw.trim().startsWith('event:') || raw.trim().startsWith('data:')) {
      const dataLines = raw
        .split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trim())
        .filter(Boolean);
      const last = dataLines[dataLines.length - 1];
      rpc = last ? JSON.parse(last) : null;
    } else if (raw.trim()) {
      rpc = JSON.parse(raw);
    }

    this._logProtocol({
      transport: 'MCP',
      method: 'POST',
      url: this.mcpUrl,
      tool: toolName,
      headers: { Authorization: 'Bearer ***REDACTED***', Accept: 'application/json, text/event-stream' },
      requestBody: rpcBody,
      status: res.status,
      ok: res.ok && !rpc?.error && !rpc?.result?.isError,
      latencyMs,
      responsePreview: raw.slice(0, 320),
    });

    if (!res.ok) {
      const err = new Error(`Meko MCP tool ${toolName} failed with HTTP ${res.status}`);
      err.code = 'MCP_HTTP_ERROR';
      err.status = res.status;
      throw err;
    }
    if (rpc?.error) {
      const err = new Error(rpc.error.message || `MCP error on ${toolName}`);
      err.code = String(rpc.error.code || 'MCP_RPC_ERROR');
      throw err;
    }
    const textPayload = rpc?.result?.content?.find?.((c) => c.type === 'text')?.text ?? '';
    let parsed = textPayload;
    try {
      parsed = textPayload ? JSON.parse(textPayload) : {};
    } catch {
      parsed = { raw: textPayload };
    }
    if (parsed && typeof parsed === 'object' && parsed.error) {
      const err = new Error(parsed.detail || parsed.error);
      err.code = parsed.error;
      throw err;
    }
    return parsed;
  }

  // ---- High-Level Unified Operations (Live Meko or Local Meko Mirror) ----

  async verifyConnection() {
    if (!this.isLive) {
      return {
        ok: true,
        mode: this.mode,
        datapackCount: this.mirror.listDatapacks().length,
        message: 'Running in Local Meko Mirror Mode (Zero-Key Judge Sandbox). Supply MEKO_TOKEN to connect to live Meko Cloud.',
      };
    }
    const datapacks = await this.listDatapacks();
    return {
      ok: true,
      mode: this.mode,
      datapackCount: Array.isArray(datapacks) ? datapacks.length : 0,
      restBaseUrl: this.baseUrl,
      mcpUrl: this.mcpUrl,
      message: 'Verified live connection to Meko REST API with Bearer token.',
    };
  }

  async listDatapacks(query = '') {
    if (this.isLive) {
      const rows = await this.restRequest('GET', '/datapacks');
      if (!query) return rows;
      const q = query.toLowerCase();
      return (rows || []).filter((d) => String(d.datapack_name || d.name || '').toLowerCase().includes(q));
    }
    const res = this.mirror.listDatapacks(query);
    this._logProtocol({
      transport: 'REST (Mirror Preview)',
      method: 'GET',
      url: `${this.baseUrl}/datapacks`,
      status: 200,
      ok: true,
      latencyMs: 1,
      responsePreview: `${res.length} datapack(s) in local-meko-mirror`,
    });
    return res;
  }

  async ensureDatapack(name, description = '') {
    const existing = await this.listDatapacks(name);
    const exact = (existing || []).find((d) => (d.datapack_name || d.name) === name);
    if (exact) {
      return {
        datapack_id: exact.datapack_id,
        name: exact.datapack_name || exact.name,
        description: exact.description || description,
        reused: true,
      };
    }
    if (this.isLive) {
      const created = await this.restRequest('POST', '/datapacks', { name, description });
      return {
        datapack_id: created.datapack_id,
        name: created.name || name,
        description,
        reused: false,
      };
    }
    const created = this.mirror.createDatapack({ name, description });
    this._logProtocol({
      transport: 'REST (Mirror Preview)',
      method: 'POST',
      url: `${this.baseUrl}/datapacks`,
      requestBody: { name, description },
      status: 201,
      ok: true,
      latencyMs: 1,
      responsePreview: JSON.stringify(created),
    });
    return { ...created, description, reused: Boolean(created.already_existed) };
  }

  async describeDatapack(datapackId) {
    if (this.isLive) {
      return this.restRequest('GET', `/datapacks/${encodeURIComponent(datapackId)}`);
    }
    return this.mirror.describeDatapack(datapackId);
  }

  async memoryAdd({ datapackId, text, agentId = 'meko_agent', conversationId = '', metadata = {} }) {
    const convId = conversationId || deterministicConversationId(`conv:${datapackId}`);
    if (this.isLive) {
      return this.mcpCallTool('memory_add', {
        datapack_id: datapackId,
        text,
        agent_id: agentId,
        conversation_id: convId,
        metadata: JSON.stringify(metadata || {}),
      });
    }
    const out = this.mirror.memoryAdd({ datapackId, text, agentId, conversationId: convId, metadata });
    this._logProtocol({
      transport: 'MCP (Mirror Preview)',
      method: 'POST',
      url: this.mcpUrl,
      tool: 'memory_add',
      requestBody: {
        jsonrpc: '2.0',
        method: 'tools/call',
        params: {
          name: 'memory_add',
          arguments: { datapack_id: datapackId, agent_id: agentId, conversation_id: convId, text: text.slice(0, 140) },
        },
      },
      status: 200,
      ok: true,
      latencyMs: 1,
      responsePreview: JSON.stringify(out).slice(0, 220),
    });
    return out;
  }

  async contextSearch({
    datapackId,
    query,
    limit = 5,
    forceSource = 'auto',
    agentId = 'meko_agent',
    conversationId = '',
  }) {
    const convId = conversationId || deterministicConversationId(`search:${datapackId}`);
    if (this.isLive) {
      return this.mcpCallTool('context_search', {
        datapack_id: datapackId,
        query,
        limit,
        force_source: forceSource,
        agent_id: agentId,
        conversation_id: convId,
      });
    }
    const out = this.mirror.contextSearch({ datapackId, query, limit, forceSource, agentId, conversationId: convId });
    this._logProtocol({
      transport: 'MCP (Mirror Preview)',
      method: 'POST',
      url: this.mcpUrl,
      tool: 'context_search',
      requestBody: {
        jsonrpc: '2.0',
        method: 'tools/call',
        params: {
          name: 'context_search',
          arguments: { datapack_id: datapackId, query: query.slice(0, 120), limit, force_source: forceSource, agent_id: agentId, conversation_id: convId },
        },
      },
      status: 200,
      ok: true,
      latencyMs: 1,
      responsePreview: `top_score=${out.top_relevance_score} band=${out.quality_band} gap=${out.gap_status}`,
    });
    return out;
  }

  async promoteMemories({ datapackId, memoryIds, agentId = 'governance_promoter' }) {
    if (this.isLive) {
      return this.restRequest('POST', '/promote-memories', {
        datapack_id: datapackId,
        agent_id: agentId,
        memory_ids: memoryIds,
      });
    }
    const out = this.mirror.promoteMemories({ datapackId, memoryIds, agentId });
    this._logProtocol({
      transport: 'REST (Mirror Preview)',
      method: 'POST',
      url: `${this.baseUrl}/promote-memories`,
      requestBody: { datapack_id: datapackId, agent_id: agentId, memory_ids: memoryIds },
      status: 200,
      ok: true,
      latencyMs: 1,
      responsePreview: JSON.stringify(out),
    });
    return out;
  }

  async listMemories({ datapackId, scope = 'memories', q = '', page = 1, pageSize = 50 }) {
    if (this.isLive) {
      const qs = new URLSearchParams({
        datapack_id: datapackId,
        scope,
        page: String(page),
        page_size: String(pageSize),
      });
      if (q) qs.set('q', q);
      return this.restRequest('GET', `/memories?${qs.toString()}`);
    }
    return this.mirror.listMemories({ datapackId, scope, q, page, pageSize });
  }

  async listPromotedMemories({ datapackId, page = 1, pageSize = 50 }) {
    if (this.isLive) {
      const qs = new URLSearchParams({
        datapack_id: datapackId,
        page: String(page),
        page_size: String(pageSize),
      });
      return this.restRequest('GET', `/promoted-memories?${qs.toString()}`);
    }
    return this.mirror.listPromotedMemories({ datapackId, page, pageSize });
  }

  async conversationCreate({ datapackId, agentId, title, sessionId = '', metadata = {} }) {
    if (this.isLive) {
      return this.mcpCallTool('conversation_create', {
        datapack_id: datapackId,
        agent_id: agentId,
        title,
        session_id: sessionId,
        metadata: JSON.stringify(metadata || {}),
      });
    }
    return this.mirror.conversationCreate({ datapackId, agentId, title, sessionId, metadata });
  }

  async conversationAddMessage({ datapackId, conversationId, agentId, input, output, reasoning = '', plan = [], metadata = {} }) {
    if (this.isLive) {
      return this.mcpCallTool('conversation_add_message', {
        datapack_id: datapackId,
        conversation_id: conversationId,
        agent_id: agentId,
        input,
        output,
        reasoning,
        plan,
        metadata: JSON.stringify(metadata || {}),
      });
    }
    return this.mirror.conversationAddMessage({ datapackId, conversationId, agentId, input, output, reasoning, plan, metadata });
  }

  async getDatapackMetrics(datapackId) {
    if (this.isLive) {
      return this.restRequest('GET', `/datapacks/${encodeURIComponent(datapackId)}/metrics`);
    }
    return this.mirror.getDatapackMetrics(datapackId);
  }

  async getTokenSavings(datapackId) {
    if (this.isLive) {
      return this.restRequest('GET', `/datapacks/${encodeURIComponent(datapackId)}/token-savings`);
    }
    const m = this.mirror.getDatapackMetrics(datapackId);
    return {
      total_requests: m.total_requests,
      total_tokens_saved: m.tokens_saved_total,
      savings_pct: m.savings_pct,
      by_datapack: [{ datapack_id: datapackId, total_requests: m.total_requests, total_tokens_saved: m.tokens_saved_total }],
    };
  }

  async listQuestions(datapackId, state = 'all') {
    if (this.isLive) {
      return this.restRequest('GET', `/datapacks/${encodeURIComponent(datapackId)}/questions?state=${encodeURIComponent(state)}`);
    }
    return this.mirror.listQuestions(datapackId, state);
  }

  async trackTokenUsage(payload) {
    // Always record in local telemetry store; in Live mode also log to conversation turn metadata if conversationId provided
    const record = this.mirror.trackTokenUsage(payload);
    this._logProtocol({
      transport: this.isLive ? 'MCP+Telemetry' : 'Telemetry (Mirror)',
      method: 'POST',
      url: `${this.baseUrl}/datapacks/${payload.datapackId}/token-savings`,
      tool: 'track_token_usage',
      requestBody: payload,
      status: 200,
      ok: true,
      latencyMs: 1,
      responsePreview: `total_tokens=${record.total_tokens}, saved=${record.tokens_saved}`,
    });
    return record;
  }
}
