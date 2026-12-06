import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

import { MekoClient } from '../lib/meko-client.mjs';

/**
 * Verifies MekoClient exact REST (/api/v1) and MCP Streamable HTTP (/mcp)
 * wire formats against a mock HTTP server replicating official yugabyte/meko routes.
 */
test('MekoClient formats verified yugabyte/meko REST and MCP Streamable HTTP requests accurately and redacts secrets', async (t) => {
  const captured = [];
  const dpUuid = '11111111-2222-4333-8444-555555555555';
  const memUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const secretToken = 'meko_live_synthetic_test_token_987654321';

  const mockServer = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      const body = rawBody ? JSON.parse(rawBody) : null;
      captured.push({
        method: req.method,
        url: req.url,
        auth: req.headers.authorization,
        accept: req.headers.accept,
        session: req.headers['mcp-session-id'] || null,
        body,
      });

      assert.equal(req.headers.authorization, `Bearer ${secretToken}`);

      // Official REST /api/v1 routes ({ data, error } envelope)
      if (req.method === 'GET' && req.url === '/api/v1/datapacks') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ data: [], error: null }));
      }
      if (req.method === 'POST' && req.url === '/api/v1/datapacks') {
        res.writeHead(201, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify({
            data: { datapack_id: dpUuid, agent_id: 'meko_agent', name: body.name, web_url: `/datapacks/${dpUuid}` },
            error: null,
          }),
        );
      }
      if (req.method === 'POST' && req.url === '/api/v1/promote-memories') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify({
            data: { inserted_ids: body.memory_ids, updated_ids: [], not_found_ids: [] },
            error: null,
          }),
        );
      }
      if (req.method === 'GET' && req.url === `/api/v1/datapacks/${dpUuid}/token-savings`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(
          JSON.stringify({
            data: { total_requests: 5, total_tokens_saved: 42000, by_datapack: [] },
            error: null,
          }),
        );
      }

      // Official MCP Streamable HTTP /mcp JSON-RPC 2.0
      if (req.method === 'POST' && req.url === '/mcp') {
        if (body.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'mcp-session-id': 'sess-mock-01' });
          return res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: { protocolVersion: '2025-03-26', serverInfo: { name: 'Meko', version: 'test' } },
            }),
          );
        }
        if (body.method === 'tools/call' && body.params.name === 'memory_add') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: body.id,
              result: {
                content: [
                  {
                    type: 'text',
                    text: JSON.stringify({
                      results: [{ id: memUuid, memory: body.params.arguments.text, event: 'ADD', actor_id: 'mekoshield:governance-promoter', role: 'assistant' }],
                    }),
                  },
                ],
              },
            }),
          );
        }
        if (body.method === 'tools/call' && body.params.name === 'context_search') {
          // Return SSE streamable response to verify SSE parser works too
          const payload = JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            result: {
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    results: {
                      knowledge_base: [{ id: 'kb-1', chunk_text: 'FP-CANVAS-9F4A', distance: 0.08, rerank_score: 0.92 }],
                      memory: [],
                      conversation: { hits: [], thread: [] },
                    },
                    token_savings: { total_tokens: 10000, tokens_saved: 9000 },
                  }),
                },
              ],
            },
          });
          res.writeHead(200, { 'Content-Type': 'text/event-stream' });
          return res.end(`event: message\ndata: ${payload}\n\n`);
        }
      }

      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ data: null, error: { code: 'NOT_FOUND', message: 'unknown mock route' } }));
    });
  });

  await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
  t.after(() => mockServer.close());
  const { port } = mockServer.address();

  const client = new MekoClient({
    token: secretToken,
    baseUrl: `http://127.0.0.1:${port}/api/v1`,
  });

  assert.equal(client.isLive, true);
  assert.equal(client.mode, 'live-meko-local');
  assert.equal(client.mcpUrl, `http://127.0.0.1:${port}/mcp`);

  const created = await client.ensureDatapack('confirmed-attacker-patterns', 'Verified TTPs');
  assert.equal(created.datapack_id, dpUuid);

  const added = await client.memoryAdd({
    datapackId: dpUuid,
    text: 'CONFIRMED: FP-CANVAS-9F4A JA3-SYNTH-8812',
    agentId: 'mekoshield:governance-promoter',
    metadata: { campaignId: 'CAMP-CRED-RING' },
  });
  assert.equal(added.results[0].id, memUuid);

  const promoted = await client.promoteMemories({
    datapackId: dpUuid,
    memoryIds: [memUuid],
    agentId: 'mekoshield:governance-promoter',
  });
  assert.deepEqual(promoted.inserted_ids, [memUuid]);

  const search = await client.contextSearch({
    datapackId: dpUuid,
    query: 'FP-CANVAS-9F4A',
    agentId: 'mekoshield:pattern-memory',
  });
  assert.equal(search.results.knowledge_base[0].rerank_score, 0.92);
  assert.equal(search.token_savings.tokens_saved, 9000);

  const savings = await client.getTokenSavings(dpUuid);
  assert.equal(savings.total_tokens_saved, 42000);

  // Verify exact MCP session propagation and strict secret redaction in logs
  const mcpCalls = captured.filter((c) => c.url === '/mcp');
  assert.equal(mcpCalls[0].body.method, 'initialize');
  assert.equal(mcpCalls[1].session, 'sess-mock-01');
  assert.equal(mcpCalls[1].body.params.name, 'memory_add');
  assert.equal(mcpCalls[2].body.params.name, 'context_search');

  const logDump = JSON.stringify(client.getProtocolLog(50));
  assert.equal(logDump.includes(secretToken), false, 'Secret MEKO_TOKEN must NEVER appear in protocol logs');
  assert.equal(logDump.includes('***REDACTED***'), true);
});
