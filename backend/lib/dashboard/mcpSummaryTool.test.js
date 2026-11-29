/**
 * get_intelligence_summary through the registered MCP tool, not the bare
 * service: the tool result must carry a JSON text block and structuredContent.
 * Regression: the handler returned the summary object directly, withAuth
 * serialized `outcome.body` (undefined) and every call failed client-side
 * schema validation ("content[0].text: expected string").
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { registerMcpTools } from '../mcpTools.js';
import { ACCESS_PROFILE, scopesForAccessProfile } from '../apiKeyProfiles.js';

function emptyPool() {
  return { async query() { return { rows: [], rowCount: 0 }; } };
}

async function call(args) {
  const tools = new Map();
  const scopes = scopesForAccessProfile(ACCESS_PROFILE.MCP_READ);
  const req = {
    headers: {},
    authVia: 'mcp',
    user: { id: 9, role: 'analyst', username: 'agent' },
    mcpAuth: { scopes, ownerRole: 'analyst', apiKeyId: 5, apiKeyName: 'summary-agent', keyType: ACCESS_PROFILE.MCP_READ }
  };
  registerMcpTools({ registerTool: (n, def, handler) => tools.set(n, { def, handler }) }, {
    pool: emptyPool(),
    getRequestContext: () => ({ req })
  });
  return tools.get('get_intelligence_summary').handler(args);
}

test('get_intelligence_summary returns a text block with the serialized summary', async () => {
  const res = await call({ preset: '7d', timezone: 'UTC', sections: ['definitions'] });
  assert.notEqual(res.isError, true, JSON.stringify(res));
  assert.equal(res.content[0].type, 'text');
  assert.equal(typeof res.content[0].text, 'string');
  const parsed = JSON.parse(res.content[0].text);
  assert.equal(parsed.read_only, true);
  assert.ok(parsed.window?.start && parsed.window?.end);
  assert.deepEqual(parsed, JSON.parse(JSON.stringify(res.structuredContent)));
});

test('get_intelligence_summary invalid window is a tool error, not an empty result', async () => {
  const res = await call({ preset: 'custom', from: 'not-a-date', to: 'also-bad', timezone: 'UTC' });
  assert.equal(res.isError, true);
  assert.equal(typeof res.content[0].text, 'string');
  assert.equal(res.structuredContent.error.code, 'INVALID_INPUT');
});
