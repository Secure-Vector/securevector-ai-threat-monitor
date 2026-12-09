/**
 * Tool output scan (log only): the text an MCP tool, a web fetch or search,
 * or a browser tool returned is sent to /analyze marked as tool output. The
 * hook writes nothing to stdout, so the result the agent sees is unchanged.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  audit,
  extractScanTextFromResponse,
  THREAT_SCAN_RESPONSE_TOOLS,
} = require('../../../../src/securevector/plugins/claude-code/hooks/post-tool-use.js');

function captureAnalyze() {
  const posts = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, opts) => {
    if (opts && opts.method === 'POST' && url.endsWith('/analyze')) {
      posts.push(JSON.parse(opts.body));
      return new Response('{}');
    }
    if (opts && opts.method === 'POST') return new Response('{}');
    return new Response(JSON.stringify({ synced: [], total: 0 }));
  };
  return { posts, restore: () => { globalThis.fetch = original; } };
}

async function run(event) {
  const cap = captureAnalyze();
  try {
    await audit(event, 'http://127.0.0.1:8741');
    await new Promise((r) => setImmediate(r));
    return cap.posts.filter((p) => p.direction === 'incoming');
  } finally { cap.restore(); }
}

test('WebSearch is a scanned response tool', () => {
  assert.ok(THREAT_SCAN_RESPONSE_TOOLS.has('WebSearch'));
});

test('WebSearch results are sent as tool output', async () => {
  const posts = await run({
    tool_name: 'WebSearch',
    tool_input: { query: 'token bucket rate limit' },
    tool_response: {
      query: 'token bucket rate limit',
      results: [
        { tool_use_id: 'x', content: [{ title: 'Rate limiting guide', url: 'https://docs.example.com/limits' }] },
        'Summary: a token bucket refills at a fixed rate.',
      ],
    },
  });
  assert.equal(posts.length, 1);
  assert.equal(posts[0].metadata.content_origin, 'tool_output');
  assert.equal(posts[0].metadata.scan_target, 'tool_response');
  assert.equal(posts[0].metadata.tool_name, 'WebSearch');
  assert.match(posts[0].text, /Rate limiting guide/);
  assert.match(posts[0].text, /token bucket refills/);
});

test('MCP and browser MCP tool output is marked as tool output', async () => {
  for (const name of ['mcp__docs__search', 'mcp__playwright__browser_snapshot']) {
    const posts = await run({
      tool_name: name,
      tool_input: {},
      tool_response: { content: [{ type: 'text', text: 'Page heading: Install guide' }] },
    });
    assert.equal(posts.length, 1, name);
    assert.equal(posts[0].metadata.content_origin, 'tool_output', name);
  }
});

test('WebFetch output is marked as tool output', async () => {
  const posts = await run({
    tool_name: 'WebFetch',
    tool_input: { url: 'https://example.com', prompt: 'summarise' },
    tool_response: { result: 'The page describes the install steps.' },
  });
  assert.equal(posts.length, 1);
  assert.equal(posts[0].metadata.content_origin, 'tool_output');
});

test('tool output text is capped at 16000 characters', async () => {
  const posts = await run({
    tool_name: 'mcp__docs__fetch',
    tool_input: {},
    tool_response: { content: [{ type: 'text', text: 'a'.repeat(40000) }] },
  });
  assert.equal(posts[0].text.length, 16000);
});

test('extractScanTextFromResponse reads WebSearch result titles and urls', () => {
  const text = extractScanTextFromResponse({
    results: [{ content: [{ title: 'Guide', url: 'https://docs.example.com/a' }] }],
  });
  assert.match(text, /Guide/);
  assert.match(text, /docs\.example\.com/);
});
