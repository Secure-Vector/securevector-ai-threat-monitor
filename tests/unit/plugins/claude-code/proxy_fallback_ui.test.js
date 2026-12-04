/** The LLM proxy is the fallback for tools with no plugin or SDK. It has one
 * entry in the app (the proxy page under Connect Agents), its setup snippets
 * come from the status payload the server builds from LLMProxy.PROVIDERS (no
 * second, hand-kept provider list in the page), and it shows a traffic
 * counter: requests, last request time, errors.
 *
 * Block Mode is a setting the proxy reads per request: flipping it must not
 * start the proxy. Starting stays an explicit button.
 */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');
const INTEGRATIONS = read('js/pages/integrations.js');
const DASHBOARD = read('js/pages/dashboard.js');

function loadPage() {
  const sandbox = { window: {}, console, document: { createElement: () => ({}) } };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(INTEGRATIONS, sandbox, { filename: 'integrations.js' });
  return sandbox.window.IntegrationPage;
}

const SETUP = [
  { provider: 'openai', label: 'OpenAI', env: 'OPENAI_BASE_URL', base_url: 'http://127.0.0.1:8742/openai/v1', snippet: 'export OPENAI_BASE_URL=http://127.0.0.1:8742/openai/v1' },
  { provider: 'anthropic', label: 'Anthropic', env: 'ANTHROPIC_BASE_URL', base_url: 'http://127.0.0.1:8742/anthropic', snippet: 'export ANTHROPIC_BASE_URL=http://127.0.0.1:8742/anthropic' },
];

test('stopped proxy: zero traffic, never requested, one snippet per provider from the payload', () => {
  const page = loadPage();
  const m = page.proxyFallbackModel({ running: false, traffic: null, setup: SETUP }, 1000);
  assert.equal(m.running, false);
  assert.deepEqual(m.traffic.map(r => [r.label, r.value]),
    [['Requests', '0'], ['Last request', 'Never'], ['Errors', '0']]);
  assert.deepEqual(m.snippets.map(s => s.snippet), SETUP.map(s => s.snippet));
  assert.deepEqual(m.snippets.map(s => s.label), ['OpenAI', 'Anthropic']);
});

test('running proxy: counts and a relative last request time', () => {
  const page = loadPage();
  const now = 1700000100 * 1000;
  const m = page.proxyFallbackModel({
    running: true,
    traffic: { requests: 42, errors: 3, last_request_at: 1700000040 },
    setup: SETUP,
  }, now);
  assert.equal(m.running, true);
  assert.deepEqual(m.traffic.map(r => r.value), ['42', '1 min ago', '3']);
});

test('last request under a minute ago reads in seconds', () => {
  const page = loadPage();
  const m = page.proxyFallbackModel({ running: true, traffic: { requests: 1, errors: 0, last_request_at: 99 }, setup: [] }, 100 * 1000);
  assert.equal(m.traffic[1].value, '1s ago');
});

test('the page keeps no hand-written provider list', () => {
  assert.ok(!/['"]\/groq\/v1['"]/.test(INTEGRATIONS), 'provider paths come from the status payload');
  assert.ok(!/\bproviders:\s*\{/.test(INTEGRATIONS), 'no second provider table in integrations.js');
});

test('one proxy entry, titled for tools with no plugin or SDK', () => {
  assert.match(INTEGRATIONS, /Proxy for tools with no plugin or SDK/);
  assert.ok(!/createMultiProviderCard|createProxyCard\(/.test(INTEGRATIONS), 'old proxy cards are gone');
});

test('Block Mode toggles only the setting, never starts the proxy', () => {
  assert.ok(!/showOpenClawProxyModal|showOpenClawProxyStopModal/.test(DASHBOARD));
  assert.ok(!DASHBOARD.includes("'/api/proxy/start'"), 'the dashboard does not start the proxy');
  assert.match(DASHBOARD, /name: 'Block Mode',\s*desc: '[^']*proxy traffic/i);
  const handler = INTEGRATIONS.slice(INTEGRATIONS.indexOf('toggleInput.onchange'));
  const body = handler.slice(0, handler.indexOf('\n        };'));
  assert.ok(body.length > 0);
  assert.ok(!/startProxy\(|\/api\/proxy\/start|\/api\/proxy\/stop/.test(body), 'the OpenClaw toggle does not start or stop the proxy');
});

test('dead proxy code is gone', () => {
  assert.ok(!fs.existsSync(path.join(WEB, 'js', 'pages', 'proxy.js')));
  assert.ok(!/createBlockModeToggle|toggleBlockMode/.test(read('js/components/header.js')));
});
