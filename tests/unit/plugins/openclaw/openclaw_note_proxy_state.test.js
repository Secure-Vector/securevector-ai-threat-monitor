/** Tool Permissions: the OpenClaw tools note says a proxy is running only
 *  when the proxy status says so. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');

function loadPage() {
  const sandbox = { window: {}, console, document: { createElement: () => ({}) } };
  vm.runInNewContext(read('js/pages/tool-permissions.js'), sandbox);
  return sandbox.window.ToolPermissionsPage;
}

test('no proxy running: the note does not mention a running proxy', () => {
  const P = loadPage();
  for (const st of [null, { running: false }, { running: true, openclaw: false }]) {
    const text = P._openclawNoteText(st);
    assert.doesNotMatch(text, /running/i, JSON.stringify(st));
    assert.match(text, /Google Workspace tools/);
  }
});

test('OpenClaw proxy running: the note says so', () => {
  const P = loadPage();
  assert.match(P._openclawNoteText({ running: true, openclaw: true }), /running OpenClaw proxy/);
});

test('the page reads the proxy status for the note and never hard-codes the claim', () => {
  const src = read('js/pages/tool-permissions.js');
  assert.match(src, /API\.getProxyStatus\(\)[\s\S]{0,200}_openclawNoteText/);
  assert.doesNotMatch(src, /auto-detected your running OpenClaw proxy/);
});
