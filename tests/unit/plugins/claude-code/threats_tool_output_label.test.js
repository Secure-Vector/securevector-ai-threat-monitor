/**
 * Threats page: a detection scanned from tool output carries a small,
 * neutral "Tool output" label (metadata.tool_output from /analyze).
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const WEB = path.resolve(__dirname, '../../../../src/securevector/app/assets/web');
const read = (rel) => fs.readFileSync(path.join(WEB, rel), 'utf8');

function el(tag) {
  return {
    tagName: tag, className: '', textContent: '', title: '', style: { cssText: '' }, children: [],
    appendChild(c) { this.children.push(c); return c; },
    setAttribute() {}, addEventListener() {},
  };
}

function load() {
  const window = {};
  const sandbox = { window, document: { createElement: el }, console };
  vm.runInNewContext(read('js/pages/threats.js'), sandbox);
  return window.ThreatsPage;
}

test('a tool output row gets a neutral "Tool output" label', () => {
  const page = load();
  assert.equal(typeof page._toolOutputLabel, 'function');
  const lbl = page._toolOutputLabel({ metadata: { tool_output: true } });
  assert.ok(lbl);
  assert.equal(lbl.textContent, 'Tool output');
  assert.doesNotMatch(lbl.style.cssText, /#|rgb|red|green|orange|amber/i);
});

test('other rows get no label', () => {
  const page = load();
  assert.equal(page._toolOutputLabel({ metadata: {} }), null);
  assert.equal(page._toolOutputLabel({}), null);
  assert.equal(page._toolOutputLabel({ metadata: { tool_output: 'yes' } }), null);
});

test('the type column shows the label', () => {
  const src = read('js/pages/threats.js');
  assert.match(src, /const toolOut = self\._toolOutputLabel\(threat\);/);
});
