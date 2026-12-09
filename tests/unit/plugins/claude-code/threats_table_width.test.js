/** Threats table fits a 1440 px window: "Was this right?" is on screen
 *  without sideways scrolling, and no column was removed. Measured in a
 *  browser at 1440 and 1280; this pins the narrowing that got it there. */
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const WEB = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'app', 'assets', 'web');
const src = fs.readFileSync(path.join(WEB, 'js', 'pages', 'threats.js'), 'utf8');

test('every column is still there, in order', () => {
  const labels = ['Content', 'Type', 'Detected by', 'Risk Score', 'Client', 'Time', 'Action', 'Was this right?'];
  let at = 0;
  for (const l of labels) {
    const i = src.indexOf(`label: '${l}'`, at);
    assert.ok(i > at, l);
    at = i;
  }
});

test('Content preview is capped narrower', () => {
  const m = src.match(/\.tm-preview \{[^}]*max-width:(\d+)px/);
  assert.ok(m && Number(m[1]) <= 240, m && m[1]);
});

test('Type and Time cells wrap instead of widening the table', () => {
  assert.match(src, /key: 'threat_type', label: 'Type', sortable: true, className: 'tm-wrap-cell'/);
  assert.match(src, /key: 'first_seen', label: 'Time', sortable: true, defaultDir: 'desc', className: 'tm-time-cell'/);
  assert.match(src, /\.data-table td\.tm-wrap-cell \{[^}]*white-space:normal/);
  assert.match(src, /\.data-table td\.tm-time-cell \{[^}]*white-space:normal/);
  assert.match(src, /\.data-table td\.tm-client-cell \.client-badge \{[^}]*text-overflow:ellipsis/);
});
