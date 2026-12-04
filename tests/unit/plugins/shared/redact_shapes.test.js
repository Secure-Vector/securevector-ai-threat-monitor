// Credential-shape coverage for the plugin redact.js copies. All tokens are fake.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const base = path.join(__dirname, '..', '..', '..', '..', 'src', 'securevector', 'plugins');
const COPIES = ['claude-code', 'codex', 'copilot-cli', 'antigravity', 'cursor'];
const mods = COPIES.map((n) => [n, require(path.join(base, n, 'lib', 'redact.js'))]);
const { redactForScan, SECRET_PATTERNS } = mods[0][1];

const r = (c, n) => c.repeat(n);
const SHAPES = {
  'openai-plain': 'sk-' + r('A', 40), 'openai-min': 'sk-' + r('B', 20),
  'openai-proj': 'sk-proj-' + r('A', 20) + '-_' + r('b', 20),
  'openai-svcacct': 'sk-svcacct-' + r('C', 40), 'openai-admin': 'sk-admin-' + r('D', 40),
  anthropic: 'sk-ant-' + r('E', 40), 'anthropic-api03': 'sk-ant-api03-' + r('F', 40),
  'anthropic-oat01': 'sk-ant-oat01-' + r('G', 40),
  ghp: 'ghp_' + r('H', 36), gho: 'gho_' + r('I', 36), ghu: 'ghu_' + r('J', 36),
  ghs: 'ghs_' + r('K', 36), ghr: 'ghr_' + r('L', 36), 'github-fine': 'github_pat_' + r('M', 40),
  gitlab: 'glpat-' + r('N', 20),
  xoxb: 'xoxb-' + r('1', 12) + '-' + r('O', 24), xoxp: 'xoxp-' + r('1', 12) + '-' + r('P', 24),
  xoxa: 'xoxa-' + r('1', 12) + '-' + r('Q', 24), xoxr: 'xoxr-' + r('1', 12) + '-' + r('R', 24),
  xoxs: 'xoxs-' + r('1', 12) + '-' + r('S', 24), xapp: 'xapp-1-' + r('T', 10) + '-' + r('u', 20),
  akia: 'AKIA' + r('A1', 8), asia: 'ASIA' + r('B2', 8),
  aiza: 'AIza' + r('V', 35), ya29: 'ya29.' + r('W', 30),
  'sk-live': 'sk_live_' + r('X', 24), 'sk-test': 'sk_test_' + r('Y', 24),
  'rk-live': 'rk_live_' + r('Z', 24), 'rk-test': 'rk_test_' + r('a', 24), whsec: 'whsec_' + r('b', 32),
  hf: 'hf_' + r('c', 34), npm: 'npm_' + r('d', 36), pypi: 'pypi-AgE' + r('e', 40),
  sendgrid: 'SG.' + r('f', 22) + '.' + r('g', 43), twilio: 'SK' + r('a1', 16),
  digitalocean: 'dop_v1_' + r('ab', 32),
  jwt: 'eyJ' + r('h', 20) + '.' + r('i', 20) + '.' + r('j', 24),
};
const CTX = {
  alone: (t) => t, sentence: (t) => `please use ${t} for the build today`,
  json: (t) => `{"value": "${t}"}`, bearer: (t) => `Authorization: Bearer ${t}`,
  url: (t) => `https://example.test/api?x=1&k=${t}&y=2`, export: (t) => `export MY_VAR=${t}`,
};

for (const [name, mod] of mods) {
  for (const [label, tok] of Object.entries(SHAPES)) {
    for (const [cname, f] of Object.entries(CTX)) {
      test(`${name}: ${label} redacted (${cname})`, () => {
        const out = mod.redactForScan(f(tok));
        assert.ok(!out.includes(tok), out);
        assert.ok(!out.includes(tok.slice(-16)), out);
        assert.match(out, /\[REDACTED\]/);
      });
    }
  }
}

const V = 'Xy7kQ2pLm9';
const KV = {
  eq: (k) => `${k}=${V}`, colon: (k) => `${k}: ${V}`, sentence: (k) => `set ${k}=${V} before running`,
  json: (k) => `{"${k}": "${V}"}`, url: (k) => `https://example.test/x?${k}=${V}&a=1`,
  export: (k) => `export ${k}=${V}`,
};
for (const [name, mod] of mods) {
  for (const k of ['password', 'passwd', 'secret', 'token', 'api_key', 'apikey']) {
    for (const [cname, f] of Object.entries(KV)) {
      test(`${name}: kv ${k} (${cname})`, () => {
        const out = mod.redactForScan(f(k));
        assert.ok(!out.includes(V), out);
      });
    }
  }
}

const AWS = 'Ab1'.repeat(13) + 'A';
const MISC = [
  [`aws_secret_access_key=${AWS}`, AWS], [`AWS_SECRET_ACCESS_KEY: ${AWS}`, AWS],
  [`{"aws_secret_access_key": "${AWS}"}`, AWS], [`export AWS_SECRET_ACCESS_KEY=${AWS}`, AWS],
  ['Authorization: Bearer Zq7kQ2pLm9XyZq7k', 'Zq7kQ2pLm9XyZq7k'],
  ['Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==', 'dXNlcjpwYXNzd29yZDEyMw'],
  ['{"Authorization": "Bearer Zq7kQ2pLm9XyZq7k"}', 'Zq7kQ2pLm9XyZq7k'],
  ["curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==' https://x.test", 'dXNlcjpwYXNzd29yZDEyMw'],
  ['api-key: ' + 'a1'.repeat(16), 'a1'.repeat(16)], ['{"api-key": "' + 'a1'.repeat(16) + '"}', 'a1'.repeat(16)],
  ['https://x.test/?api-key=' + 'a1'.repeat(16) + '&a=1', 'a1'.repeat(16)],
  ['postgres://dbuser:Pw9xQ7zLm2Kd@db.example.test:5432/app', 'Pw9xQ7zLm2Kd'],
  ['export DATABASE_URL=postgres://dbuser:Pw9xQ7zLm2Kd@h.example.test/db', 'Pw9xQ7zLm2Kd'],
  ['-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCfakefake\nZmFrZWZha2VmYWtl\n-----END RSA PRIVATE KEY-----', 'ZmFrZWZha2VmYWtl'],
];
for (const [name, mod] of mods) {
  for (const [text, secret] of MISC) {
    test(`${name}: misc ${text.slice(0, 32).replace(/\n/g, ' ')}`, () => {
      const out = mod.redactForScan(text);
      assert.ok(!out.includes(secret), out);
    });
  }
}

test('userinfo: only the password is redacted', () => {
  const out = redactForScan('postgres://dbuser:Pw9xQ7zLm2Kd@db.example.test:5432/app');
  assert.ok(out.startsWith('postgres://dbuser:'));
  assert.ok(out.endsWith('@db.example.test:5432/app'));
});

const NEG = [
  '3f786850e387550fdab836ed7e6dc881de23001b', 'commit 3f786850e387550fdab836ed7e6dc881de23001b on main',
  '123e4567-e89b-12d3-a456-426614174000', 'sk-' + 'A'.repeat(15), 'key is sk-short12345 ok',
  'skip-this-step and task-runner-config and sketch-pad-notes-for-the-next-sprint',
  'risk-assessment-for-the-quarter-review-document-final',
  '/usr/local/lib/python3.12/site-packages/securevector/app/utils/redaction.py',
  'thisakiaabcdefghijklmnopqr and NOAKIAABCDEFGHIJKLMNOP',
  'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==', 'Bearer', 'Authorization: Bearer', 'the Bearer scheme is common',
  '{"token_count": 12345678, "max_tokens": 4096}', 'hello world this is harmless text',
  'http://localhost:8080/path and https://example.test:443/x',
];
for (const text of NEG) {
  test(`negative kept: ${text.slice(0, 40)}`, () => assert.equal(redactForScan(text), text));
}

const N = 200000;
const fill = (u) => u.repeat(Math.ceil(N / u.length)).slice(0, N);
const ADV = {
  aRun: 'A'.repeat(N), dashEyJ: fill('eyJ-'), pemBegin: fill('-----BEGIN PRIVATE KEY-----'),
  pemBody: '-----BEGIN RSA PRIVATE KEY-----' + 'A'.repeat(N), pwSpaces: 'password' + ' '.repeat(N),
  bearer: fill('bearer '), scheme: fill('://'), userinfo: 'http://' + 'a'.repeat(100) + ':' + 'b'.repeat(N),
  akia: fill('AKIA'), skAnt: fill('sk-ant-'), auth: fill('Authorization: '),
  apiSpaces: 'api_key' + ' '.repeat(N), kv: fill('token='), eyjDots: 'eyJ' + 'a'.repeat(20) + '.' + 'b'.repeat(N),
  dots: fill('a.'),
};
SECRET_PATTERNS.forEach((pat, i) => {
  for (const [an, text] of Object.entries(ADV)) {
    test(`pattern ${i} linear on ${an}`, () => {
      let best = Infinity;
      for (let k = 0; k < 3; k++) {
        const t0 = process.hrtime.bigint();
        text.replace(pat, '[REDACTED]');
        best = Math.min(best, Number(process.hrtime.bigint() - t0) / 1e9);
      }
      assert.ok(best < 0.2, `pattern ${i} took ${best}s on ${an}`);
    });
  }
});

test('lockstep: all copies share one pattern table', () => {
  const ref = SECRET_PATTERNS.map(String);
  for (const [, mod] of mods) assert.deepEqual(mod.SECRET_PATTERNS.map(String), ref);
});
