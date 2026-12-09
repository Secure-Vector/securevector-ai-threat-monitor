"""Coverage for current credential shapes in app.utils.redaction.redact_secrets.

All tokens are obviously fake (prefix + repeated filler) and built at runtime.
"""

from __future__ import annotations

import re
import time

import pytest

from securevector.app.utils.redaction import (
    INCOMING_ONLY_PATTERNS,
    SECRET_PATTERNS,
    redact_secrets,
)

A40 = "A" * 40

# (label, token). Each token is redacted wherever it appears.
SHAPES = [
    ("openai-plain", "sk-" + "A" * 40),
    ("openai-plain-min", "sk-" + "B" * 20),
    ("openai-proj", "sk-proj-" + "A" * 20 + "-_" + "b" * 20),
    ("openai-svcacct", "sk-svcacct-" + "C" * 40),
    ("openai-admin", "sk-admin-" + "D" * 40),
    ("anthropic", "sk-ant-" + "E" * 40),
    ("anthropic-api03", "sk-ant-api03-" + "F" * 40),
    ("anthropic-oat01", "sk-ant-oat01-" + "G" * 40),
    ("github-ghp", "ghp_" + "H" * 36),
    ("github-gho", "gho_" + "I" * 36),
    ("github-ghu", "ghu_" + "J" * 36),
    ("github-ghs", "ghs_" + "K" * 36),
    ("github-ghr", "ghr_" + "L" * 36),
    ("github-fine", "github_pat_" + "M" * 40),
    ("gitlab", "glpat-" + "N" * 20),
    ("slack-xoxb", "xoxb-" + "1" * 12 + "-" + "O" * 24),
    ("slack-xoxp", "xoxp-" + "1" * 12 + "-" + "P" * 24),
    ("slack-xoxa", "xoxa-" + "1" * 12 + "-" + "Q" * 24),
    ("slack-xoxr", "xoxr-" + "1" * 12 + "-" + "R" * 24),
    ("slack-xoxs", "xoxs-" + "1" * 12 + "-" + "S" * 24),
    ("slack-xapp", "xapp-1-" + "T" * 10 + "-" + "u" * 20),
    ("aws-akia", "AKIA" + "A1" * 8),
    ("aws-asia", "ASIA" + "B2" * 8),
    ("google-aiza", "AIza" + "V" * 35),
    ("google-ya29", "ya29." + "W" * 30),
    ("stripe-sk-live", "sk_live_" + "X" * 24),
    ("stripe-sk-test", "sk_test_" + "Y" * 24),
    ("stripe-rk-live", "rk_live_" + "Z" * 24),
    ("stripe-rk-test", "rk_test_" + "a" * 24),
    ("stripe-whsec", "whsec_" + "b" * 32),
    ("huggingface", "hf_" + "c" * 34),
    ("npm", "npm_" + "d" * 36),
    ("pypi", "pypi-AgE" + "e" * 40),
    ("sendgrid", "SG." + "f" * 22 + "." + "g" * 43),
    ("twilio", "SK" + "a1" * 16),
    ("digitalocean", "dop_v1_" + "ab" * 32),
    ("jwt", "eyJ" + "h" * 20 + "." + "i" * 20 + "." + "j" * 24),
]

CONTEXTS = {
    "alone": "{t}",
    "sentence": "please use {t} for the build today",
    "json": '{{"value": "{t}"}}',
    "bearer": "Authorization: Bearer {t}",
    "url": "https://example.test/api?x=1&k={t}&y=2",
    "export": "export MY_VAR={t}",
}


def _tail(tok: str) -> str:
    return tok[-16:]


@pytest.mark.parametrize("ctx", sorted(CONTEXTS))
@pytest.mark.parametrize("label,tok", SHAPES, ids=[s[0] for s in SHAPES])
def test_shape_redacted_in_context(label, tok, ctx):
    text = CONTEXTS[ctx].format(t=tok)
    out, n = redact_secrets(text)
    assert n >= 1, out
    assert tok not in out
    assert _tail(tok) not in out
    assert "****" in out or "[REDACTED]" in out


# ---- key/value and header shapes -------------------------------------------

V = "Xy7kQ2pLm9"  # fake 10-char value


KV_KEYS = ["password", "passwd", "secret", "token", "api_key", "apikey"]
KV_CTX = {
    "eq": "{k}={v}",
    "colon": "{k}: {v}",
    "sentence": "set {k}={v} before running",
    "json": '{{"{k}": "{v}"}}',
    "url": "https://example.test/x?{k}={v}&a=1",
    "export": "export {k}={v}",
}


@pytest.mark.parametrize("ctx", sorted(KV_CTX))
@pytest.mark.parametrize("key", KV_KEYS)
def test_kv_assignment_redacted(key, ctx):
    out, n = redact_secrets(KV_CTX[ctx].format(k=key, v=V))
    assert n >= 1
    assert V not in out
    assert "[REDACTED]" in out or "****" in out


@pytest.mark.parametrize("key", KV_KEYS)
def test_kv_short_value_left_alone(key):
    out, n = redact_secrets(f"{key}=short1")
    assert n == 0 and out == f"{key}=short1"


AWS_SECRET = "Ab1" * 13 + "A"  # 40 chars
AWS_CTX = {
    "eq": "aws_secret_access_key={v}",
    "colon": "AWS_SECRET_ACCESS_KEY: {v}",
    "sentence": "set aws_secret_access_key={v} please",
    "json": '{{"aws_secret_access_key": "{v}"}}',
    "export": "export AWS_SECRET_ACCESS_KEY={v}",
    "url": "https://example.test/?aws_secret_access_key={v}&a=1",
}


@pytest.mark.parametrize("ctx", sorted(AWS_CTX))
def test_aws_secret_after_key_name(ctx):
    assert len(AWS_SECRET) == 40
    out, n = redact_secrets(AWS_CTX[ctx].format(v=AWS_SECRET))
    assert n >= 1
    assert AWS_SECRET not in out
    assert AWS_SECRET[-16:] not in out


AUTH_VALUES = [
    ("Authorization: Bearer Zq7kQ2pLm9XyZq7k", "Zq7kQ2pLm9XyZq7k"),
    ("Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==", "dXNlcjpwYXNzd29yZDEyMw"),
    ('{"Authorization": "Bearer Zq7kQ2pLm9XyZq7k"}', "Zq7kQ2pLm9XyZq7k"),
    ("curl -H 'Authorization: Basic dXNlcjpwYXNzd29yZDEyMw==' https://x.test", "dXNlcjpwYXNzd29yZDEyMw"),
    ("authorization=Bearer Zq7kQ2pLm9XyZq7k", "Zq7kQ2pLm9XyZq7k"),
]


@pytest.mark.parametrize("text,secret", AUTH_VALUES)
def test_authorization_header_value_redacted(text, secret):
    out, n = redact_secrets(text)
    assert n >= 1
    assert secret not in out


HEX32 = "a1" * 16
API_KEY_HEADERS = [
    "api-key: " + HEX32,
    '{"api-key": "' + HEX32 + '"}',
    "curl -H 'api-key: " + HEX32 + "' https://x.test",
    "https://x.test/?api-key=" + HEX32 + "&a=1",
    "api-key=" + HEX32,
]


@pytest.mark.parametrize("text", API_KEY_HEADERS)
def test_api_key_header_hex32_redacted(text):
    out, n = redact_secrets(text)
    assert n >= 1
    assert HEX32 not in out


def test_userinfo_password_only_redacted():
    pw = "Pw9xQ7zLm2Kd"
    for text in (
        f"postgres://dbuser:{pw}@db.example.test:5432/app",
        f"connect to https://dbuser:{pw}@db.example.test/path now",
        f'{{"url": "mongodb+srv://dbuser:{pw}@c.example.test/x"}}',
        f"export DATABASE_URL=postgres://dbuser:{pw}@h.example.test/db",
    ):
        out, n = redact_secrets(text)
        assert n >= 1
        assert pw not in out
    out, _ = redact_secrets(f"postgres://dbuser:{pw}@db.example.test:5432/app")
    assert out.startswith("postgres://dbuser:")
    assert "@db.example.test:5432/app" in out


PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEAfakefakefakefake\nZmFrZWZha2VmYWtl\n"
    "-----END RSA PRIVATE KEY-----"
)


def test_pem_block_redacted_for_incoming_content():
    # Block redaction is scoped to direction="incoming" by existing design.
    for text in (PEM, "see below\n" + PEM + "\nthanks", '{"k": "' + PEM.replace("\n", "\\n") + '"}'):
        out, n = redact_secrets(text, direction="incoming")
        assert n >= 1
        assert "ZmFrZWZha2VmYWtl" not in out


# ---- negatives -------------------------------------------------------------

NEGATIVES = [
    "3f786850e387550fdab836ed7e6dc881de23001b",
    "commit 3f786850e387550fdab836ed7e6dc881de23001b on main",
    "123e4567-e89b-12d3-a456-426614174000",
    "sha1: 3f786850e387550fdab836ed7e6dc881de23001b",
    "sk-" + "A" * 15,
    "key is sk-short12345 ok",
    "skip-this-step and task-runner-config and sketch-pad-notes-for-the-next-sprint",
    "risk-assessment-for-the-quarter-review-document-final",
    "/usr/local/lib/python3.12/site-packages/securevector/app/utils/redaction.py",
    "~/.ssh/id_rsa and C:\\Users\\dev\\project\\file.txt",
    "thisakiaabcdefghijklmnopqr and NOAKIAABCDEFGHIJKLMNOP",
    "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
    "Bearer",
    "Authorization: Bearer",
    "the Bearer scheme is common",
    '{"token_count": 12345678, "max_tokens": 4096}',
    "hello world this is harmless text",
    "http://localhost:8080/path and https://example.test:443/x",
]


@pytest.mark.parametrize("text", NEGATIVES)
def test_negative_left_alone(text):
    out, n = redact_secrets(text)
    assert out == text, out
    assert n == 0


# ---- timing ----------------------------------------------------------------

N = 200_000


def _fill(unit):
    return (unit * (N // len(unit) + 1))[:N]


ADVERSARIAL = {
    "a-run": "A" * N,
    "dash-eyJ": _fill("eyJ-"),
    "pem-begin": _fill("-----BEGIN PRIVATE KEY-----"),
    "pem-begin-body": "-----BEGIN RSA PRIVATE KEY-----" + "A" * N,
    "password-spaces": "password" + " " * N,
    "password-repeat": _fill("password  "),
    "bearer-repeat": _fill("bearer "),
    "scheme-repeat": _fill("://"),
    "userinfo": "http://" + "a" * 100 + ":" + "b" * N,
    "akia": _fill("AKIA"),
    "sk-ant": _fill("sk-ant-"),
    "sk-short": _fill("sk-AAAAAAAAAAAAAAA "),
    "auth-repeat": _fill("Authorization: "),
    "apikey-spaces": "api_key" + " " * N,
    "kv-repeat": _fill("token="),
    "eyj-dots": "eyJ" + "a" * 20 + "." + "b" * N,
    "env": _fill("A_KEY="),
    "openssh": "openssh-key-v1\x00" + "A" * N,
    "dots": _fill("a."),
}

ALL_PATTERNS = list(SECRET_PATTERNS) + list(INCOMING_ONLY_PATTERNS)


def _best_of_three(fn):
    best = 1e9
    for _ in range(3):
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best


@pytest.mark.parametrize("inp", sorted(ADVERSARIAL))
@pytest.mark.parametrize(
    "meta", [p[2][0] + ":" + str(i) for i, p in enumerate(ALL_PATTERNS)]
)
def test_each_pattern_linear_on_adversarial_input(meta, inp):
    idx = int(meta.rsplit(":", 1)[1])
    pattern, repl, _ = ALL_PATTERNS[idx]
    rx = re.compile(pattern, flags=re.IGNORECASE)
    text = ADVERSARIAL[inp]
    assert _best_of_three(lambda: rx.sub(repl, text)) < 0.2
