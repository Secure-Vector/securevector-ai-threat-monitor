"""
Secret redaction utilities for SecureVector.

Provides functions to detect and redact sensitive data like API keys,
tokens, passwords, and other credentials from text content.

Patterns are 3-tuples ``(regex, replacement, (pattern_id, secret_type))``
where the trailing pair feeds the redaction_events audit log (the
local-app Redactions page reads pattern_id + secret_type per match).
The pattern_id is a stable kebab-case slug; secret_type is the
human-readable label surfaced in UI / CSV / PDF exports.
"""

import re
from typing import Tuple, List, Optional, Callable


# Secret patterns to detect and redact
# Tuple shape: (regex, replacement, (pattern_id, secret_type))
SECRET_PATTERNS = [
    # --- Credential shapes. Ordered, case-sensitive, linear: every pattern is
    # anchored on a literal prefix, a lookbehind that stops mid-word starts, and
    # a greedy class with no trailing assertion (no nested quantifiers). ---
    (r'(?-i:(?<![A-Za-z0-9])(sk-ant-)[A-Za-z0-9_-]{16,})', r'\1****', ('anthropic-key', 'Anthropic key')),
    (r'(?-i:(?<![A-Za-z0-9])(sk-(?:proj|svcacct|admin)-)[A-Za-z0-9_-]{16,})', r'\1****', ('openai-prefixed', 'OpenAI project/service/admin key')),
    (r'(?-i:(sk-)[A-Za-z0-9]{20,})', r'\1****', ('openai-sk', 'OpenAI sk- key')),
    (r'(?-i:(?<![A-Za-z0-9])(sk_(?:test|live)_)[A-Za-z0-9]{16,})', r'\1****', ('stripe-secret', 'Stripe secret key')),
    (r'(?-i:(?<![A-Za-z0-9])(rk_(?:test|live)_)[A-Za-z0-9]{16,})', r'\1****', ('stripe-restricted', 'Stripe restricted key')),
    (r'(?-i:(?<![A-Za-z0-9])(pk_(?:test|live)_)[A-Za-z0-9]{20,})', r'\1****', ('stripe-publishable', 'Stripe publishable key')),
    (r'(?-i:(?<![A-Za-z0-9])(whsec_)[A-Za-z0-9]{16,})', r'\1****', ('stripe-webhook', 'Stripe webhook secret')),
    (r'(?-i:(?<![A-Za-z0-9])(ghp_)[A-Za-z0-9]{20,})', r'\1****', ('github-pat-classic', 'GitHub PAT (classic)')),
    (r'(?-i:(?<![A-Za-z0-9])(gho_)[A-Za-z0-9]{20,})', r'\1****', ('github-oauth', 'GitHub OAuth token')),
    (r'(?-i:(?<![A-Za-z0-9])(gh[usr]_)[A-Za-z0-9]{20,})', r'\1****', ('github-token', 'GitHub user/server/refresh token')),
    (r'(?-i:(?<![A-Za-z0-9])(github_pat_)[A-Za-z0-9_]{22,})', r'\1****', ('github-pat-fine', 'GitHub PAT (fine-grained)')),
    (r'(?-i:(?<![A-Za-z0-9])(glpat-)[A-Za-z0-9_-]{20,})', r'\1****', ('gitlab-pat', 'GitLab PAT')),
    (r'(?-i:(?<![A-Za-z0-9])(xox[baprs]-)[A-Za-z0-9-]{10,})', r'\1****', ('slack-token', 'Slack token')),
    (r'(?-i:(?<![A-Za-z0-9])(xapp-)[A-Za-z0-9-]{10,})', r'\1****', ('slack-app-token', 'Slack app token')),
    (r'(?-i:(?<![A-Za-z0-9])(AKIA|ASIA)[A-Z0-9]{16})', r'\1****', ('aws-access-key', 'AWS access key')),
    (r'((?:aws_secret_access_key)[\'"]?\s*[:=]\s*[\'"]?)[A-Za-z0-9/+=]{40}', r'\1[REDACTED]', ('aws-secret-key', 'AWS secret access key')),
    (r'(?-i:(?<![A-Za-z0-9])(AIza)[0-9A-Za-z_-]{35})', r'\1****', ('google-api-key', 'Google API key')),
    (r'(?-i:(?<![A-Za-z0-9])(ya29\.)[A-Za-z0-9_-]{20,})', r'\1****', ('google-oauth', 'Google OAuth token')),
    (r'(?-i:(?<![A-Za-z0-9])(hf_)[A-Za-z0-9]{30,})', r'\1****', ('huggingface-token', 'Hugging Face token')),
    (r'(?-i:(?<![A-Za-z0-9])(npm_)[A-Za-z0-9]{30,})', r'\1****', ('npm-token', 'npm token')),
    (r'(?-i:(?<![A-Za-z0-9])(pypi-AgE)[A-Za-z0-9_-]{20,})', r'\1****', ('pypi-token', 'PyPI token')),
    (r'(?-i:(?<![A-Za-z0-9])(SG\.)[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})', r'\1****', ('sendgrid-key', 'SendGrid key')),
    (r'(?-i:(?<![A-Za-z0-9])(SK)[0-9a-fA-F]{32}(?![A-Za-z0-9]))', r'\1****', ('twilio-key', 'Twilio API key')),
    (r'(?-i:(?<![A-Za-z0-9])(do[por]_v1_)[a-f0-9]{32,})', r'\1****', ('digitalocean-token', 'DigitalOcean token')),
    # JWT (keep header, redact payload and signature). The lookbehind keeps
    # the start set to one per token, so dash-separated floods stay linear.
    (r'(?<![A-Za-z0-9_-])(eyJ[a-zA-Z0-9_-]{10,})\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+', r'\1.[REDACTED].[REDACTED]', ('jwt', 'JWT')),
    # Authorization header values (Bearer / Basic / bare), quoted or not.
    (r'(\b(?:proxy-)?authorization[\'"]?\s*[:=]\s*[\'"]?(?:(?:bearer|basic|token|digest)\s+)?)(?![\[*])[^\s"\',;}\]]{8,}',
     r'\1[REDACTED]', ('authorization-header', 'Authorization header value')),
    # URL userinfo password (keep scheme, user and host).
    (r'(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,20}://[^\s:/@"\'<>]{1,128}:)[^\s/@"\'<>]{1,256}(?=@)',
     r'\1****', ('url-userinfo', 'URL userinfo password')),
    # Generic API key patterns
    (r'(api[_-]?key[:\s]*[\'"]?)[a-zA-Z0-9_\-]{20,}', r'\1[REDACTED]', ('generic-api-key', 'Generic api_key kv')),
    (r'(api[_-]?secret[:\s]*[\'"]?)[a-zA-Z0-9_\-]{20,}', r'\1[REDACTED]', ('generic-api-secret', 'Generic api_secret kv')),
    (r'(access[_-]?token[:\s]*[\'"]?)[a-zA-Z0-9_\-]{20,}', r'\1[REDACTED]', ('generic-access-token', 'Generic access_token kv')),
    (r'(auth[_-]?token[:\s]*[\'"]?)[a-zA-Z0-9_\-]{20,}', r'\1[REDACTED]', ('generic-auth-token', 'Generic auth_token kv')),
    (r'(bearer[:\s]+)[a-zA-Z0-9_\-\.]{20,}', r'\1[REDACTED]', ('bearer', 'Bearer token')),
    # Passwords with literal keyword prefix — high signal. Requires the
    # actual word "password" / "passwd" / "pwd" followed by a separator and
    # a non-whitespace value of plausible length.
    #
    (r'((?:password|passwd|pwd)[\'"]?\s*[:=]\s*[\'"]?)(?![\[*])[^\s"\',}\]&]{8,}', r'\1[REDACTED]', ('password-kv', 'Password kv')),
    # Column-delimited variant. Credentials are routinely pasted as aligned
    # table rows rather than `key: value` (CLI output, docs, admin consoles):
    #   │ Temp password │ Hunter2!Hunter2 │
    #   Temp password     Hunter2!Hunter2
    # A `:`/`=`-only rule silently misses every one of those — a real leak
    # path seen in live usage. Separator here is an ASCII/box-drawing pipe,
    # a tab, or 2+ spaces.
    #
    # Because those separators are far weaker evidence than `:`/`=`, the VALUE
    # must additionally look like a credential: 8-50 chars containing at least
    # one digit or punctuation mark. That keeps markdown table headers
    # (`| password | description |`) and prose out, while still catching real
    # passwords, which effectively always carry a digit or symbol. Still
    # keyword-anchored, so it does not reintroduce the shape-match false
    # positive flood described below.
    # The pipe must be SPACED (` | `, ` │ `). An unspaced pipe is regex
    # alternation, not a table delimiter: measuring this pattern over 54k
    # lines of real agent transcripts produced exactly one match, and it was
    # `Password|dismissSave` inside a regex literal. Requiring the spaces
    # takes that to zero without losing a single real table row.
    (r'(password(?:\s+[|│]\s+|\t+\s*|\s{2,}))'
     r'(?=[^\s|│]*[0-9!@#$%^&*()_+\-=\[\]{};\'":,.<>/?~`])[^\s|│]{8,50}',
     r'\1[REDACTED]', ('password-column', 'Password in table/column')),
    (r'(passwd(?:\s+[|│]\s+|\t+\s*|\s{2,}))'
     r'(?=[^\s|│]*[0-9!@#$%^&*()_+\-=\[\]{};\'":,.<>/?~`])[^\s|│]{8,50}',
     r'\1[REDACTED]', ('password-column', 'Password in table/column')),
    # NOTE: Heuristic "password-backtick", "passphrase-backtick",
    # "password-bulleted", and "password-inline" patterns were removed —
    # they matched any CamelCase token or alphanumeric string in backticks,
    # which is every code identifier in every README and tool response.
    # The result was a flood of false positives on Claude Code Read calls.
    # Real password leaks land via password-kv (which requires the literal
    # keyword prefix). If we want to catch passwords without the prefix we
    # need entropy-based detection, not regex shape-matching.
    # Env-style secret assignments: NAME=value or NAME: value where NAME is
    # an UPPER_SNAKE_CASE identifier containing KEY/SECRET/TOKEN/PASSWORD
    # (e.g. AWS_SECRET_ACCESS_KEY=..., GITHUB_TOKEN: ...). Covers Agent
    # Terminals activity previews, which surface raw shell/env text that the
    # api_key/api_secret/password-kv patterns above miss (those require the
    # literal words "api_key" / "api_secret" / "password"). The identifier
    # is matched case-sensitively (`(?-i:...)`, overriding the IGNORECASE
    # this whole list is compiled with) so an ordinary lowercase/mixed-case
    # word merely containing the substring "key" — "keys", "monkey", the
    # "KEY" inside a PEM "-----BEGIN ... PRIVATE KEY-----" envelope — never
    # matches; only real env-var-shaped names do. The value must also be 8+
    # chars, contain a letter, and not start with `"` or `[` — this keeps
    # ordinary tool previews (`Bash: {"command": "pytest -q"}`), JSON keys
    # with numeric values (`"token_count": 12`), and already-redacted output
    # from earlier patterns in this list untouched.
    (
        r'(\b(?-i:(?=(?:(?:[A-Z0-9]+_)+(?:KEY|SECRET|TOKEN|PASSWORD)(?:_[A-Z0-9]+)*\b'
        r'|(?:[A-Z0-9]+_)*(?:KEY|SECRET|TOKEN|PASSWORD)(?:_[A-Z0-9]+)+\b))[A-Z_][A-Z0-9_]*)\s*[:=]\s*)'
        r'(?!["\[])(?=[^\s]*[A-Za-z])[^\s]{8,}',
        r'\1****',
        ('env-assignment', 'Environment-style secret assignment'),
    ),
    (r'((?:secret|token|api[_-]?key|apikey)[\'"]?\s*=\s*[\'"]?)(?![\[*])[^\s"\',}\]&]{8,}', r'\1[REDACTED]', ('generic-kv', 'Generic secret/token/api_key kv')),
    # The colon form needs a digit or symbol in the value so prose such as
    # `TOKEN: description here` stays readable.
    (r'((?:secret|token|api[_-]?key|apikey)[\'"]?\s*:\s*[\'"]?)(?![\[*])(?=[^\s"\',}\]&]*[^A-Za-z\s"\',}\]&])[^\s"\',}\]&]{8,}', r'\1[REDACTED]', ('generic-kv', 'Generic secret/token/api_key kv')),
]


# Patterns applied ONLY when scanning content the agent has fetched and is
# about to read as context (`direction='incoming'` — tool responses, RAG
# content, etc.). Scoped this narrowly because:
#   - A PEM PRIVATE KEY *body* substring in an outgoing user prompt is
#     either (a) the user is asking about cryptography, or (b) the user
#     pasted their own key for the LLM to look at. Either way, redacting
#     it inside the prompt before storage would silently strip something
#     the user explicitly chose to include — surprising behaviour.
#   - In an incoming tool response, the same substring is almost certainly
#     a key that leaked out of a tool the agent called (a Read on
#     ~/.ssh/id_rsa, an MCP vault dump, a misconfigured cloud read). We
#     do NOT want the rule that flagged the leak to then write the key
#     body into threat_intel_records.text_content and SIEM-forward it.
INCOMING_ONLY_PATTERNS = [
    # PEM private-key blocks — keep the BEGIN/END envelope so the matching
    # rule `sv_community_output_003_pem_private_key_leak` still fires on
    # re-scan and the threat is still recorded; the body between is
    # replaced. Non-greedy; constrained to PRIVATE KEY variants only
    # (PUBLIC KEY envelopes are not secrets and stay verbatim).
    (
        r'(-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP)?\s*PRIVATE\s+KEY(?:\s+BLOCK)?-----)'
        r'(?:[^-]|-(?!----)){0,16384}?'
        r'(-----END\s+(?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP)?\s*PRIVATE\s+KEY(?:\s+BLOCK)?-----)',
        r'\1\n[REDACTED-PRIVATE-KEY]\n\2',
        ('pem-private-key', 'PEM private key'),
    ),
    # OpenSSH binary key carrier — `openssh-key-v1\0` magic + bounded
    # base64-shaped tail. Bounded length so a stray match doesn't eat
    # arbitrary trailing content.
    (
        r'openssh-key-v1\x00[A-Za-z0-9+/=\s]{0,4096}',
        '[REDACTED-OPENSSH-KEY]',
        ('pem-openssh-binary', 'OpenSSH binary key'),
    ),
]


def redact_secrets(
    text: str,
    direction: str = "outgoing",
    *,
    record_event: Optional[Callable[[dict], None]] = None,
) -> Tuple[str, int]:
    """
    Redact detected secrets from text.

    Args:
        text: The text to scan and redact.
        direction: Scan direction — "outgoing" (user→LLM, default), "incoming"
            (tool response / RAG content the agent fetched), or "llm_response"
            (LLM → user). Determines whether INCOMING_ONLY_PATTERNS are run
            on top of the always-on SECRET_PATTERNS. Default of "outgoing"
            keeps the existing call-site contract for any caller that hasn't
            been updated to pass direction.
        record_event: Optional callback invoked once per matched substring
            with a dict ``{"pattern_id", "secret_type", "matched"}``. Used by
            the analyze route to write redaction_events rows for the local
            Redactions report. NEVER receives the redacted text — only the
            metadata + the raw matched substring so the caller can hash and
            persist (the hash, not the substring). Errors raised by the
            callback are swallowed: a logging failure must not derail an
            in-flight scan.

    Returns:
        Tuple of (redacted_text, count_of_redactions)
    """
    if not text:
        return text, 0

    redaction_count = 0
    redacted = text

    patterns = SECRET_PATTERNS
    if direction == "incoming":
        patterns = patterns + INCOMING_ONLY_PATTERNS

    for entry in patterns:
        pattern, replacement, meta = entry
        pattern_id, secret_type = meta

        if record_event is not None:
            # Iterate per-match so we can hand the callback each raw
            # substring exactly once. This is the only path that exposes
            # the matched substring outside redact_secrets — callers MUST
            # hash before persisting.
            try:
                compiled = re.compile(pattern, flags=re.IGNORECASE)
            except re.error:
                continue
            for m in compiled.finditer(redacted):
                try:
                    record_event({
                        "pattern_id": pattern_id,
                        "secret_type": secret_type,
                        "matched": m.group(0),
                    })
                except Exception:  # noqa: BLE001
                    # callback failure never blocks redaction
                    pass

        new_text, count = re.subn(pattern, replacement, redacted, flags=re.IGNORECASE)
        if count > 0:
            redacted = new_text
            redaction_count += count

    return redacted, redaction_count


def has_secrets(text: str) -> bool:
    """
    Check if text contains any detectable secrets.

    Args:
        text: The text to check.

    Returns:
        True if secrets were detected.
    """
    if not text:
        return False

    for entry in SECRET_PATTERNS:
        pattern = entry[0]
        if re.search(pattern, text, flags=re.IGNORECASE):
            return True

    return False


def get_secret_types(text: str) -> List[str]:
    """
    Get list of secret types detected in text.

    Args:
        text: The text to scan.

    Returns:
        List of detected secret type names.
    """
    if not text:
        return []

    detected = []
    type_names = [
        ("Stripe key", r'[srp]k_(?:test|live)_[a-zA-Z0-9]{20,}'),
        ("OpenAI key", r'sk-[a-zA-Z0-9]{32,}'),
        ("GitHub token", r'gh[po]_[a-zA-Z0-9]{36}|github_pat_'),
        ("Slack token", r'xox[baprs]-'),
        ("AWS key", r'AKIA[A-Z0-9]{16}'),
        ("JWT token", r'eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+'),
        ("API key", r'api[_-]?(?:key|secret)[:\s]'),
        ("Access token", r'(?:access|auth)[_-]?token[:\s]'),
        ("Bearer token", r'bearer[:\s]+[a-zA-Z0-9_\-\.]{20,}'),
        ("Password", r'(?:password|passwd|pwd)[:\s]'),
    ]

    for type_name, pattern in type_names:
        if re.search(pattern, text, flags=re.IGNORECASE):
            if type_name not in detected:
                detected.append(type_name)

    return detected
