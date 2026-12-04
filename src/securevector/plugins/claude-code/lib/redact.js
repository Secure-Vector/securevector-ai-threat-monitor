// SPDX-License-Identifier: Apache-2.0
/**
 * Shared secret-redaction patterns + helper.
 *
 * Used by both post-tool-use.js (outbound tool inputs) and
 * user-prompt-submit.js (inbound user prompts) so the patterns
 * stay in lockstep — a leak surface added in one place must not
 * silently miss in the other.
 *
 * The patterns are conservative, covering the highest-blast-radius
 * leaks first. Loopback-only wire path today, but matches persist
 * to threat_intel_records so redaction failures are durable.
 */

'use strict';

// Credential shapes: case-sensitive, anchored on a literal prefix and a
// lookbehind that stops mid-word starts; greedy classes with no trailing
// assertion keep matching linear on adversarial input.
const SECRET_PATTERNS = [
  /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{16,}/g,                                               // Anthropic (sk-ant-api03-..., sk-ant-oat01-...)
  /(?<![A-Za-z0-9])sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{16,}/g,                            // OpenAI project / service-account / admin keys
  /sk-[A-Za-z0-9]{20,}/g,                                                                     // OpenAI plain sk- key (mid-word start kept: truncation can split a key)
  /(?<![A-Za-z0-9])pk-[A-Za-z0-9_-]{20,}/g,                                                   // pk- keys
  /(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,                                // Stripe secret / restricted keys
  /(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{16,}/g,                                                  // Stripe webhook secret
  /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9]{20,}/g,                                              // GitHub PAT / OAuth / user / server / refresh
  /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{22,}/g,                                            // GitHub fine-grained PAT
  /(?<![A-Za-z0-9])glpat-[A-Za-z0-9_-]{20,}/g,                                                // GitLab PAT
  /(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}/g,                                            // Slack bot / app / user / refresh tokens
  /(?<![A-Za-z0-9])xapp-[A-Za-z0-9-]{10,}/g,                                                  // Slack app-level token
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}/g,                                               // AWS access key ID (long-term / temporary)
  /(\baws_secret_access_key["']?\s*[:=]\s*["']?)[A-Za-z0-9/+=]{40}/gi,                        // AWS secret access key after its name
  /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}/g,                                                   // Google API key
  /(?<![A-Za-z0-9])ya29\.[A-Za-z0-9_-]{20,}/g,                                                // Google OAuth access token
  /(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}/g,                                                     // Hugging Face
  /(?<![A-Za-z0-9])npm_[A-Za-z0-9]{30,}/g,                                                    // npm
  /(?<![A-Za-z0-9])pypi-AgE[A-Za-z0-9_-]{20,}/g,                                              // PyPI
  /(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g,                              // SendGrid
  /(?<![A-Za-z0-9])SK[0-9a-fA-F]{32}(?![A-Za-z0-9])/g,                                        // Twilio API key
  /(?<![A-Za-z0-9])do[por]_v1_[a-f0-9]{32,}/g,                                                // DigitalOcean
  /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,         // JWT (lookbehind keeps one start per token)
  /(\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest)\s+)?)(?![\[*])[^\s"',;}\]]{8,}/gi, // Authorization header values
  /(?<![a-z0-9+.-])([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:\/@"'<>]{1,128}:)[^\s\/@"'<>]{1,256}(?=@)/gi, // URL userinfo password (prefix kept)
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----(?:[^-]|-(?!----)){0,16384}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----/g, // PEM private keys; body cannot cross another 5-dash marker, so BEGIN floods stay linear
  /(["']?(?:password|passwd|secret|token|api[_-]?key|apikey|bearer|auth[_-]?token|access[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']?)(?![\[*])[^"'\s,}\]]{6,}/gi, // labelled kv-pairs. Unbounded on purpose: a bound leaves the tail of a longer value in the clear, and a greedy negated class cannot backtrack
];

/**
 * Redact secrets in `text`. Returns '' for non-string / empty input.
 * `String.prototype.replace` with a /g regex resets `lastIndex`
 * internally per ECMA-262 §22.2.6.11, so calling this repeatedly in
 * the same Node process is safe — no manual reset required.
 */
function redactForScan(text) {
  if (typeof text !== 'string' || text.length === 0) return '';
  let out = text;
  for (const pat of SECRET_PATTERNS) {
    out = out.replace(pat, (m, prefix) => (typeof prefix === 'string' && prefix ? `${prefix}[REDACTED]` : '[REDACTED]'));
  }
  return out;
}

/**
 * Does `text` contain at least one credential / leak SHAPE worth
 * scanning?
 *
 * Reuses the exact same `SECRET_PATTERNS` the redactor masks against, so
 * the "is this worth sending to /analyze" decision can never drift from
 * the "what do we mask" decision — one list, one source of truth.
 *
 * This is the gate for the high-volume, syntax-shaped command-output
 * scan path (Bash / PowerShell `tool_response`). A multi-KB `strings
 * <binary>` dump, a `grep` over source, a `sqlite3 .dump` — none of these
 * contain a credential shape, so `hasCredentialMarkers` returns false and
 * the blob is NOT shipped to /analyze. A `printenv` / `cat .env` output
 * that DOES carry an `AKIA…` / `ghp_…` / PEM block returns true and is
 * still scanned, preserving the output-leakage value of the feature.
 *
 * `RegExp.prototype.test` on a /g regex advances `lastIndex`, which would
 * make repeated calls in-process flaky. We reset `lastIndex` to 0 before
 * each test to stay stateless.
 *
 * Returns false for non-string / empty input (fail-open: nothing to gate).
 */
function hasCredentialMarkers(text) {
  if (typeof text !== 'string' || text.length === 0) return false;
  for (const pat of SECRET_PATTERNS) {
    pat.lastIndex = 0;
    if (pat.test(text)) {
      pat.lastIndex = 0; // leave the shared regex object clean for redactForScan
      return true;
    }
  }
  return false;
}

module.exports = { SECRET_PATTERNS, redactForScan, hasCredentialMarkers };
