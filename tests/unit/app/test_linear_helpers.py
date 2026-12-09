"""The linear helpers give the same answers as the code they replaced.

- destinations._truncate: the redacted, collapsed, truncated evidence line
  is the same as the whole-text version, including when the text starts
  with thousands of blank characters.
- call_rules._names_host: with many hosts (set lookup) a host written with a
  trailing dot, or after a leading ``//``, is still found.
"""

import pytest

from securevector.app.services import call_rules
from securevector.core.egress import destinations


def _old_truncate(text, limit=160):
    text = " ".join(destinations.redact_secrets(str(text)).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


CASES = [
    " " * 3000 + "curl -H 'Authorization: Bearer abcdefghijklmnop' https://x.example/a",
    "\n" * 2500 + "\t" * 10 + "git push https://user:ghp_abcdefghijklmnopqrstuvwxyz0123@github.com/o/r.git",
    "curl " + " " * 5000 + "-u admin:secretpassword https://x.example",
    "echo " + "a" * 5000,
    "curl https://x.example/?token=abcd1234efgh&x=1",
    "short",
    " " * 2208 + "x",
    " " * 2300 + "y" * 200,
]


@pytest.mark.parametrize("text", CASES, ids=[str(i) for i in range(len(CASES))])
def test_truncate_matches_the_whole_text_version(text):
    assert destinations._truncate(text) == _old_truncate(text)


HOSTS = [f"h{i}.example.com" for i in range(20)] + ["target.example.com"]


@pytest.mark.parametrize("word", [
    "https://target.example.com./x?q=1",
    "//target.example.com/x?q=1",
    "target.example.com./x?q=1",
    "https://TARGET.example.com/x?q=1",
])
def test_names_host_with_many_hosts_normalises(word):
    hosts = [h.lower() for h in HOSTS]
    assert call_rules._names_host(word.lower(), hosts, set(hosts))


def test_names_host_with_many_hosts_trailing_dot_in_the_list():
    hosts = [h.lower() for h in HOSTS[:-1]] + ["target.example.com."]
    assert call_rules._names_host("https://target.example.com/x?q=1", hosts, set(hosts))


def test_names_host_misses_other_hosts():
    hosts = [h.lower() for h in HOSTS]
    assert not call_rules._names_host("https://other.example.com/x?q=1", hosts, set(hosts))
