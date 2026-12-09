"""Which port the LLM proxy uses (utils/config_file.choose_proxy_port).

- A proxy port the person set (the --proxy-port flag, or a value in
  svconfig.yml other than the written default) is used as it is.
- Otherwise the proxy is on the app port + 1, so the default app port still
  gives 8742 and an app on --port 18820 gets 18821, never 8742 by accident.
- A svconfig.yml written by 6.2.0 holds the old default 8742: that is not a
  choice, so it changes nothing for an app on the default port and does not
  pin an app on another port to 8742.
- A busy proxy port fails the proxy start with one plain line.
"""

import asyncio

import pytest

from securevector.app.utils.config_file import DEFAULT_PROXY_PORT, choose_proxy_port


@pytest.mark.parametrize("cli, config, app, want", [
    (None, None, 8741, 8742),            # default app port
    (None, None, 18820, 18821),          # --port 18820, no proxy setting
    (None, 8742, 18820, 18821),          # svconfig.yml with the written default
    (None, 8742, 8741, 8742),            # a 6.2.0 svconfig.yml, default app port
    (None, 9100, 18820, 9100),           # a port the person set in svconfig.yml
    (9200, 9100, 18820, 9200),           # the flag wins
    (8742, None, 18820, 8742),           # the flag, even when it is the default value
])
def test_proxy_port_choice(cli, config, app, want):
    assert choose_proxy_port(cli, config, app) == want


def test_the_written_default_is_8742():
    assert DEFAULT_PROXY_PORT == 8742


def test_a_busy_proxy_port_fails_the_start_with_one_plain_line(monkeypatch):
    from securevector.app.server.routes import proxy as proxy_routes

    monkeypatch.setenv("SV_PROXY_PORT", "18821")
    monkeypatch.setattr(proxy_routes, "_adopt_leftover", lambda: None)
    monkeypatch.setattr(proxy_routes, "_llm_proxy_process", None)
    monkeypatch.setattr(proxy_routes, "_is_port_in_use", lambda port: True)
    monkeypatch.setattr(proxy_routes, "_proxy_healthy", lambda port: False)
    out = asyncio.run(proxy_routes.start_proxy(x_sv_ui_token=None))
    assert out["status"] == "error"
    assert out["message"] == "Port 18821 is in use by another program."
