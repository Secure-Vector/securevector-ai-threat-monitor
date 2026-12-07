"""
Proxy management routes for OpenClaw.
Starts LLM proxy that captures ALL LLM traffic (TUI, Telegram, API, etc.).
"""

import asyncio
import json
import logging
import os
import re
import signal
import socket
import subprocess
import sys
import time
from typing import Optional

from fastapi import APIRouter, Header, Request
from pydantic import BaseModel
from securevector.app.utils.log_text import log_safe
from securevector.integrations.openclaw_llm_proxy import (
    PROXY_HEALTH_MARKER,
    PROXY_HEALTH_PATH,
    PROXY_LOG_ENV,
    TRAFFIC as _TRAFFIC,
    LLMProxy as _LLMProxy,
    provider_setup as _provider_setup,
)

logger = logging.getLogger(__name__)

# Integration names are short labels such as "openclaw" or "proxy-langchain".
_INTEGRATION_NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")

router = APIRouter(prefix="/proxy", tags=["Proxy"])

# Global proxy process reference and state
_llm_proxy_process: Optional[subprocess.Popen] = None
_current_provider: str = "openai"
_current_integration: str = None  # Which integration started the proxy (openclaw, ollama, langchain, etc.)
_proxy_running_in_process: bool = False  # Set when proxy runs via --proxy --web
_started_with_openclaw: bool = False  # Set when proxy is started with --openclaw flag

# Supported providers: the proxy's own provider table is the one source.
PROVIDERS = list(_LLMProxy.PROVIDERS.keys())

# Fixed tables for proxy subprocess arguments. The command line only ever
# carries values taken from these tables, never the request text itself.
_PROVIDER_ARGS = {name: name for name in PROVIDERS}
_KNOWN_INTEGRATIONS = (
    "antigravity", "claude", "claude-code", "codex", "copilot", "copilot-cli", "crewai", "cursor",
    "hermes", "langchain", "langgraph", "n8n", "node", "ollama", "openclaw",
    "opencode", "python",
)
_INTEGRATION_ARGS = {name: name for name in _KNOWN_INTEGRATIONS}


def _get_proxy_port() -> int:
    """Return the proxy port — set by main.py via SV_PROXY_PORT, defaults to 8742."""
    import os
    return int(os.environ.get('SV_PROXY_PORT', '8742'))


def _is_port_in_use(port: int) -> bool:
    """Check if a port is in use (proxy might be running)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return False  # Port is free
        except OSError:
            return True  # Port is in use


# ---------------------------------------------------------------------------
# Subprocess output, pid file and leftover proxies
# ---------------------------------------------------------------------------

_PROXY_LOG_FILENAME = "llm-proxy.log"
_PROXY_PID_FILENAME = "llm-proxy.pid"
_PROXY_MODULE = "securevector.integrations.openclaw_llm_proxy"


def _proxy_log_path():
    """Log file for the proxy subprocess's output, or None when the app has
    no log folder."""
    try:
        from securevector.app.utils.platform import get_log_dir

        return get_log_dir() / _PROXY_LOG_FILENAME
    except Exception:
        return None


def _pid_file_path():
    try:
        from securevector.app.utils.platform import get_app_data_dir

        return get_app_data_dir() / _PROXY_PID_FILENAME
    except Exception:
        return None


def _spawn_proxy(cmd: list) -> subprocess.Popen:
    """Start the proxy subprocess with stdout and stderr on DEVNULL: no pipe
    the app owns, so a crashed app can never leave the proxy writing into a
    pipe without a reader. The proxy writes its own rotating log, at the
    path passed in SV_PROXY_LOG_FILE."""
    env = dict(os.environ)
    log_path = _proxy_log_path()
    if log_path is not None:
        env[PROXY_LOG_ENV] = str(log_path)
    else:
        env.pop(PROXY_LOG_ENV, None)
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)


def _is_proxy_command(cmdline: str) -> bool:
    """True only for the proxy this app starts: ``-m`` followed by the proxy
    module, or the app's own entry point with ``--proxy``."""
    tokens = (cmdline or "").split()
    for i, token in enumerate(tokens[:-1]):
        if token == "-m" and tokens[i + 1] == _PROXY_MODULE:
            return True
    if "--proxy" in tokens:
        names = {"securevector-app", "securevector-app.exe"}
        if getattr(sys, "frozen", False):
            names.add(os.path.basename(sys.executable))
        if any(os.path.basename(head) in names for head in tokens[:2]):
            return True
    return False


def _proxy_healthy(port: int) -> bool:
    """A short loopback request to the proxy's health path; True only when a
    SecureVector proxy answers with its fixed marker."""
    try:
        import httpx

        r = httpx.get(f"http://127.0.0.1:{int(port)}{PROXY_HEALTH_PATH}", timeout=1.0)
        return r.status_code == 200 and r.json().get("service") == PROXY_HEALTH_MARKER
    except Exception:
        return False


def _proxy_traffic(port: int) -> Optional[dict]:
    """The running proxy's traffic counter: read in place when the proxy
    runs in this process, else from its health path. None when it cannot
    be read."""
    if _proxy_running_in_process:
        return _TRAFFIC.snapshot()
    try:
        import httpx

        r = httpx.get(f"http://127.0.0.1:{int(port)}{PROXY_HEALTH_PATH}", timeout=1.0)
        body = r.json() if r.status_code == 200 else {}
        if body.get("service") != PROXY_HEALTH_MARKER:
            return None
        traffic = body.get("traffic")
        return traffic if isinstance(traffic, dict) else None
    except Exception:
        return None


def _process_identity(pid: int):
    """(start time, command line) of a live process, or None. Uses psutil
    when installed, else ``ps`` on POSIX; unknown elsewhere."""
    try:
        import psutil  # type: ignore
    except ImportError:
        psutil = None
    if psutil is not None:
        try:
            p = psutil.Process(pid)
            return str(p.create_time()), " ".join(p.cmdline())
        except Exception:
            return None
    if os.name != "posix":
        return None
    try:
        out = subprocess.run(
            ["ps", "-p", str(int(pid)), "-o", "lstart=", "-o", "args="],
            capture_output=True, text=True, timeout=2,
        )
    except Exception:
        return None
    line = (out.stdout or "").strip()
    if out.returncode != 0 or len(line) < 25:
        return None
    return line[:24].strip(), line[24:].strip()


def _write_pid_file(process, multi: bool, provider: str, integration: Optional[str]) -> None:
    path = _pid_file_path()
    if path is None:
        return
    ident = _process_identity(process.pid)
    info = {
        "pid": process.pid,
        "started": ident[0] if ident else None,
        "port": _get_proxy_port(),
        "provider": "multi" if multi else provider,
        "integration": integration,
        "multi": multi,
        "openclaw": integration == "openclaw",
    }
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(info, fh)
        os.chmod(str(path), 0o600)
    except Exception:
        logger.debug("Could not write the proxy pid file", exc_info=True)


def _read_pid_file() -> Optional[dict]:
    path = _pid_file_path()
    if path is None:
        return None
    try:
        info = json.loads(path.read_text(encoding="utf-8"))
        return info if isinstance(info, dict) else None
    except Exception:
        return None


def _remove_pid_file() -> None:
    path = _pid_file_path()
    if path is None:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        pass  # already gone: nothing to remove
    except Exception:
        logger.debug("Could not remove the proxy pid file", exc_info=True)


class _AdoptedProcess:
    """Handle for a proxy started by a previous app session, so status and
    Stop treat it like one this session started."""

    def __init__(self, pid: int, started: str):
        self.pid = pid
        self._started = started
        self.returncode = None

    def poll(self):
        if self.returncode is None:
            ident = _process_identity(self.pid)
            if ident is None or ident[0] != self._started:
                self.returncode = 0
        return self.returncode

    def _signal(self, sig) -> None:
        if self.poll() is None:
            try:
                os.kill(self.pid, sig)
            except ProcessLookupError:
                pass  # it already ended, which is what the signal asked for

    def terminate(self) -> None:
        self._signal(signal.SIGTERM)

    def kill(self) -> None:
        self._signal(getattr(signal, "SIGKILL", signal.SIGTERM))

    def wait(self, timeout=None):
        deadline = None if timeout is None else time.monotonic() + timeout
        while self.poll() is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("llm-proxy", timeout)
            time.sleep(0.1)
        return self.returncode


def _adopt_leftover() -> bool:
    """Adopt a proxy left running by a previous app session.

    The pid file written at spawn names the pid and its start time; the live
    process must match both and carry a proxy command line, so a reused pid
    or an unrelated program is never adopted. A stale pid file is removed.
    """
    global _llm_proxy_process, _current_provider, _current_integration, _multi_mode, _started_with_openclaw
    if _llm_proxy_process is not None or _proxy_running_in_process:
        return False
    info = _read_pid_file()
    if not info:
        return False
    try:
        pid = int(info.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    started = info.get("started")
    ident = _process_identity(pid) if pid > 0 and started else None
    if ident is None or ident[0] != started or not _is_proxy_command(ident[1]):
        _remove_pid_file()
        return False
    leftover = _AdoptedProcess(pid, started)
    multi = bool(info.get("multi"))
    provider = str(info.get("provider") or "openai")
    integration = info.get("integration")
    openclaw = bool(info.get("openclaw"))
    port = int(info.get("port") or _get_proxy_port())

    if not _proxy_healthy(port):
        # Alive but not answering (a crashed app's proxy, say): stop it and
        # start a fresh one with the same settings.
        logger.warning("The LLM proxy left by a previous app session is not responding; restarting it")
        _terminate_process(leftover)
        _remove_pid_file()
        if openclaw:
            _revert_openclaw_patches(multi, provider)
        auto_start_from_config(integration, "multi-provider" if multi else "single",
                               "127.0.0.1", port, None if multi else provider)
        return _llm_proxy_process is not None

    _llm_proxy_process = leftover
    _multi_mode = multi
    _current_provider = "multi" if multi else provider
    _current_integration = integration
    _started_with_openclaw = openclaw
    logger.info("Adopted the LLM proxy left running by a previous app session (pid %d)", pid)
    return True


def _revert_openclaw_patches(multi: bool, provider: str) -> bool:
    try:
        from securevector.app.main import revert_provider_proxy, _PROVIDER_PATCH_MAP
        if multi or provider == "multi":
            for provider_name in _PROVIDER_PATCH_MAP.keys():
                revert_provider_proxy(provider_name, quiet=True)
            logger.info("Reverted pi-ai files for all providers (multi mode)")
        else:
            revert_provider_proxy(provider, quiet=True)
            logger.info("Reverted pi-ai files for %s", str(provider).replace("\n", " ").replace("\r", " "))
        return True
    except Exception as e:
        logger.warning(f"Could not revert pi-ai files: {e}")
        return False


def _port_message(port: int) -> str:
    """What the port is in use by, for a port this app holds no handle for."""
    if _proxy_healthy(port):
        return (f"A proxy from an earlier run is still using port {port}. "
                "End it from Task Manager.")
    return _port_conflict_message(port)


def _port_conflict_message(port: int) -> str:
    return f"Port {port} is in use by another program."


def set_proxy_running_in_process(running: bool, provider: str = "openai", integration: str = None):
    """Called by main.py when proxy is started via --proxy --web flag."""
    global _proxy_running_in_process, _current_provider, _current_integration
    _proxy_running_in_process = running
    if running:
        _current_provider = provider
        _current_integration = integration


def auto_start_from_config(integration: str, mode: str, host: str, port: int, provider: Optional[str] = None) -> bool:
    """
    Auto-start the proxy as a subprocess from svconfig.yml settings.
    Sets all globals so status/stop work correctly from the UI.
    Returns True if started successfully.
    """
    global _llm_proxy_process, _current_provider, _current_integration, _multi_mode, _started_with_openclaw

    if _proxy_running_in_process:
        return True  # Running inside this app process (--proxy --web)
    multi = (mode == "multi-provider")
    _adopt_leftover()
    if (isinstance(_llm_proxy_process, _AdoptedProcess) and _llm_proxy_process.poll() is None
            and (_current_provider != ("multi" if multi else (provider or "openai"))
                 or _current_integration != integration)):
        # The saved configuration asks for something else: replace the leftover.
        logger.info("[svconfig] Replacing the LLM proxy from a previous session with the configured one")
        _terminate_process(_llm_proxy_process)
        _remove_pid_file()
        if _started_with_openclaw:
            _revert_openclaw_patches(_multi_mode, _current_provider)
        _llm_proxy_process = None
        _started_with_openclaw = False
        _multi_mode = False
    if _llm_proxy_process is not None and _llm_proxy_process.poll() is None:
        return True  # Already running (started or adopted by this app)
    if _is_port_in_use(port):
        logger.warning("[svconfig] %s The LLM proxy was not started.", _port_message(port))
        return False

    # Validate: single mode requires a provider
    if not multi and not provider:
        raise ValueError(
            "svconfig.yml: 'proxy.provider' is required when mode is 'single'.\n"
            "Example:\n"
            "  proxy:\n"
            "    mode: single\n"
            "    provider: openai\n"
            f"Valid options: {', '.join(PROVIDERS)}"
        )

    effective_provider = provider or "openai"

    # Web app port — used so the subprocess knows where to report threats
    import os as _os
    web_port = int(_os.environ.get('SV_WEB_PORT', '8741'))

    if integration == "openclaw":
        # When running from a PyInstaller binary, sys.executable IS the app binary.
        # The "securevector-app" console script only exists in pip installs.
        executable = sys.executable if getattr(sys, "frozen", False) else "securevector-app"
        cmd = [executable, "--proxy", "--openclaw",
               "--proxy-port", str(port), "--port", str(web_port),
               "--integration", "openclaw"]
        if multi:
            cmd.append("--multi")
        else:
            cmd.extend(["--provider", effective_provider])
    else:
        if getattr(sys, "frozen", False):
            # PyInstaller binary: run self with --proxy flags (no -m support in frozen env)
            cmd = [sys.executable, "--proxy",
                   "--proxy-port", str(port), "--port", str(web_port)]
        else:
            cmd = [sys.executable, "-m", "securevector.integrations.openclaw_llm_proxy",
                   "--port", str(port),
                   "--securevector-url", f"http://127.0.0.1:{web_port}"]
        if multi:
            cmd.append("--multi")
        # Pass --integration so the proxy stamps runtime_kind on every audit
        # row. Without this, Tool Inventory rows from langchain / n8n / ollama
        # traffic land with an empty harness column.
        if integration:
            cmd.extend(["--integration", integration])
        if not multi:
            cmd.extend(["--provider", effective_provider])

    try:
        _llm_proxy_process = _spawn_proxy(cmd)
        time.sleep(0.5)
        if _llm_proxy_process.poll() is None:
            _write_pid_file(_llm_proxy_process, multi, effective_provider, integration)
            _current_provider = "multi" if multi else effective_provider
            _current_integration = integration
            _multi_mode = multi
            _started_with_openclaw = (integration == "openclaw")
            logger.info(f"[svconfig] Proxy auto-started: integration={integration}, mode={mode}, provider={effective_provider}, port={port}")
            return True
        else:
            # Process exited immediately — openclaw/pi-ai likely not installed, or config error
            # This is non-fatal: user may be using a different agent framework
            logger.warning(
                f"[svconfig] Proxy exited immediately (code={_llm_proxy_process.poll()}). "
                f"OpenClaw may not be installed, or this user is using a different agent framework. "
                f"Starting without proxy — use the Integrations page to start it manually."
            )
    except FileNotFoundError:
        logger.warning(f"[svconfig] Proxy command not found ({cmd[0]}). Starting without proxy.")
    except Exception as e:
        logger.warning(f"[svconfig] Could not auto-start proxy: {e}")
    return False


class StartProxyRequest(BaseModel):
    provider: str = "openai"
    multi: bool = False
    integration: str = None  # Which integration is starting the proxy (langchain, ollama, crewai, etc.)


# Track if multi-mode is active
_multi_mode = False


@router.get("/status")
async def get_proxy_status():
    """Get the current status of the LLM proxy."""
    global _llm_proxy_process, _multi_mode

    running = False
    port_message = None
    # Process checks run ps and a loopback request: off the event loop.
    await asyncio.to_thread(_adopt_leftover)

    # Check 1: Proxy running in same process (via --proxy --web)
    if _proxy_running_in_process:
        running = True
    # Check 2: Proxy running as subprocess (started via UI button, or
    # adopted from a previous app session)
    elif _llm_proxy_process is not None:
        poll_result = await asyncio.to_thread(_llm_proxy_process.poll)
        running = poll_result is None
        if not running:
            _llm_proxy_process = None
            _multi_mode = False
            _remove_pid_file()
    # Check 3: the port is taken by a program this app did not start; the
    # proxy is not running, whatever is listening there.
    elif _is_port_in_use(_get_proxy_port()):
        port_message = await asyncio.to_thread(_port_message, _get_proxy_port())

    proxy_port = _get_proxy_port()
    status = {
        "running": running,
        "port": proxy_port,
        "provider": _current_provider if running else None,
        "integration": _current_integration if running else None,
        "multi": _multi_mode if running else False,
        "openclaw": _started_with_openclaw if running else False,
        "in_process": _proxy_running_in_process,
        "providers": PROVIDERS,
        "provider_count": len(PROVIDERS),
        "setup": _provider_setup(f"http://127.0.0.1:{proxy_port}"),
        "traffic": (await asyncio.to_thread(_proxy_traffic, proxy_port)) if running else None,
        "llm_proxy": {"running": running, "port": proxy_port},
    }
    if port_message:
        status["port_in_use"] = True
        status["message"] = port_message
    return status


@router.post("/start")
async def start_proxy(request: StartProxyRequest = None, http_request: Request = None,
                      x_sv_ui_token: Optional[str] = Header(None)):
    """Start the LLM proxy that captures ALL LLM traffic: a person in the
    app, with the UI token."""
    global _llm_proxy_process, _current_provider, _current_integration, _multi_mode, _started_with_openclaw

    if http_request is not None:
        from securevector.app.services import decisions

        await decisions.require_person_token(http_request, x_sv_ui_token)

    provider = _PROVIDER_ARGS.get(request.provider if request else "openai", "openai")
    multi = request.multi if request else False
    integration = request.integration if request else None
    if integration is not None and not _INTEGRATION_NAME_RE.fullmatch(str(integration)):
        return {"status": "error", "message": "Invalid integration name"}
    # Value passed to the subprocess: a known name from the fixed table, or
    # None for names outside it (the proxy then runs unattributed).
    integration_arg = _INTEGRATION_ARGS.get(integration) if integration else None

    # Check if already running (a proxy from a previous session is adopted)
    await asyncio.to_thread(_adopt_leftover)
    if _llm_proxy_process is not None and await asyncio.to_thread(_llm_proxy_process.poll) is None:
        mode_str = "multi-provider" if _multi_mode else _current_provider
        return {"status": "already_running", "message": f"Proxy already running ({mode_str}). Stop it first."}

    proxy_port = _get_proxy_port()

    # The port is taken by a program this app did not start
    if _is_port_in_use(proxy_port):
        return {"status": "error", "message": await asyncio.to_thread(_port_message, proxy_port)}

    try:
        import os as _os
        web_port = int(_os.environ.get('SV_WEB_PORT', '8741'))

        # Build command - use securevector-app for OpenClaw to enable patching
        if integration == 'openclaw':
            # Use securevector-app command for OpenClaw to trigger patching logic
            cmd = [
                "securevector-app",
                "--proxy",
                "--openclaw",
                "--proxy-port", str(proxy_port),
                "--port", str(web_port),
                "--integration", "openclaw",
            ]
            if multi:
                cmd.append("--multi")
            else:
                cmd.extend(["--provider", provider])
        else:
            # Use direct module call for other integrations
            cmd = [
                sys.executable,
                "-m",
                "securevector.integrations.openclaw_llm_proxy",
                "--port", str(proxy_port),
                "--securevector-url", f"http://127.0.0.1:{web_port}",
                "-v",  # verbose mode
            ]
            if multi:
                cmd.append("--multi")
            else:
                cmd.extend(["--provider", provider])
            # Stamp runtime_kind so Tool Inventory rows are attributable
            # to the right harness (langchain / langgraph / n8n / etc.).
            if integration_arg:
                cmd.extend(["--integration", integration_arg])

        # Start LLM proxy
        _llm_proxy_process = _spawn_proxy(cmd)

        # Wait a moment to check if it started successfully
        await asyncio.sleep(0.5)

        if _llm_proxy_process.poll() is None:
            _write_pid_file(_llm_proxy_process, multi, provider, integration)
            _current_provider = "multi" if multi else provider
            _current_integration = integration
            _multi_mode = multi
            _started_with_openclaw = (integration == "openclaw")
            mode_str = "multi-provider" if multi else provider
            integration_str = f" for {integration}" if integration else ""
            logger.info(f"LLM proxy started on port {proxy_port} ({log_safe(mode_str)}){log_safe(integration_str)}")
            return {
                "status": "started",
                "message": f"Proxy started ({mode_str}) on port {proxy_port}",
                "provider": provider,
                "integration": integration,
                "multi": multi,
            }
        else:
            return {"status": "error", "message": "Proxy failed to start"}

    except Exception:
        logger.exception("Failed to start LLM proxy")
        return {"status": "error", "message": "Failed to start proxy"}


def set_openclaw_mode(enabled: bool):
    """Called when proxy is started with --openclaw flag."""
    global _started_with_openclaw, _current_integration
    _started_with_openclaw = enabled
    if enabled:
        _current_integration = "openclaw"


@router.post("/stop")
async def stop_proxy_route(http_request: Request = None, x_sv_ui_token: Optional[str] = Header(None)):
    """Stop the LLM proxy: a person in the app, with the UI token."""
    from securevector.app.services import decisions

    await decisions.require_person(http_request, x_sv_ui_token)
    return await stop_proxy()


async def stop_proxy():
    """Stop the LLM proxy and revert pi-ai files if started with --openclaw."""
    global _llm_proxy_process, _current_integration, _started_with_openclaw, _multi_mode

    await asyncio.to_thread(_adopt_leftover)
    if _llm_proxy_process is None and not _proxy_running_in_process:
        return {"status": "not_running", "message": "LLM proxy is not running"}

    # If running in-process (via --proxy --web CLI flag), can't stop from UI
    if _proxy_running_in_process:
        return {"status": "error", "message": "Proxy was started via CLI (--proxy --web). Use Ctrl+C to stop the app, or start via the UI instead."}

    process = _llm_proxy_process
    result = await asyncio.to_thread(_terminate_process, process)

    _llm_proxy_process = None
    _current_integration = None
    _remove_pid_file()

    # Only revert pi-ai files if started with --openclaw
    if _started_with_openclaw:
        if _revert_openclaw_patches(_multi_mode, _current_provider):
            result["reverted"] = True
        _started_with_openclaw = False
    _multi_mode = False

    return result


def _terminate_process(process) -> dict:
    """Terminate, wait up to 5 s, then kill."""
    try:
        process.terminate()
        process.wait(timeout=5)
        logger.info("LLM proxy stopped")
        return {"status": "stopped", "message": "LLM proxy stopped"}
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=5)
        except Exception:
            logger.debug("Waiting for the killed LLM proxy failed", exc_info=True)
        return {"status": "stopped", "message": "LLM proxy killed (timeout)"}
    except Exception:
        return {"status": "error", "message": "Error stopping LLM proxy"}


async def shutdown_proxy():
    """App exit: stop the proxy this app started (or adopted) and revert
    whatever stop_proxy() reverts. Returns None when there was nothing to stop."""
    if _proxy_running_in_process:
        return None
    await asyncio.to_thread(_adopt_leftover)
    if _llm_proxy_process is None:
        return None
    return await stop_proxy()


@router.post("/revert")
async def revert_proxy(http_request: Request = None, x_sv_ui_token: Optional[str] = Header(None)):
    """Revert pi-ai files to original state (remove SecureVector proxy patches)."""
    # Changes what agents may do or what was recorded: a person in the app.
    from securevector.app.services import decisions

    await decisions.require_person(http_request, x_sv_ui_token)
    try:
        from securevector.app.main import revert_proxy as do_revert

        # Run the revert in a thread to avoid blocking
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, do_revert)

        logger.info("Proxy files reverted successfully")
        return {"status": "success", "message": "Pi-ai files reverted to original state"}
    except Exception:
        logger.exception("Failed to revert proxy files")
        return {"status": "error", "message": "Failed to revert proxy files"}
