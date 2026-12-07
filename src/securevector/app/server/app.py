"""
FastAPI application for the SecureVector local API server.

Provides REST API endpoints for:
- Threat analysis
- Threat intel queries
- Rules management
- Statistics
- Settings
- Static web UI files
"""

import asyncio
import contextlib
import hmac
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator, Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from securevector.app.server.routes.jit_access import set_ui_page_cookie

from securevector.app import __version__

logger = logging.getLogger(__name__)

_CURRENT_APP: Optional[FastAPI] = None


def get_current_app() -> Optional[FastAPI]:
    """The most recently created app instance (one per process in practice)."""
    return _CURRENT_APP


# Path to web assets
WEB_ASSETS_PATH = Path(__file__).parent.parent / "assets" / "web"


# Background retry schedule for a failed Agent Terminals start, in seconds.
TERMINALS_RETRY_DELAYS = (2.0, 5.0, 10.0, 30.0, 60.0)
# A terminals request retries a failed start at most this often.
TERMINALS_LAZY_RETRY_SECONDS = 2.0


async def init_agent_terminals(app: FastAPI, db) -> bool:
    """Start Agent Terminals and publish them on app.state. True on success.

    Never raises: on failure the state stays None (routes answer 503) and
    the caller decides whether to retry.
    """
    if getattr(app.state, "terminal_manager", None) is not None:
        return True
    app.state.terminal_auth = None
    app.state.terminal_manager = None
    app.state.codex_web_observer = None
    try:
        from securevector.app.server.routes import hooks_claude_code as _hooks, hooks_codex as _codex_hooks
        from securevector.app.server.routes import hooks_copilot_cli as _copilot_hooks
        from securevector.app.server.routes import hooks_opencode as _opencode_hooks
        from securevector.app.terminals.auth import TerminalAuth, load_or_create_token
        from securevector.app.terminals.manager import ManagerSettings, TerminalManager
        from securevector.app.terminals.pty_host import create_pty_host
        from securevector.app.terminals.store import TerminalStore
        from securevector.app.utils.platform import get_app_data_dir

        _data_dir = get_app_data_dir()
        _port = int(getattr(app.state, "port", 8741))
        _auth = TerminalAuth(token=load_or_create_token(_data_dir), port=_port)
        _manager = TerminalManager(
            create_pty_host(),
            TerminalStore(db),
            ManagerSettings(
                data_dir=_data_dir,
                port=_port,
                plugin_dir=_hooks._claude_install_path,
                plugin_enabled=_hooks._is_enabled_in_claude_settings,
                codex_plugin_enabled=_codex_hooks.terminal_guard_enabled,
                copilot_cli_plugin_enabled=_copilot_hooks.terminal_guard_enabled,
                opencode_plugin_enabled=_opencode_hooks.terminal_guard_enabled,
                config_trust=True,
            ),
        )
        await _manager.start(asyncio.get_running_loop())
        app.state.terminal_auth = _auth
        app.state.terminal_manager = _manager
        # Codex's built-in web tool fires no hook, so its destinations are read
        # back from the local transcript and recorded as observed. Gated on the
        # transcript-reading consent inside the observer itself.
        from securevector.app.database.repositories.egress import EgressRepository
        from securevector.app.services import codex_web_observer
        app.state.codex_web_observer = asyncio.create_task(
            codex_web_observer.run_observer(_manager, EgressRepository(db))
        )
    except Exception as _e:
        logger.warning(f"Could not initialise Agent Terminals: {_e!r}")
        app.state.terminal_auth = None
        app.state.terminal_manager = None
        app.state.codex_web_observer = None
        return False
    logger.info("Agent Terminals initialised")
    return True


async def ensure_agent_terminals(app: FastAPI, db) -> bool:
    """Lazy retry used by the terminals routes when the start had failed.

    Serialised so concurrent requests run one attempt, and throttled so a
    persistent failure does not turn every request into a full start.
    """
    if getattr(app.state, "terminal_manager", None) is not None:
        return True
    lock = getattr(app.state, "terminals_init_lock", None)
    if lock is None:
        lock = app.state.terminals_init_lock = asyncio.Lock()
    async with lock:
        if getattr(app.state, "terminal_manager", None) is not None:
            return True
        loop = asyncio.get_running_loop()
        last = getattr(app.state, "terminals_last_attempt", None)
        if last is not None and loop.time() - last < TERMINALS_LAZY_RETRY_SECONDS:
            return False
        app.state.terminals_last_attempt = loop.time()
        return await init_agent_terminals(app, db)


async def _retry_agent_terminals(app: FastAPI, db) -> None:
    """Retry a failed start on a short schedule; stop at the first success."""
    for delay in TERMINALS_RETRY_DELAYS:
        await asyncio.sleep(delay)
        if await ensure_agent_terminals(app, db):
            return


async def _stop_llm_proxy_on_shutdown() -> None:
    """Lifespan teardown step for the LLM proxy subprocess. Never raises."""
    try:
        from securevector.app.server.routes.proxy import shutdown_proxy

        await shutdown_proxy()
    except Exception as _e:  # noqa: BLE001
        logger.warning(f"Could not stop the LLM proxy cleanly: {type(_e).__name__}")


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Application lifespan manager.

    Handles startup and shutdown events, including database initialization.
    """
    logger.info("API server starting up...")
    # One running app per data folder, whichever way the server is started
    # (main(), run_web, a uvicorn factory). A second server fails here.
    from securevector.app.utils import instance_lock

    _lock_dir = getattr(app.state, "instance_lock_dir", None) or instance_lock._key(None)
    if not instance_lock.held(_lock_dir):
        instance_lock.acquire(getattr(app.state, "port", None), _lock_dir)
        app.state.instance_lock_dir = _lock_dir
        app.state.instance_lock_taken = True
    app.state.evaluation_closed = False   # set again when this app shuts down
    from securevector.app.services.decisions import warn_if_peer_check_off

    warn_if_peer_check_off()
    from securevector.app.services.confirmations import warn_if_off as warn_if_approvals_off

    warn_if_approvals_off()
    # The processes that read large tool calls start (warm) now, so the
    # first large call is not read by a cold process.
    from securevector.app.services import heavy_compute

    heavy_compute.warm()

    # Initialize database and run migrations
    from securevector.app.database.connection import get_database
    from securevector.app.database.migrations import init_database_schema

    db = get_database()
    await db.connect()
    await init_database_schema(db)
    logger.info("Database initialized")

    # A terminal session's request text was held in memory: pending terminal
    # requests cannot be shown in full after a restart, so they expire.
    try:
        from securevector.app.services import terminal_holds
        await terminal_holds.expire_after_restart(db)
    except Exception as e:  # noqa: BLE001 - startup continues
        logger.warning("Terminal request expiry skipped: %s", type(e).__name__)

    # Apply svconfig.yml config (creates default if missing)
    from securevector.app.utils.config_file import apply_config_to_db, load_config
    await apply_config_to_db(db)

    # Auto-start proxy if configured in svconfig.yml
    # For OpenClaw/ClawdBot: proxy only starts when block_mode is enabled
    # (plugin-only mode handles monitoring without proxy overhead).
    # For other integrations (langchain, crewai, ollama): proxy starts as before.
    try:
        import os as _os
        _cfg = load_config()
        _proxy_cfg = _cfg.get("proxy", {})
        _proxy_mode = _proxy_cfg.get("mode", "")
        _integration = _proxy_cfg.get("integration", "openclaw")
        _security_cfg = _cfg.get("security", {})
        _block_mode = bool(_security_cfg.get("block_mode", False))

        if _proxy_mode in ("multi-provider", "single"):
            _needs_proxy = True
            # OpenClaw/ClawdBot: plugin handles monitoring (threat scanning,
            # cost tracking, context injection). Proxy handles blocking
            # (tool stripping, threat blocking) when block_mode is enabled.
            if _integration in ("openclaw", "clawdbot"):
                _needs_proxy = _block_mode
                if not _block_mode:
                    logger.info(
                        "[svconfig] OpenClaw integration in monitor mode — "
                        "plugin handles monitoring, proxy not started. "
                        "Enable block_mode in svconfig.yml to start the proxy for active blocking."
                    )

            if _needs_proxy:
                from securevector.app.server.routes.proxy import auto_start_from_config
                # Use SV_PROXY_PORT (set by main.py from --port + 1) rather than the
                # svconfig default of 8742, so the proxy respects the --port flag.
                _proxy_port = int(_os.environ.get('SV_PROXY_PORT', _proxy_cfg.get("port", 8742)))
                auto_start_from_config(
                    integration=_integration,
                    mode=_proxy_mode,
                    host=_proxy_cfg.get("host", "127.0.0.1"),
                    port=_proxy_port,
                    provider=_proxy_cfg.get("provider") or None,
                )
    except Exception as _e:
        logger.warning(f"Could not auto-start proxy from svconfig.yml: {_e}")

    # Start the external SIEM forwarder. Runs unconditionally —
    # customers without SecureVector Cloud still use SIEM export to
    # their own Splunk / Datadog / OTLP / webhook destinations.
    try:
        from securevector.app.services.external_forwarder import start_external_forwarder
        await start_external_forwarder()
    except Exception as _e:
        logger.warning(f"Could not start external_forwarder: {_e}")

    # SecureVector MCP entries this app wrote earlier are brought up to date
    # (tools list, interpreter, app URL) once per start, off the event loop.
    try:
        import asyncio as _asyncio

        from securevector.app.services import mcp_registration as _mcp_registration
        _asyncio.get_running_loop().run_in_executor(None, _mcp_registration.refresh_stale)
    except Exception as _e:
        logger.warning(f"Could not refresh MCP registrations: {_e}")

    # Name installed plugins whose files differ from this app's bundle. Log
    # only: nothing is updated automatically.
    try:
        import asyncio as _asyncio

        from securevector.app.server.routes import hooks_updates as _hooks_updates
        _asyncio.get_running_loop().run_in_executor(None, _hooks_updates.log_stale_plugins)
    except Exception as _e:
        logger.debug(f"Could not check plugin updates: {_e}")

    # Agent Task lifecycle events -> fleet destination. Installed before the
    # task board restores so startup "interrupted" transitions are queued
    # too. Metadata only, and a no-op on a device that is not enrolled.
    try:
        from securevector.app.services import fleet_task_events
        fleet_task_events.install()
    except Exception as _e:
        logger.warning(f"Could not install the fleet task-event sink: {_e}")

    # Cloud sync of governance rows and approvals from SecureVector Cloud
    # (design 25). Each pass is a no-op without an enabled fleet destination;
    # the decision poll makes no call unless cloud approvals are on and a
    # shared request is pending.
    try:
        from securevector.app.services.cloud_approvals import start_cloud_approvals
        await start_cloud_approvals()
    except Exception as _e:
        logger.warning(f"Could not start cloud approvals sync: {_e}")

    # Register the pre-uninstall backstop (#112). Idempotent. Emits
    # device.lifecycle.uninstalling to enrollment-sourced destinations on a
    # hard process exit that bypasses the graceful lifespan shutdown below.
    try:
        from securevector.app.services.device_lifecycle import register_preuninstall_hook
        register_preuninstall_hook()
    except Exception as _e:
        logger.warning(f"Could not register pre-uninstall hook: {_e}")

    # Start the cloud-sync long-poll loop ONLY if this device is enrolled
    # against an org. No-op for personal-mode / never-enrolled installs —
    # zero cloud calls in that case (per acceptance criteria #8).
    try:
        from securevector.app.services.cloud_sync import maybe_start_cloud_sync
        await maybe_start_cloud_sync(db)
    except Exception as _e:
        logger.warning(f"Could not start cloud_sync: {_e}")

    # Agent Terminals: per-install UI token, PTY host and board restore.
    # Failure here must not take the app down. A failed start (a database
    # still locked by the previous process, say) is retried in the
    # background and again on the next terminals request, so the page does
    # not answer 503 until the app is restarted.
    app.state.terminals_reinit = lambda: ensure_agent_terminals(app, db)
    app.state.terminals_retry = None
    if not await init_agent_terminals(app, db):
        app.state.terminals_retry = asyncio.create_task(_retry_agent_terminals(app, db))

    # Run health warm-up: full findings for recently active runs every 60 s,
    # off the event loop, so badges show without anyone opening the run.
    try:
        from securevector.app.server.routes import traces as _traces_routes
        app.state.run_health_warmer = asyncio.create_task(_traces_routes.run_health_warmer())
    except Exception as _e:  # noqa: BLE001
        logger.warning(f"Could not start the run health warm-up: {_e}")
        app.state.run_health_warmer = None

    yield
    logger.info("API server shutting down...")

    _warmer = getattr(app.state, "run_health_warmer", None)
    if _warmer is not None:
        _warmer.cancel()
        # Let a pass in flight unwind before the database closes below.
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await _warmer

    _observer = getattr(app.state, "codex_web_observer", None)
    if _observer is not None:
        _observer.cancel()

    _terminals_retry = getattr(app.state, "terminals_retry", None)
    if _terminals_retry is not None:
        _terminals_retry.cancel()

    # Pre-teardown lifecycle hook (#112): emit a device.lifecycle.uninstalling
    # OCSF event to any enrollment-sourced destinations BEFORE we stop the
    # forwarder, so the managing org sees the device check out. No-op for
    # personal / never-enrolled installs (no enrollment-sourced destinations).
    # Best-effort with a short ack timeout — a slow/unreachable cloud must
    # never wedge shutdown.
    try:
        from securevector.app.services.device_lifecycle import (
            LIFECYCLE_UNINSTALLING,
            emit_lifecycle_to_enrollment_destinations,
            mark_uninstall_emitted,
        )
        await emit_lifecycle_to_enrollment_destinations(LIFECYCLE_UNINSTALLING)
        # Tell the atexit backstop we already emitted, so it won't double-fire.
        mark_uninstall_emitted()
    except Exception as _e:
        logger.warning(f"Could not emit device.lifecycle.uninstalling cleanly: {_e}")

    # Agent Terminals: stop every running task so `--web` mode and Ctrl+C
    # also stop children, not just the desktop window's closing handler.
    _terminal_manager = getattr(app.state, "terminal_manager", None)
    if _terminal_manager is not None:
        try:
            await _terminal_manager.stop_heartbeat()
        except Exception:
            logger.debug("Stopping the task heartbeat failed", exc_info=True)
        try:
            await _terminal_manager.stop_all(origin="shutdown")
        except Exception:
            logger.debug("Stopping terminal tasks on shutdown failed", exc_info=True)

    # LLM proxy subprocess: stop it and revert what stop_proxy() reverts,
    # so the next launch does not find the port taken by an orphan.
    await _stop_llm_proxy_on_shutdown()

    try:
        from securevector.app.services.cloud_sync import stop_cloud_sync
        await stop_cloud_sync()
    except Exception as _e:
        logger.warning(f"Could not stop cloud_sync cleanly: {_e}")

    try:
        from securevector.app.services.external_forwarder import stop_external_forwarder
        await stop_external_forwarder()
        try:
            from securevector.app.services.cloud_approvals import stop_cloud_approvals
            await stop_cloud_approvals()
        except Exception:  # noqa: BLE001 - shutdown continues
            pass
    except Exception as _e:
        logger.warning(f"Could not stop external_forwarder cleanly: {_e}")

    try:
        from securevector.app.services import fleet_task_events
        from securevector.app.terminals import live_runs as _live_runs

        # Let the stop and exit events scheduled above reach the outbox.
        await _live_runs.drain_pending(timeout=2.0)
        fleet_task_events.uninstall()
    except Exception:
        logger.debug("Removing the fleet task-event sink failed", exc_info=True)

    await close_evaluation_and_database(app)


async def close_evaluation_and_database(app: Any) -> None:
    """The last shutdown steps, within 5 s whatever happens: the evaluation
    loops, their connections and the large-input worker processes this app
    started, then the main database, then the data folder lock."""
    begun = asyncio.get_running_loop().time()
    try:
        # Calls still arriving are answered at once and start nothing.
        app.state.evaluation_closed = True
    except Exception:  # noqa: BLE001
        pass
    try:
        # The evaluation loops, their connections and the large-input
        # worker processes this app started (bounded inside, about 4 s at most).
        from securevector.app.server.routes.egress import shutdown_evaluation

        await asyncio.wait_for(shutdown_evaluation(), 4.2)
    except (Exception, asyncio.CancelledError):  # noqa: BLE001 - shutdown continues, even when cancelled
        logger.debug("Evaluation shutdown did not finish in time", exc_info=True)
    finally:
        # The database connection's thread is not a daemon: left open, it
        # kept the process alive after Ctrl+C (the interpreter waits for it).
        try:
            from securevector.app.database.connection import get_database as _get_db
            from securevector.app.server.routes.egress import _close_conn

            left = 4.9 - (asyncio.get_running_loop().time() - begun)
            await _close_conn(_get_db(), max(0.2, left))
        except (Exception, asyncio.CancelledError):  # noqa: BLE001 - shutdown continues, even when cancelled
            logger.debug("Closing the database at shutdown failed", exc_info=True)
        finally:
            # Last: the data folder lock this startup took (main() holds its
            # own until the process ends).
            if getattr(app.state, "instance_lock_taken", False):
                from securevector.app.utils import instance_lock

                instance_lock.release(app.state.instance_lock_dir)


def create_app(host: str = "127.0.0.1", port: int = 8741) -> FastAPI:
    """
    Create and configure the FastAPI application.

    Args:
        host: Server host address (used for CORS configuration).
        port: Server port (used for CORS configuration).

    Returns:
        Configured FastAPI application.
    """
    app = FastAPI(
        title="SecureVector Local Threat Monitor API",
        description=(
            "Local API for the SecureVector Threat Monitor Desktop Application. "
            "Provides threat analysis for autonomous AI agents running locally."
        ),
        version=__version__,
        docs_url="/docs",
        redoc_url="/redoc",
        lifespan=lifespan,
    )
    app.state.port = port
    # One running app per data folder, taken here as well as at startup so a
    # server run with the lifespan off cannot reach the database unlocked.
    from securevector.app.utils import instance_lock

    app.state.instance_lock_dir = instance_lock._key(None)
    app.state.instance_lock_taken = not instance_lock.held(app.state.instance_lock_dir)
    try:
        instance_lock.acquire(port if app.state.instance_lock_taken else None, app.state.instance_lock_dir)
    except instance_lock.AlreadyRunning as exc:
        # The same one plain line as a second start of the app (main.py),
        # also when a server loads this factory itself (lifespan off).
        import sys

        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from None
    # The address the app listens on; Remote access mode is offered only
    # when it is not loopback only.
    app.state.bind_host = host

    # Build allowed origins based on configured host/port
    # Restrict to localhost only for security (prevents malicious websites from accessing API)
    allowed_origins = [
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
    ]
    # If host is 0.0.0.0, still only allow localhost origins for CORS
    # (the API will be network-accessible but CORS blocks cross-origin browser requests)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type", "X-Api-Key", "Authorization"],
    )

    # Remote access mode (6.1.0): Host allowlist and HTTPS through a listed
    # proxy for /api and /ws, only while the mode is on. Registered before
    # the ingress-token gate below, which therefore runs first, unchanged.
    from securevector.app.server.remote_access import RemoteAccessMiddleware

    app.add_middleware(RemoteAccessMiddleware)

    # --- Inbound ingress-token enforcement (#190, engine v4.9.0+) ----------
    # When SECUREVECTOR_INGRESS_TOKEN is set (e.g. by the Terraform self-host
    # modules' `ingress_token` var), the engine requires it on EVERY request,
    # presented as `Authorization: Bearer <token>` or `X-Api-Key: <token>`.
    # Empty/unset = no app-layer gate (rely on network gating: a private
    # subnet / ingress_cidrs). `/health` stays open for the load-balancer
    # probe; CORS preflight (OPTIONS) is exempt. Constant-time comparison
    # avoids token timing leaks. This is the inbound counterpart to the
    # SDK/plugin SECUREVECTOR_ENGINE_ENDPOINT forwarding — it closes the auth
    # loop for a publicly-exposed self-host endpoint. The env var is read per
    # request so the gate reflects the current deployment config.
    _INGRESS_OPEN_PATHS = frozenset({"/health", "/api/system/environment"})

    @app.middleware("http")
    async def _enforce_ingress_token(request: Request, call_next):
        expected = os.environ.get("SECUREVECTOR_INGRESS_TOKEN", "").strip()
        if (
            expected
            and request.method != "OPTIONS"
            and request.url.path not in _INGRESS_OPEN_PATHS
        ):
            presented = ""
            authz = request.headers.get("authorization", "")
            if authz[:7].lower() == "bearer ":
                presented = authz[7:].strip()
            if not presented:
                presented = request.headers.get("x-api-key", "").strip()
            if not (presented and hmac.compare_digest(presented, expected)):
                return JSONResponse({"error": "Unauthorized"}, status_code=401)
        return await call_next(request)

    # SPA fallback — serve index.html for any 404 on a GET request that isn't an API call
    @app.exception_handler(404)
    async def spa_fallback(request: Request, exc):
        path = request.url.path
        if request.method == "GET" and not path.startswith("/api") and not path.startswith("/docs") and not path.startswith("/redoc"):
            index_path = WEB_ASSETS_PATH / "index.html"
            if index_path.exists():
                return set_ui_page_cookie(FileResponse(str(index_path)))
        return JSONResponse({"error": "Not found"}, status_code=404)

    # Health check endpoint
    @app.get("/health", tags=["System"])
    async def health_check():
        """Check server and database health."""
        from securevector.app.database.connection import get_database

        try:
            db = get_database()
            db_health = await db.health_check()
        except Exception:
            logger.exception("Database health check failed")
            db_health = {
                "connected": False,
                "error": "Database health check failed",
            }

        status = "healthy" if db_health.get("connected") else "degraded"

        return {
            "status": status,
            "version": __version__,
            "database": db_health,
            "rules_loaded": {
                "community": 0,  # TODO: Get actual count
                "custom": 0,
            },
        }

    # Device identity — used by the audit UI to display which machine
    # the chain belongs to. Returns the stable per-device ID derived
    # from the OS machine identifier (hashed + namespaced — raw OS
    # UUID is never transmitted).
    @app.get("/api/system/device-id", tags=["System"])
    async def get_device():
        from securevector.app.utils.device_id import get_device_id
        return {"device_id": get_device_id()}

    # Runtime environment — lets the UI adapt when the app is running headless
    # in a container (self-host / Terraform engine image) instead of as the
    # local desktop app. When containerized, "monitor THIS device" is
    # meaningless (the box is the engine, not where agents run), so the
    # Connect-Agents page hides that option and shows only the self-host steps,
    # pre-pointing agents at this engine's URL.
    @app.get("/api/system/environment", tags=["System"])
    async def get_environment():
        def _in_container() -> bool:
            if os.environ.get("SECUREVECTOR_CONTAINER", "").strip().lower() in ("1", "true", "yes"):
                return True
            if os.path.exists("/.dockerenv"):
                return True
            try:
                with open("/proc/1/cgroup", "rt") as fh:
                    cgroups = fh.read()
                if any(marker in cgroups for marker in ("docker", "containerd", "kubepods")):
                    return True
            except Exception:
                # best effort: a failure here must not interrupt the caller
                pass
            return False

        public_url = (
            os.environ.get("SECUREVECTOR_PUBLIC_URL")
            or os.environ.get("SECUREVECTOR_BASE_URL")
            or os.environ.get("SECUREVECTOR_ENGINE_ENDPOINT")
            or ""
        ).strip().rstrip("/")
        import platform
        _os_friendly = {"Darwin": "macOS", "Linux": "Linux", "Windows": "Windows"}
        in_container = _in_container()
        # Authoritative runtime posture the whole UI keys off of. "endpoint" =
        # this process is a self-hosted engine (containerized OR reachable at a
        # configured public URL), so agents point AT it over the network and the
        # local-desktop install steps don't apply. "local" = the desktop app the
        # user runs on the same machine as their agents.
        mode = "endpoint" if (in_container or public_url) else "local"
        return {
            "in_container": in_container,
            "public_url": public_url or None,
            "mode": mode,
            "ingress_token_required": bool(os.environ.get("SECUREVECTOR_INGRESS_TOKEN", "").strip()),
            "os": _os_friendly.get(platform.system(), platform.system() or "Unknown"),
        }

    # Register route modules
    from securevector.app.server.routes import (
        analyze,
        rules,
        cloud_settings,
        threat_analytics,
        threat_intel,
        llm,
        proxy,
        tool_permissions,
        jit_access,
        egress,
        costs,
        hooks,
        hooks_claude_code,
        hooks_codex,
        hooks_copilot_cli,
        hooks_opencode,
        hooks_cursor,
        hooks_antigravity,
        hooks_hermes,
        hooks_updates,
        skill_scans,
        skill_permissions,
        siem_forwarders,
        device_admin,
        redactions,
    )

    # Quick analysis endpoint (uses X-Api-Key for cloud)
    app.include_router(analyze.router, prefix="", tags=["Analysis"])

    # Primary API - mirrors cloud API structure
    app.include_router(threat_analytics.router, prefix="/api", tags=["Threat Analytics"])
    app.include_router(threat_intel.router, prefix="/api", tags=["Threat Intel"])
    app.include_router(rules.router, prefix="/api", tags=["Rules"])
    app.include_router(cloud_settings.router, prefix="/api", tags=["Cloud Settings"])
    app.include_router(llm.router, prefix="/api", tags=["LLM Review"])
    app.include_router(proxy.router, prefix="/api", tags=["Proxy"])
    app.include_router(tool_permissions.router, prefix="/api", tags=["Tool Permissions"])
    app.include_router(jit_access.router, prefix="/api", tags=["JIT Access"])
    from securevector.app.server import remote_access as remote_access_routes

    app.include_router(remote_access_routes.router, prefix="/api", tags=["Remote Access"])
    # Decision routes answer 202 until the person confirms on this computer.
    from securevector.app.services import confirmations

    confirmations.install(app)

    # Agent Terminals: launch and attach to governed harness tasks.
    from securevector.app.terminals import routes as terminals_routes

    app.include_router(terminals_routes.router, prefix="/api")
    # Agent Config Trust: under /api/terminals so the UI token cookie reaches it.
    from securevector.app.server.routes import config_trust as config_trust_routes

    app.include_router(config_trust_routes.router, prefix="/api")
    # Agent Detection & Response summary: same token scope, read only.
    from securevector.app.server.routes import detection_response as detection_response_routes

    app.include_router(detection_response_routes.router, prefix="/api")
    # Observability: session governance, live sessions and coverage, same token scope.
    from securevector.app.server.routes import observability as observability_routes

    app.include_router(observability_routes.router, prefix="/api")
    # The same reads under /api/observability, guarded like /api/traces, so
    # the Live grid loads when the app is opened by its network address.
    app.include_router(observability_routes.read_router, prefix="/api")
    app.include_router(egress.router, prefix="/api", tags=["Egress Governance"])
    # Pre-flight policy checks for the SecureVector MCP tools.
    from securevector.app.server.routes import policy as policy_routes

    app.include_router(policy_routes.router, prefix="/api")
    app.include_router(costs.router, prefix="/api", tags=["Costs"])
    app.include_router(hooks.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_claude_code.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_codex.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_copilot_cli.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_opencode.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_cursor.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_antigravity.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_hermes.router, prefix="/api", tags=["Hooks"])
    app.include_router(hooks_updates.router, prefix="/api", tags=["Hooks"])
    app.include_router(skill_scans.router, prefix="/api", tags=["Skill Scanner"])
    app.include_router(skill_permissions.router, prefix="/api", tags=["Skill Permissions"])
    app.include_router(siem_forwarders.router, prefix="/api", tags=["SIEM Forwarders"])
    # active-mcp-and-policy-sync — device admin (POST /api/system/device-id/reset)
    app.include_router(device_admin.router, prefix="/api", tags=["Device Admin"])
    # Redactions audit log — backs the local Redactions page (v4.3+).
    app.include_router(redactions.router, prefix="/api", tags=["Redactions"])
    # Bundle 0.4 — Agent Replay Timeline. Merged threat / tool-audit / cost feed.
    from securevector.app.server.routes import replay
    app.include_router(replay.router, prefix="/api", tags=["Replay"])
    # active-agent-observability #143 — Agent–Tool Live Graph (agent→tool node map).
    from securevector.app.server.routes import graph
    app.include_router(graph.router, prefix="/api", tags=["Graph"])
    # active-agent-observability #142 — Agent Run Trace (runs → spans waterfall).
    from securevector.app.server.routes import traces
    app.include_router(traces.router, prefix="/api", tags=["Traces"])
    # 5.3.0 model-run tracing: OTLP/HTTP JSON ingest for any OpenTelemetry
    # exporter and for the Python SDK. Standard path, no /api prefix.
    from securevector.app.server.routes import otlp
    app.include_router(otlp.router, tags=["OTLP"])
    # Local detection — what harnesses/sessions/agents are running on this device.
    from securevector.app.server.routes import detection
    app.include_router(detection.router, prefix="/api", tags=["Detection"])
    # conversion-ux — Instant Agent Audit (opt-in retroactive transcript scan).
    from securevector.app.server.routes import instant_audit
    app.include_router(instant_audit.router, prefix="/api", tags=["Instant Audit"])

    from securevector.app.server.routes import governance
    app.include_router(governance.router, prefix="/api", tags=["Governance"])
    # v5.2.0 #202 — Cost / Token Optimizer (opt-in transcript waste analysis).
    from securevector.app.server.routes import cost_optimizer
    app.include_router(cost_optimizer.router, prefix="/api", tags=["Cost Optimizer"])
    from securevector.app.server.routes import feedback as _feedback; app.include_router(_feedback.router, prefix="/api", tags=["Feedback"])  # noqa: E702

    # Serve web UI static files
    if WEB_ASSETS_PATH.exists():
        # Mount static directories
        css_path = WEB_ASSETS_PATH / "css"
        js_path = WEB_ASSETS_PATH / "js"
        icons_path = WEB_ASSETS_PATH / "icons"

        if css_path.exists():
            app.mount("/css", StaticFiles(directory=str(css_path)), name="css")
        if js_path.exists():
            app.mount("/js", StaticFiles(directory=str(js_path)), name="js")
        if icons_path.exists():
            app.mount("/icons", StaticFiles(directory=str(icons_path)), name="icons")

        # Mount images directory
        images_path = WEB_ASSETS_PATH / "images"
        if images_path.exists():
            app.mount("/images", StaticFiles(directory=str(images_path)), name="images")

        # Mount self-hosted fonts (v5 type signature). Bundled OFL-licensed
        # faces served in-process so the CSP `font-src 'self'` is satisfied and
        # the type identity works fully offline (no external font CDN).
        fonts_path = WEB_ASSETS_PATH / "fonts"
        if fonts_path.exists():
            app.mount("/fonts", StaticFiles(directory=str(fonts_path)), name="fonts")

        # Mount SIEM dashboard templates (Sentinel workbook, Splunk XML).
        # Ship with the package; served in-process so the Copy / Download
        # modal on the SIEM Forwarder page works offline and doesn't
        # depend on a public GitHub URL.
        siem_templates_path = WEB_ASSETS_PATH / "siem-templates"
        if siem_templates_path.exists():
            app.mount("/siem-templates", StaticFiles(directory=str(siem_templates_path)), name="siem-templates")

        _NO_CACHE_HEADERS = {
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "Pragma": "no-cache",
        }

        # Serve index.html at root
        @app.get("/", include_in_schema=False)
        async def serve_index():
            index_path = WEB_ASSETS_PATH / "index.html"
            if index_path.exists():
                return set_ui_page_cookie(FileResponse(str(index_path), headers=_NO_CACHE_HEADERS))
            return {"error": "Web UI not found"}

        # Client-side routing catch-all — serve index.html for any unmatched path
        # FastAPI matches registered API routes first; this only fires for SPA page routes
        @app.get("/{path:path}", include_in_schema=False)
        async def serve_spa(path: str):
            index_path = WEB_ASSETS_PATH / "index.html"
            if index_path.exists():
                return set_ui_page_cookie(FileResponse(str(index_path), headers=_NO_CACHE_HEADERS))
            return {"error": "Web UI not found"}

        logger.info(f"Web UI mounted from {WEB_ASSETS_PATH}")

    logger.info("FastAPI application created")
    global _CURRENT_APP
    _CURRENT_APP = app
    return app
