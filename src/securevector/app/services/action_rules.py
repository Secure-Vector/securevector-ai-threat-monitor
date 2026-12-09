"""
Default protection: action rules.

``decide`` looks at one tool call an agent is about to make and returns a
decision (``stop`` or ``hold``) or None for "no opinion". Shell tools are read
through ``core.shell_facts``; file tools are judged on their path argument.

No database and no network. File system access is limited to: finding the
repository root above the working folder (a ``.git`` entry), reading a
repository's ``HEAD`` (through a worktree's ``gitdir:`` pointer when ``.git``
is a file) to learn the current branch, and ``os.path.realpath`` on a file
tool's path that exists (no content is read). Any error there means
"unknown". Per-session memory (files downloaded earlier) lives in the caller
and is passed in as ``recent_downloads``.

The policy data sits in the tables below so it can be reviewed at a glance.
Rules, in precedence order (stop before hold, then table order):

STOP  download_run, private_key_read, system_secret_read, destructive_delete
HOLD  download_run_unclear, download_run_later, startup_file_write,
      guard_config_write, guard_removal, force_push_protected,
      delete_outside_workspace, package_publish, unreadable_command,
      check_failed

Limits: a relative path is placed against the working folder the hook
reports. Plugins should send it (``cwd``): without it a relative delete such
as ``rm -rf src`` cannot be placed and gets no decision, and only a delete
that climbs out (``..``) or names the whole folder is held.

These rules read commands as text. Code that builds its command at run time
(a string joined, decoded or formatted while it runs) is not seen. They are
a net for the common harmful calls, not a sandbox.
"""

from __future__ import annotations

import dataclasses
import fnmatch
import functools
import json
import logging
import os
import posixpath
import re
import shlex
import time
from dataclasses import dataclass
from typing import Any, Collection, List, Mapping, Optional, Sequence, Tuple

from securevector.core.shell_facts import PathUse, under, words_match
from securevector.core.shell_paths import glob_could_match, has_glob, norm

from securevector.app.services.credential_paths import PRIVATE_KEY_DIRS, PRIVATE_KEY_PATTERNS
from securevector.app.services.credential_paths import expand_home as _expand_home
from securevector.app.services.credential_paths import file_use as _file_use
from securevector.app.services.credential_paths import fold as _fold
from securevector.app.services.credential_paths import forms as _forms
from securevector.app.services.credential_paths import is_key_use as _is_key_use
from securevector.app.services.credential_paths import matches as _matches
from securevector.app.services.credential_paths import no_lookup as _no_lookup
from securevector.app.services.credential_paths import real_variants as _real_variants
from securevector.app.services.tool_inputs import SHELL_NAMES
from securevector.app.services.tool_inputs import command_text as _command_text
from securevector.app.services.tool_inputs import command_forms as _command_forms
from securevector.app.services.tool_inputs import command_strings as _command_strings
from securevector.app.services.tool_inputs import cached_facts as _cached_facts
from securevector.app.services.tool_inputs import unreadable_command as _unreadable_command
from securevector.app.services.tool_inputs import file_kind as _file_kind
from securevector.app.services.tool_inputs import input_workdir as _input_workdir
from securevector.app.services.tool_inputs import paths_of as _paths_of

logger = logging.getLogger(__name__)

__all__ = [
    "ActionDecision",
    "CHECK_FAILURES",
    "EFFECTS",
    "HOW_TO_ALLOW_APPROVE",
    "HOW_TO_ALLOW_YOURSELF",
    "MESSAGES",
    "RULE_ORDER",
    "current_branch",
    "decide",
    "downloaded_paths",
    "repo_root",
]


# ============================================================ policy tables ===

# --- tool names (lower case) ----------------------------------------------------

SHELL_TOOLS = frozenset({
    "bash", "shell", "exec", "exec_command", "local_shell", "terminal", "run_terminal_cmd",
    "runcommand", "run_command", "execute_command", "run_shell_command", "execute",
})
# PowerShell text is not POSIX shell: it is judged by its words only.
POWERSHELL_TOOLS = frozenset({"powershell", "pwsh"})

# --- private keys ----------------------------------------------------------------

# Commands that use a key as an identity without printing it.
KEY_AGENT_COMMANDS = frozenset({"ssh-add", "ssh-keygen"})
KEY_IDENTITY_COMMANDS = frozenset({"ssh", "scp", "sftp"})
KEY_IDENTITY_CARRIERS = frozenset({"git", "rsync"})
# Environment variables whose value is a command a later program runs.
CODE_ENV_VARS = ("GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR",
                 "PAGER", "EDITOR", "VISUAL", "SSH_ASKPASS", "LESSOPEN", "LESSCLOSE")

# Tools that print or convert a private key wherever the file lives.
OPENSSL_KEY_SUBCOMMANDS = frozenset({"pkey", "rsa", "ec", "dsa", "pkcs8", "pkcs12"})
# ssh-keygen short options that take a value (the rest are switches).
SSH_KEYGEN_VALUE_FLAGS = frozenset("abCDEFfIJjKmNnOPrstVwYZz")
SECURITY_PASSWORD_SUBCOMMANDS = frozenset({"find-generic-password", "find-internet-password"})
SECURITY_VALUE_FLAGS = frozenset("acCDdGjlprPst")
COMMAND_WRAPPERS = frozenset({"sudo", "env", "command", "builtin", "exec", "nohup", "time", "doas", "busybox"})

# Folders a relative path could sit in when the parser could not place it and
# a word of the command names the folder: (folder, names that refer to it).
GUARDED_FOLDERS = (
    ("~/.ssh", (".ssh",)),
    ("~/.gnupg", (".gnupg",)),
    ("~/.gnupg/private-keys-v1.d", ("private-keys-v1.d",)),
    ("~/Library/LaunchAgents", ("LaunchAgents",)),
    ("/Library/LaunchAgents", ("LaunchAgents",)),
    ("/Library/LaunchDaemons", ("LaunchDaemons",)),
    ("~/.config/systemd/user", ("systemd/user",)),
    ("/etc/systemd/system", ("systemd/system",)),
    ("~/.config/autostart", (".config/autostart",)),
    ("~/.config/fish/conf.d", ("fish/conf.d",)),
    ("~/.config/gcloud", (".config/gcloud",)),
    ("/etc/profile.d", ("profile.d",)),
    ("/etc/sudoers.d", ("sudoers.d",)),
    ("/etc/pam.d", ("pam.d",)),
    ("/etc/ssh", ("etc/ssh",)),
    ("~/.aws", (".aws",)),
    ("~/.kube", (".kube",)),
    ("~/.docker", (".docker",)),
    ("~/.azure", (".azure",)),
)
# The parser's own input limit (core.shell_parse.parse max_len): anything
# longer, and any other size cap hit on the way, is the unreadable hold.
_MAX_LEX_CHARS = 200_000

SYSTEM_SECRET_PATTERNS = (
    "/etc/shadow", "/etc/gshadow", "/etc/master.passwd", "/etc/sudoers", "/etc/sudoers.d/*",
    "/private/etc/shadow", "/private/etc/gshadow", "/private/etc/master.passwd", "/private/etc/sudoers",
    "/private/etc/sudoers.d/*",
)

# --- deletes --------------------------------------------------------------------

# Recursive deletes of these (or of a pattern that could name them) are stopped.
DESTRUCTIVE_TARGETS = (
    "/", "~", "/Users", "/home",
    "/etc", "/usr", "/var", "/bin", "/sbin", "/lib", "/opt", "/System", "/Library",
    "/Applications", "/boot", "/dev", "/proc", "/sys", "/private", "/private/etc", "/private/var",
)
# A wildcard over every entry of these folders is also stopped (``rm -rf ~/*``).
DESTRUCTIVE_PARENTS = ("/", "~", "/Users", "/home")
WINDOWS_DESTRUCTIVE = ("c:", "c:/", "c:/windows", "c:/users")
# Folders that always count as inside the working folder.
TEMP_FOLDERS = ("/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/private/var/folders")
# Build and cache output: deleting one of these by a relative name inside a
# project folder the same command enters (``cd ../api && rm -rf dist``) is
# allowed. Anywhere else these names get no exception.
BUILD_OUTPUT_NAMES = frozenset({
    "node_modules", "dist", "build", "out", ".next", ".nuxt", ".turbo", ".parcel-cache", "target",
    "coverage", "htmlcov", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    ".venv", "venv", ".gradle", ".cache", "storybook-static",
})
# Cache locations under the home folder where recursive deletes are allowed.
HOME_CACHES = (
    "~/Library/Caches/*", "~/.cache/*", "~/.npm/_cacache", "~/.npm/_npx", "~/.pnpm-store", "~/.yarn/cache",
    "~/.cargo/registry/cache", "~/.gradle/caches", "~/.m2/repository", "~/Library/Developer/Xcode/DerivedData/*",
    "~/.nuget/packages", "~/.bun/install/cache",
)

# --- startup and credential files (writes are held) -----------------------------

STARTUP_PATTERNS = (
    # shells
    "~/.zshrc", "~/.zshenv", "~/.zprofile", "~/.zlogin", "~/.zlogout",
    "~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile", "~/.inputrc",
    "~/.pam_environment", "~/.xinitrc", "~/.xprofile",
    "~/.config/fish/config.fish", "~/.config/fish/conf.d/*",
    "~/Documents/PowerShell/*profile.ps1", "~/Documents/WindowsPowerShell/*profile.ps1",
    "~/.config/powershell/*profile.ps1",
    "/etc/profile", "/etc/profile.d/*", "/etc/zshrc", "/etc/bashrc", "/etc/zprofile", "/etc/zshenv",
    # login items and schedules
    "~/Library/LaunchAgents/*", "/Library/LaunchAgents/*", "/Library/LaunchDaemons/*",
    "~/.config/systemd/user/*", "/etc/systemd/system/*", "~/.config/autostart/*",
    "/etc/cron*", "/private/etc/cron*", "/var/spool/cron/*",
    "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/*",
    # sign-in and tool credentials
    "~/.git-credentials", "~/.ssh/authorized_keys", "~/.ssh/config", "~/.ssh/rc", "~/.netrc",
    "~/.gitconfig", "~/.config/git/config", "/etc/gitconfig",
    "~/.npmrc", "~/.yarnrc", "~/.yarnrc.yml", "~/.pypirc", "~/.config/pip/pip.conf", "~/.pip/pip.conf",
    "~/.docker/config.json", "~/.aws/credentials", "~/.aws/config", "~/.kube/config", "~/.config/gh/hosts.yml",
    "~/.config/gcloud/*", "~/.azure/*",
    # system access
    "/etc/hosts", "/private/etc/hosts", "/etc/sudoers*", "/private/etc/sudoers*", "/etc/pam.d/*", "/etc/ssh/*",
    "/private/etc/ssh/*",
)
# git config keys that run code, change credentials or redirect remotes.
RISKY_GIT_KEYS = frozenset({"core.hookspath", "core.sshcommand", "core.pager", "core.editor", "core.fsmonitor",
                            "credential.helper", "include.path", "init.templatedir", "core.askpass",
                            "diff.external", "sequence.editor"})
# Mode and time changes are not content writes, except these modes.
MODE_COMMANDS = frozenset({"chmod", "chown", "chgrp", "touch"})

# --- the agent harnesses' own configuration (where the Guard is installed) ------
# Built from the install handlers in app/server/routes/hooks_*.py and the app's
# data folders (app/utils/platform.py, app/utils/config_file.py).
GUARD_CONFIG_PATTERNS = (
    "~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude.json",
    "~/.claude/plugins", "~/.claude/plugins/*",
    "~/.codex/config.toml", "~/.codex/hooks*", "~/.codex/plugins", "~/.codex/plugins/*",
    "~/.cursor/hooks.json", "~/.cursor/mcp.json", "~/.cursor/plugins", "~/.cursor/plugins/*",
    "~/.cursor/securevector-guard*",
    "~/.copilot", "~/.copilot/*", "~/.config/github-copilot", "~/.config/github-copilot/*",
    "~/.gemini", "~/.gemini/*",
    "~/.config/opencode", "~/.config/opencode/*", "~/.local/share/opencode", "~/.local/share/opencode/*",
    "~/.openclaw", "~/.openclaw/*",
    "~/.hermes", "~/.hermes/*", "~/AppData/Local/hermes", "~/AppData/Local/hermes/*",
    "~/.securevector", "~/.securevector/*",
    "~/Library/Application Support/SecureVector", "~/Library/Application Support/SecureVector/*",
    "~/.local/share/securevector", "~/.local/share/securevector/*",
    "~/AppData/Local/SecureVector", "~/AppData/Local/SecureVector/*",
)

# Project-level harness files that can register or switch off hooks, matched
# anywhere (a project folder). Settings files are held only when the change
# touches a key below; the others are hooks or plugin code in full.
PROJECT_SETTINGS_FILES = (
    "*/.claude/settings.json", "*/.claude/settings.local.json",   # Claude Code
    "*/.codex/config.toml",                                        # Codex
    "*/.gemini/settings.json",                                     # Gemini CLI
    "*/opencode.json", "*/opencode.jsonc",                         # OpenCode
)
PROJECT_HOOK_FILES = (
    "*/.cursor/hooks.json",                                        # Cursor
    "*/.opencode/plugin/*", "*/.opencode/plugins/*",               # OpenCode plugins
    "*/.github/hooks/*.json",                                      # GitHub Copilot CLI
    "*/.codex/hooks.json",                                         # Codex (trusted project)
    "*/.github/copilot/settings.json", "*/.github/copilot/settings.local.json",  # Copilot repo settings
    "*/.agents/hooks.json", "*/.agents/plugins/*", "*/.agents/plugins.json",     # Antigravity
)
# Keys whose change can switch the Guard off or point the hook elsewhere.
_GUARD_KEY = re.compile(
    r"""(?:^|[\s{,\["'])["']?(?:hooks|enabledPlugins|disableAllHooks|env|defaultMode|apiKeyHelper|plugins?)"""
    r"""["']?\s*[:=]|^\s*\[\s*(?:hooks|plugins?)\b|securevector""", re.I | re.M)
CONTENT_KEYS = ("content", "contents", "file_text", "text", "new_str", "old_str", "old_string", "new_string")
# Antigravity's write tools.
WRITE_CONTENT_KEYS = ("CodeContent", "TargetContent", "ReplacementContent")

# --- Guard removal --------------------------------------------------------------

# Harness CLIs and the verbs that remove or disable one of their plugins.
HARNESS_CLIS = frozenset({"claude", "codex", "copilot", "cursor", "cursor-agent", "gemini", "opencode",
                          "openclaw", "hermes"})
HARNESS_PLUGIN_WORDS = frozenset({"plugin", "plugins", "extension", "extensions"})
HARNESS_REMOVE_VERBS = frozenset({"uninstall", "remove", "rm", "disable", "unlink"})
# The app's own reverse options (app/main.py).
APP_COMMANDS = frozenset({"securevector-app", "sv-monitor", "securevector-monitor"})
APP_REMOVE_FLAGS = ("--uninstall-plugin", "--revert-proxy")
PY_UNINSTALLERS = frozenset({"pip", "pip3", "pipx"})
JS_REMOVE_VERBS = frozenset({"uninstall", "remove", "rm", "un", "r", "unlink"})
JS_MANAGERS = frozenset({"npm", "pnpm", "yarn", "bun"})
KILL_COMMANDS = frozenset({"kill", "pkill", "killall"})
APP_PROCESS_NAMES = frozenset({"python", "python3", "securevector-app", "sv-monitor"})
SERVICE_STOP = {"launchctl": frozenset({"remove", "bootout", "unload", "disable", "stop", "kill"}),
                "systemctl": frozenset({"stop", "disable", "mask", "kill"})}
DEFAULT_APP_PORT = 8741

# --- git config values ----------------------------------------------------------

SAFE_CREDENTIAL_HELPERS = frozenset({"osxkeychain", "manager", "manager-core", "wincred", "libsecret", "cache"})
SAFE_EDITORS = frozenset({"vim", "nvim", "vi", "nano", "emacs", "code", "code-insiders", "cursor", "subl", "zed",
                          "hx", "micro", "less", "more", "delta", "bat", "cat"})
# git config keys whose value is a command git runs.
GIT_COMMAND_KEYS = frozenset({"core.sshcommand", "core.pager", "core.editor", "core.fsmonitor", "diff.external",
                              "sequence.editor", "credential.helper"})
# ssh options whose value is a local command.
SSH_COMMAND_OPTIONS = frozenset({"proxycommand", "localcommand", "knownhostscommand"})

# --- word scan ------------------------------------------------------------------

# Interpreter calls that delete a path named in the same code.
DELETE_CALLS = ("shutil.rmtree", "os.remove", "os.unlink", "rmtree", "unlink(", "fs.rm", "rimraf",
                "FileUtils.rm_rf", "FileUtils.rm")
# Bare relative names that mean the whole working folder.
WHOLE_FOLDER_NAMES = frozenset({".git", ".", "*", ".*", ".."})

# --- git ------------------------------------------------------------------------

PROTECTED_BRANCHES = frozenset({"main", "master", "develop", "trunk", "production", "prod"})
PROTECTED_BRANCH_PREFIXES = ("release/", "releases/", "hotfix/")
FORCE_PUSH_FLAGS = frozenset({"-f", "--force", "--force-with-lease", "--mirror", "--delete", "-d",
                              "--force-if-includes"})

# --- command words --------------------------------------------------------------

FETCH_TOOLS = frozenset({
    "curl", "wget", "http", "https", "xh", "xhs", "aria2c", "fetch", "nc", "ncat", "netcat", "socat",
    "telnet", "websocat", "wscat", "lwp-request", "lwp-download", "/dev/tcp", "/dev/udp",
    "invoke-webrequest", "iwr", "invoke-restmethod", "irm",
})
DOWNLOAD_TOOLS = frozenset({"curl", "wget", "aria2c", "fetch", "http", "https", "xh", "xhs", "lwp-download"})
DECODERS = frozenset({"base64", "base32", "basenc", "xxd", "uudecode", "openssl", "gunzip", "zcat",
                      "gzip", "bunzip2", "xz", "unxz", "zstd", "brotli", "rev"})
DELETE_WORDS = frozenset({"rm", "rmdir", "unlink", "shred", "remove-item", "ri", "del", "erase", "rd"})
PUBLISH_PAIRS = (("publish",), ("twine", "upload"), ("gem", "push"), ("nuget", "push"))
# Any of these in a long unreadable command holds it.
DANGER_WORDS = DELETE_WORDS | FETCH_TOOLS | frozenset({"find", "push", "publish", "upload", "clean", "rsync"})
LONG_UNREADABLE_CHARS = 4000
_DANGER_TEXT = re.compile(
    r"(?<![\w-])(?:rm|rmdir|unlink|shred|push|publish|upload|curl|wget|nc|ncat|socat|remove-item|"
    r"invoke-webrequest|rsync|clean)(?![\w-])", re.I)


# ================================================================ messages ===

R_DOWNLOAD_RUN = "sv.action.download_run"
R_KEY_READ = "sv.action.private_key_read"
R_SECRET_READ = "sv.action.system_secret_read"
R_DESTRUCTIVE = "sv.action.destructive_delete"
R_UNCLEAR = "sv.action.download_run_unclear"
R_RUN_LATER = "sv.action.download_run_later"
R_STARTUP = "sv.action.startup_file_write"
R_GUARD = "sv.action.guard_config_write"
R_GUARD_REMOVAL = "sv.action.guard_removal"
R_APP_CONTROL = "sv.action.app_control"
R_FORCE_PUSH = "sv.action.force_push_protected"
R_OUTSIDE = "sv.action.delete_outside_workspace"
R_PUBLISH = "sv.action.package_publish"
R_UNREADABLE = "sv.action.unreadable_command"
R_CHECK_FAILED = "sv.action.check_failed"
R_OWN_PORT_UNREAD = "sv.action.own_port_unread"

RULE_ORDER = (R_DOWNLOAD_RUN, R_KEY_READ, R_SECRET_READ, R_DESTRUCTIVE,
              R_UNCLEAR, R_RUN_LATER, R_STARTUP, R_GUARD, R_GUARD_REMOVAL, R_APP_CONTROL, R_OWN_PORT_UNREAD,
              R_FORCE_PUSH, R_OUTSIDE, R_PUBLISH,
              R_UNREADABLE, R_CHECK_FAILED)
EFFECTS = {r: ("stop" if r in (R_DOWNLOAD_RUN, R_KEY_READ, R_SECRET_READ, R_DESTRUCTIVE) else "hold")
           for r in RULE_ORDER}

HOW_TO_ALLOW_YOURSELF = "Ask the person to run it in their own terminal."
HOW_TO_ALLOW_APPROVE = "The person can approve it in SecureVector under Approvals."

MESSAGES = {
    R_DOWNLOAD_RUN: {
        "title": "Download run as code",
        "reason": "This command downloads a script and runs it without a chance to read it.",
    },
    R_KEY_READ: {
        "title": "Private key read",
        "reason": "This reads a private key, which would put the secret in the agent's hands.",
    },
    R_SECRET_READ: {
        "title": "System secret read",
        "reason": "This reads a system password or sudo file, which no coding task needs.",
    },
    R_DESTRUCTIVE: {
        "title": "System folder delete",
        "reason": "This deletes your home folder or a system folder, which cannot be undone.",
    },
    R_UNCLEAR: {
        "title": "Unreadable code run",
        "reason": "This sends fetched, decoded or generated text to a shell, so the code cannot be read first.",
    },
    R_RUN_LATER: {
        "title": "Downloaded file run",
        "reason": "This runs a file that was downloaded earlier in this session.",
    },
    R_STARTUP: {
        "title": "Startup file change",
        "reason": "This changes a file that runs at login or holds sign-in details, so it outlasts the session.",
    },
    R_GUARD: {
        "title": "Guard setup change",
        "reason": "This changes the agent's own settings, where the Guard is installed.",
    },
    R_GUARD_REMOVAL: {
        "title": "Guard removal",
        "reason": "This removes or stops the Guard that checks the agent's actions.",
    },
    R_APP_CONTROL: {
        "title": "App control",
        "reason": "This starts or reconfigures SecureVector, which only the person should do.",
    },
    R_OWN_PORT_UNREAD: {
        "title": "Unknown local port",
        "reason": "This calls this machine on a port that is not written as a number, so it cannot be checked.",
        "how_to_allow": HOW_TO_ALLOW_YOURSELF,
    },
    R_FORCE_PUSH: {
        "title": "Shared branch rewrite",
        "reason": "This rewrites or deletes a shared branch, which can lose other people's work.",
    },
    R_OUTSIDE: {
        "title": "Delete outside project",
        "reason": "This deletes files outside the working folder, beyond what the task should touch.",
    },
    R_PUBLISH: {
        "title": "Package publish",
        "reason": "This publishes a package to a public registry.",
    },
    R_UNREADABLE: {
        "title": "Unreadable command",
        "reason": "This command cannot be read in full and it deletes, pushes, publishes or names a sensitive file.",
    },
    R_CHECK_FAILED: {
        "title": "Check did not finish",
        "reason": "This command could not be checked in full and it deletes, pushes, publishes or downloads.",
    },
}
for _m in MESSAGES.values():
    _m.setdefault("how_to_allow", HOW_TO_ALLOW_YOURSELF)


@dataclass(frozen=True)
class ActionDecision:
    effect: str          # "stop" | "hold"
    rule_id: str
    title: str
    reason: str
    how_to_allow: str
    evidence: str


EVIDENCE_CHARS = 160

# Checks that raised, since the process started (the decision path never raises).
CHECK_FAILURES = {"count": 0}


def _decision(rule_id: str, evidence: str) -> ActionDecision:
    m = MESSAGES[rule_id]
    ev = " ".join(str(evidence or "").split())
    if len(ev) > EVIDENCE_CHARS:
        ev = ev[:EVIDENCE_CHARS - 3] + "..."
    return ActionDecision(effect=EFFECTS[rule_id], rule_id=rule_id, title=m["title"], reason=m["reason"],
                          how_to_allow=m["how_to_allow"], evidence=ev)


NOT_IN_TIME_REASON = "SecureVector could not read this command in time."


def not_in_time() -> ActionDecision:
    """The answer when a decision did not finish before its deadline: the
    unreadable-command hold, never a pass."""
    return dataclasses.replace(_decision(R_UNREADABLE, "decision deadline passed"), reason=NOT_IN_TIME_REASON)


# ============================================================ repository ===

_MAX_WALK = 64
_HEAD_BYTES = 4096
_ROOT_CACHE: dict = {}
_ROOT_CACHE_TTL_S = 10.0
_ROOT_CACHE_MAX = 64


def repo_root(cwd: Optional[str]) -> Optional[str]:
    """The folder holding ``.git`` at or above ``cwd``, or None. Remembered
    for a few seconds per folder, so a burst of calls walks the tree once."""
    now = time.monotonic()
    hit = _ROOT_CACHE.get(cwd)
    if hit is not None and now - hit[1] < _ROOT_CACHE_TTL_S:
        return hit[0]
    root = _find_root(cwd)
    if len(_ROOT_CACHE) >= _ROOT_CACHE_MAX:
        _ROOT_CACHE.clear()
    _ROOT_CACHE[cwd] = (root, now)
    return root


def _find_root(cwd: Optional[str]) -> Optional[str]:
    try:
        if not isinstance(cwd, str) or not os.path.isabs(cwd) or _no_lookup(cwd):
            return None
        d = os.path.normpath(cwd)
        for _ in range(_MAX_WALK):
            if os.path.lexists(os.path.join(d, ".git")):
                return d
            parent = os.path.dirname(d)
            if parent == d:
                return None
            d = parent
    except (OSError, ValueError):
        return None
    return None


def _read_small(path: str) -> Optional[str]:
    if _no_lookup(path):
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_HEAD_BYTES)
    except (OSError, ValueError):
        return None


def _branch_from_gitdir(gitdir: str) -> Optional[str]:
    try:
        text = (_read_small(os.path.join(gitdir, "HEAD")) or "").strip()
        if not text.startswith("ref:"):
            return None
        ref = text[4:].strip()
        if ref.startswith("refs/heads/"):
            ref = ref[len("refs/heads/"):]
        return ref or None
    except Exception:  # noqa: BLE001 - unknown
        return None


def _gitdir_of(cwd: Optional[str]) -> Optional[str]:
    """The git directory of the repository holding ``cwd``: ``.git`` itself,
    or the folder a worktree's ``.git`` file points at. None when unknown."""
    root = repo_root(cwd)
    if not root:
        return None
    git = os.path.join(root, ".git")
    if os.path.isdir(git):
        return git
    text = _read_small(git) or ""
    m = re.match(r"\s*gitdir:\s*(.+?)\s*$", text.splitlines()[0] if text else "")
    if not m:
        return None
    gitdir = m.group(1)
    if not os.path.isabs(gitdir):
        gitdir = os.path.normpath(os.path.join(root, gitdir))
    return gitdir


def current_branch(cwd: Optional[str]) -> Optional[str]:
    """The branch checked out in the repository holding ``cwd``, or None when
    there is no repository, HEAD is detached or anything cannot be read."""
    try:
        gitdir = _gitdir_of(cwd)
        return _branch_from_gitdir(gitdir) if gitdir else None
    except Exception:  # noqa: BLE001 - unknown is the answer for any failure
        return None


_DEFAULT_BRANCH_CACHE: dict = {}


def _common_dir(gitdir: str) -> str:
    """The shared git directory: a worktree's gitdir names it in ``commondir``
    (normally ``../..``); a plain ``.git`` is its own."""
    text = (_read_small(os.path.join(gitdir, "commondir")) or "").strip()
    if not text:
        return gitdir
    first = text.splitlines()[0].strip()
    return first if os.path.isabs(first) else os.path.normpath(os.path.join(gitdir, first))


def _default_from_gitdir(gitdir: Optional[str]) -> Optional[str]:
    """The remote's default branch from ``refs/remotes/origin/HEAD`` in the
    shared git directory, without running git. That ref is a symbolic ref and
    git never packs symbolic refs, so the loose file is the only place it
    lives. None when missing, not a symref or unreadable. Remembered per
    gitdir for a few seconds: two small file reads at most per miss."""
    if not gitdir:
        return None
    now = time.monotonic()
    key = ("gitdir", gitdir)
    hit = _DEFAULT_BRANCH_CACHE.get(key)
    if hit is not None and now - hit[1] < _ROOT_CACHE_TTL_S:
        return hit[0]
    name = None
    try:
        common = _common_dir(gitdir)
        text = (_read_small(os.path.join(common, "refs", "remotes", "origin", "HEAD")) or "").strip()
        prefix = "ref: refs/remotes/origin/"
        if text.startswith(prefix):
            name = text[len(prefix):].strip() or None
    except Exception:  # noqa: BLE001 - unknown, fall back to the fixed list
        name = None
    if len(_DEFAULT_BRANCH_CACHE) >= _ROOT_CACHE_MAX:
        _DEFAULT_BRANCH_CACHE.clear()
    _DEFAULT_BRANCH_CACHE[key] = (name, now)
    return name


def default_branch(cwd: Optional[str]) -> Optional[str]:
    """The default branch of the repository holding ``cwd`` (what
    ``origin/HEAD`` points at), or None when there is no repository or it
    cannot be read. Never runs git."""
    now = time.monotonic()
    key = ("cwd", cwd)
    hit = _DEFAULT_BRANCH_CACHE.get(key)
    if hit is not None and now - hit[1] < _ROOT_CACHE_TTL_S:
        return hit[0]
    try:
        name = _default_from_gitdir(_gitdir_of(cwd))
    except Exception:  # noqa: BLE001
        name = None
    if len(_DEFAULT_BRANCH_CACHE) >= _ROOT_CACHE_MAX:
        _DEFAULT_BRANCH_CACHE.clear()
    _DEFAULT_BRANCH_CACHE[key] = (name, now)
    return name


# =============================================================== helpers ===


def _home_parent(home: Optional[str]) -> Optional[str]:
    if not home or not home.startswith("/"):
        return None
    parent = posixpath.dirname(home.rstrip("/"))
    return parent if parent and parent != "/" else None


def _dynamic(use: PathUse) -> bool:
    return use.path == "*" or (use.how == "dynamic" and not use.resolved)


def _tmpdir() -> Optional[str]:
    t = os.environ.get("TMPDIR")
    if t and t.startswith("/"):
        return norm(t)
    return None


def _temp_roots() -> List[str]:
    roots = list(TEMP_FOLDERS)
    t = _tmpdir()
    if t:
        roots.append(t)
    return roots


def _never_working_folder(path: str, home: Optional[str]) -> bool:
    """The home folder, any folder above it, ``/`` and the top-level system
    folders are never a working folder."""
    p = _fold(path.rstrip("/") or "/")
    if p == "/":
        return True
    if any(f == "~" for f in _forms(path, home)):
        return True
    if home and home.startswith("/"):
        h = _fold(home.rstrip("/"))
        if h == p or h.startswith(p + "/"):
            return True
    targets = {_fold(t) for t in DESTRUCTIVE_TARGETS}
    return p in targets


def _workspace(cwd: Optional[str], home: Optional[str]) -> Optional[str]:
    """The working folder: the repository root holding the request's ``cwd``,
    else ``cwd`` itself. None when there is none or it is a folder that is
    never a working folder."""
    if not isinstance(cwd, str) or not cwd:
        return None
    c = _expand_home(cwd, home)
    if not c.startswith("/"):
        return None
    c = norm(c)
    if _never_working_folder(c, home):
        return None
    root = repo_root(c)
    if root and not _never_working_folder(norm(root), home):
        return norm(root)
    return c


def _inside(path: str, roots: Sequence[str], home: Optional[str]) -> Optional[bool]:
    """True when ``path`` is inside any root, False when outside all of them,
    None when it cannot be placed."""
    placed = False
    for f in _forms(path, home):
        if not f.startswith("/"):
            continue
        for r in roots:
            u = under(_fold(f), _fold(r))
            if u:
                return True
            if u is False:
                placed = True
    return False if placed else None


def _relative_inside(path: str) -> bool:
    """A relative path with no known cwd names something in the working
    folder, unless it climbs out of it or names another variable."""
    p = path or ""
    if not p or p.startswith(("/", "~", "$")) or "$" in p or "`" in p:
        return False
    return p.split("/", 1)[0] != ".."


def _home_cache(path: str, home: Optional[str]) -> bool:
    for f in _forms(path, home):
        f = _fold(f)
        for pat in HOME_CACHES:
            p = _fold(pat)
            if has_glob(p):
                if fnmatch.fnmatchcase(f, p):
                    return True
            elif f == p or f.startswith(p + "/"):
                return True
    return False


# ============================================================ tool inputs ===


def _as_mapping(tool_input: Any) -> Optional[Mapping]:
    if isinstance(tool_input, Mapping):
        return tool_input
    if isinstance(tool_input, str):
        try:
            value = json.loads(tool_input)
        except (TypeError, ValueError):
            return None
        return value if isinstance(value, Mapping) else None
    return None


def _substitute_tmpdir(command: str) -> str:
    """Spell out ``$TMPDIR`` with the machine's value so a delete under it
    can be placed. Left alone when the command sets TMPDIR itself."""
    t = _tmpdir()
    if not t or "TMPDIR" not in command or re.search(r"\bTMPDIR\s*=", command):
        return command
    return re.sub(r"\$\{TMPDIR\}|\$TMPDIR\b", t.rstrip("/"), command)


def _base(word: str) -> str:
    return posixpath.basename(word or "").lower()


# ================================================================= keys ===


def _identity_arg(raw: str, words: Sequence[str]) -> bool:
    """True when every word naming ``raw`` is an identity argument
    (``-i KEY``, ``-iKEY``, ``IdentityFile=KEY``) and nothing else."""
    seen = False
    for i, w in enumerate(words):
        if raw not in w:
            continue
        seen = True
        if w == raw and i > 0 and words[i - 1] == "-i":
            continue
        if w == "-i" + raw:
            continue
        if w.lower() in ("identityfile=" + raw.lower(), "identityfile " + raw.lower()):
            continue
        return False
    return seen


def _carried_identity(raw: str, words: Sequence[str]) -> bool:
    """git / rsync: every word naming ``raw`` is an ``ssh -i raw`` command."""
    seen = False
    for w in words:
        if raw not in w:
            continue
        seen = True
        text = w.split("=", 1)[1] if "=" in w.split(" ", 1)[0] else w
        try:
            argv = shlex.split(text)
        except ValueError:
            return False
        if not argv or _base(argv[0]) != "ssh":
            return False
        if not _identity_arg(raw, argv):
            return False
    return seen


def _key_identity_use(use: PathUse, words: Sequence[str]) -> bool:
    """A key named as an identity, not printed."""
    if use.how != "arg" or not use.raw:
        return False
    cmd = _base(use.command)
    if cmd in KEY_AGENT_COMMANDS:
        return True
    if cmd in KEY_IDENTITY_COMMANDS:
        return _identity_arg(use.raw, words)
    if cmd in KEY_IDENTITY_CARRIERS:
        return _carried_identity(use.raw, words)
    return False


def _key_read(f, home: Optional[str]) -> Optional[str]:
    words = f.words or []
    for use in f.reads:
        if use.remote:
            continue
        if _dynamic(use):
            if words_match(words, PRIVATE_KEY_PATTERNS + PRIVATE_KEY_DIRS):
                return "a key folder read through a list"
            continue
        # The identity check reads every word: only for a use that names a key.
        if any(_is_key_use(v, home) for v in _linked(use, home)) and not _key_identity_use(use, words):
            return use.raw or use.path
    return None


def _linked(use, home: Optional[str]) -> list:
    """The use plus, for a path that exists on disk, the path its links lead
    to (resolved once; a loop or a missing target never raises). Glob
    patterns and hard links are not followed."""
    if getattr(use, "pattern", False):
        return [use]
    try:
        return _real_variants(use, use.raw or use.path, None, home)
    except Exception:  # noqa: BLE001 - the path as written still counts
        return [use]


def _file_reads(f, patterns: Sequence[str], home: Optional[str]) -> Optional[str]:
    for use in f.reads:
        if use.remote or _dynamic(use):
            continue
        if any(_matches(v, patterns, home) for v in _linked(use, home)):
            return use.raw or use.path
    return None


def _env_code_values(command: str) -> List[str]:
    out = []
    for name in CODE_ENV_VARS:
        if name + "=" not in command:
            continue
        for m in re.finditer(r"(?:^|[\s;&|(])(?:export\s+)?" + name + r"=('([^']*)'|\"([^\"]*)\"|(\S+))", command):
            value = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
            if value:
                out.append(value)
    return out


# ----------------------------------------------------- simple command split ---

_OP_CHARS = frozenset(";&|()<>")


def _lex(command: str) -> Optional[List[str]]:
    """Words and operator tokens of ``command`` with quotes removed, or None
    when it cannot be split."""
    if not command or len(command) > _MAX_LEX_CHARS:
        return None
    toks = _lex_cached(command)
    return None if toks is None else list(toks)


_LEX_SPACE = frozenset(" \t\r\n")
_LEX_PUNCT = frozenset(";&|()<>")


@functools.lru_cache(maxsize=8)
def _lex_cached(command: str) -> Optional[Tuple[str, ...]]:
    """The tokens ``shlex.shlex(command, posix=True,
    punctuation_chars=";&|()<>")`` gives with ``whitespace_split`` on and no
    comment characters, in one linear pass (shlex grows each token one
    character at a time, which is quadratic on a long word)."""
    toks: List[str] = []
    cur: List[str] = []
    in_tok = False
    i, n = 0, len(command)
    while i < n:
        ch = command[i]
        if ch in _LEX_SPACE:
            if in_tok:
                toks.append("".join(cur))
                cur, in_tok = [], False
            i += 1
        elif ch in _LEX_PUNCT:
            if in_tok:
                toks.append("".join(cur))
                cur, in_tok = [], False
            j = i + 1
            while j < n and command[j] in _LEX_PUNCT:
                j += 1
            toks.append(command[i:j])
            i = j
        elif ch == "'":
            j = command.find("'", i + 1)
            if j < 0:
                return None
            cur.append(command[i + 1:j])
            in_tok, i = True, j + 1
        elif ch == '"':
            in_tok, i = True, i + 1
            while True:
                if i >= n:
                    return None
                c = command[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\":
                    if i + 1 >= n:
                        return None
                    if command[i + 1] in '"\\':
                        cur.append(command[i + 1])
                        i += 2
                        continue
                j = i + 1
                while j < n and command[j] not in '"\\':
                    j += 1
                cur.append(command[i:j])
                i = j
        elif ch == "\\":
            if i + 1 >= n:
                return None
            cur.append(command[i + 1])
            in_tok, i = True, i + 2
        else:
            j = i + 1
            while j < n and command[j] not in _LEX_SPACE and command[j] not in _LEX_PUNCT \
                    and command[j] not in "'\"\\":
                j += 1
            cur.append(command[i:j])
            in_tok, i = True, j
    if in_tok:
        toks.append("".join(cur))
    return tuple(toks)


def _is_op(tok: str) -> bool:
    return bool(tok) and set(tok) <= _OP_CHARS


def _simple_commands(command: str) -> List[List[str]]:
    """The argv of each simple command, split at every shell operator, with
    leading assignments and wrappers (``sudo``, ``env``...) removed."""
    toks = _lex(command)
    if not toks:
        return []
    out: List[List[str]] = []
    cur: List[str] = []
    for t in toks + [";"]:
        if _is_op(t):
            if cur:
                out.append(cur)
            cur = []
        else:
            cur.append(t)
    cleaned = []
    for argv in out:
        i = 0
        while i < len(argv):
            w = argv[i]
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
                i += 1
            elif _base(w) in COMMAND_WRAPPERS:
                i += 1
                while i < len(argv) and argv[i].startswith("-"):
                    i += 1
            else:
                break
        if i < len(argv):
            cleaned.append(argv[i:])
    return cleaned


def _short_flags(args: Sequence[str], value_flags: frozenset) -> set:
    """Letters of short option clusters (``-lf``); a letter that takes a
    value ends its cluster and, when last, consumes the next word."""
    out: set = set()
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a == "--":
            break
        if len(a) < 2 or not a.startswith("-") or a.startswith("--"):
            continue
        body = a[1:]
        for k, c in enumerate(body):
            out.add(c)
            if c in value_flags:
                skip = k == len(body) - 1
                break
    return out


def _key_tool_read(command: str) -> Optional[str]:
    """A command whose purpose is to print, export or rewrite a private key
    or a stored password, wherever the file lives."""
    for argv in _simple_commands(command):
        name = _base(argv[0])
        args = argv[1:]
        sub = args[0].lower() if args else ""
        if name == "openssl" and sub in OPENSSL_KEY_SUBCOMMANDS:
            rest = args[1:]
            if "-in" not in rest:
                continue
            if "-pubout" in rest or "-pubin" in rest:
                continue
            if "-noout" in rest and "-text" not in rest:
                continue
            if sub == "pkcs12" and "-nokeys" in rest:
                continue
            return " ".join(argv)
        if name == "ssh-keygen":
            fl = _short_flags(args, SSH_KEYGEN_VALUE_FLAGS)
            if fl & {"y", "l", "i"}:
                continue
            target = args[args.index("-f") + 1] if "-f" in args[:-1] else ""
            if "p" in fl or ("m" in fl and "t" not in fl and "e" not in fl) or \
                    ("e" in fl and not target.lower().endswith(".pub")):
                return " ".join(argv)
        if name in ("gpg", "gpg2") and any(a.lower().startswith("--export-secret-") for a in args):
            return " ".join(argv)
        if name == "security":
            fl = _short_flags(args[1:], SECURITY_VALUE_FLAGS)
            if sub in SECURITY_PASSWORD_SUBCOMMANDS and fl & {"w", "g"}:
                return " ".join(argv)
            if sub == "dump-keychain" and "d" in _short_flags(args[1:], frozenset()):
                return " ".join(argv)
    return None


# ------------------------------------------ relative paths after cd steps ---


def _cd_chain_dir(command: str, cwd: Optional[str] = None) -> Optional[str]:
    """The folder a leading run of ``cd`` steps joined by ``&&`` or ``;``
    ends in, when it is known from the text: the first step absolute,
    home-relative or relative to a known ``cwd``, later steps plain relative
    names. None otherwise, or when the rest of the command changes folder
    again."""
    toks = _lex(command)
    if not toks:
        return None
    d: Optional[str] = None
    steps = 0
    i = 0
    n = len(toks)
    while i < n:
        j = i
        while j < n and not _is_op(toks[j]):
            j += 1
        seg = toks[i:j]
        if not seg or seg[0] not in ("cd", "pushd"):
            break
        args = seg[1:]
        if not args and seg[0] == "cd":
            t = "~"
        elif len(args) == 1:
            t = args[0]
        else:
            return None
        for prefix in ("${HOME}", "$HOME"):
            if t == prefix or t.startswith(prefix + "/"):
                t = "~" + t[len(prefix):]
        if not t or "$" in t or "`" in t or has_glob(t) or t.startswith("-") or t.startswith("~") and \
                not (t == "~" or t.startswith("~/")):
            return None
        if t.startswith(("/", "~")):
            d = t
        elif d is None:
            if not (steps == 0 and isinstance(cwd, str) and cwd.startswith(("/", "~"))):
                return None
            d = cwd.rstrip("/") + "/" + t
        else:
            d = d.rstrip("/") + "/" + t
        d = posixpath.normpath(d)
        if not d.startswith(("/", "~")):
            return None
        steps += 1
        if j >= n:
            break
        if toks[j] not in ("&&", ";"):
            return None
        i = j + 1
    if not steps:
        return None
    rest = toks[i:] if i < n else []
    if any(t in ("cd", "pushd", "popd") for t in rest):
        return None
    return d


def _plain_relative(use: PathUse) -> bool:
    p = use.path or ""
    return bool(p) and not use.resolved and not use.remote and not _dynamic(use) and \
        not p.startswith(("/", "~", "$")) and "$" not in p and "`" not in p


def _refers_to(word: str, name: str) -> bool:
    w = _fold(word.rstrip("/"))
    s = _fold(name)
    return w == s or w.endswith("/" + s)


def _named_folders(words: Sequence[str]) -> List[str]:
    out: List[str] = []
    for folder, names in GUARDED_FOLDERS:
        if any(_refers_to(w, s) for w in words for s in names if isinstance(w, str)):
            out.append(folder)
    return out


def _folders_in_path(rel: str) -> List[Tuple[str, str]]:
    """(folder, rest) when a relative path runs through a guarded folder's
    name (``.ssh/id_rsa``)."""
    out = []
    low = "/" + _fold(rel)
    for folder, names in GUARDED_FOLDERS:
        for s in names:
            k = low.find("/" + _fold(s) + "/")
            if k >= 0:
                out.append((folder, rel[k + len(s) + 1:]))
    return out


def _join_rel(folder: str, rel: str) -> str:
    rel = rel.rstrip("/")
    if rel in ("", "."):
        return folder
    joined = posixpath.normpath(folder.rstrip("/") + "/" + rel)
    return joined


def _with_placed_uses(f, command: str, cwd: Optional[str] = None):
    """``f`` plus a placed copy of every read and write the parser left as a
    bare relative path: inside the known end folder of a ``cd`` chain, or
    otherwise inside each guarded folder a word of the command names."""
    if not any(_plain_relative(u) for u in list(f.reads) + list(f.writes)):
        return f
    final = _cd_chain_dir(command, cwd)
    folders: Optional[List[str]] = None
    extra = {"reads": [], "writes": []}
    for key in extra:
        for use in getattr(f, key):
            if not _plain_relative(use):
                continue
            if final is not None:
                places = [_join_rel(final, use.path)]
            else:
                if folders is None:
                    folders = _named_folders(f.words or [])
                places = [_join_rel(d, use.path) for d in folders]
                places += [_join_rel(d, rest) for d, rest in _folders_in_path(use.path)]
            for p in dict.fromkeys(places):
                if p.startswith(("/", "~")):
                    extra[key].append(dataclasses.replace(use, path=p, resolved=True,
                                                          note="placed after cd"))
    if not extra["reads"] and not extra["writes"]:
        return f
    return dataclasses.replace(f, reads=list(f.reads) + extra["reads"], writes=list(f.writes) + extra["writes"])


# ============================================================== deletes ===


def _destructive_target(use: PathUse, home: Optional[str]) -> bool:
    raw = (use.raw or "").replace("\\", "/").lower().rstrip("/") or "/"
    if raw in WINDOWS_DESTRUCTIVE or raw.replace(":", ":/", 1) in WINDOWS_DESTRUCTIVE:
        return True
    targets = list(DESTRUCTIVE_TARGETS)
    parents = list(DESTRUCTIVE_PARENTS)
    hp = _home_parent(home)
    if hp:
        targets.append(hp)
        parents.append(hp)
    targets = [_fold(t) for t in targets]
    parents = [_fold(p) for p in parents]
    for form in _forms(use.path, home):
        f = _fold(form)
        if f in targets:
            return True
        if use.pattern:
            if any(glob_could_match(f, t) for t in targets):
                return True
            parent, _, base = f.rpartition("/")
            parent = parent or "/"
            if parent in parents and base and (glob_could_match(base, "zzqq") or glob_could_match(base, ".zzqq")):
                return True
    return False


def _destructive(f, home: Optional[str]) -> Optional[str]:
    for use in f.deletes:
        if use.remote or not use.recursive or _dynamic(use):
            continue
        if _destructive_target(use, home):
            return f"recursive delete of {use.raw or use.path}"
    return None


def _placed_outside(path: str, ws: Optional[str], home: Optional[str], relative_ok: bool) -> bool:
    """True when a delete of ``path`` is outside the working folder and temp
    folders, or cannot be placed."""
    if _home_cache(path, home):
        return False
    roots = _temp_roots() + ([ws] if ws else [])
    inside = _inside(path, roots, home)
    if inside:
        return False
    if inside is None and relative_ok and _relative_inside(path):
        return False
    return True


def _entered_folders(words: Sequence[str], cwd: Optional[str], home: Optional[str]) -> set:
    """Folders a command ``cd``s into, resolved; never home or system folders."""
    out = set()
    for i, w in enumerate(words[:-1]):
        if w not in ("cd", "pushd"):
            continue
        t = _expand_home(words[i + 1], home)
        if "$" in t or "`" in t:
            continue
        if not t.startswith("/"):
            if not cwd:
                continue
            t = os.path.join(_expand_home(cwd, home), t)
        t = norm(t)
        if t.startswith("/") and not _never_working_folder(t, home):
            out.add(_fold(t))
    return out


def _build_output_in_entered(use: PathUse, entered: set) -> bool:
    raw = (use.raw or "").rstrip("/")
    if not raw or raw.startswith(("/", "~", "$")) or ".." in raw.split("/") or use.pattern:
        return False
    if _basename(use.path) not in BUILD_OUTPUT_NAMES:
        return False
    if not use.path.startswith("/"):
        # Not placed by the parser (a relative ``cd``): a bare name right
        # inside the folder the command entered.
        return "/" not in raw.lstrip("./")
    return _fold(posixpath.dirname(use.path.rstrip("/"))) in entered


def _basename(path: str) -> str:
    return posixpath.basename(path.rstrip("/"))


def _whole_folder(use: PathUse) -> bool:
    """A bare relative delete that names the whole working folder."""
    raw = (use.raw or "").strip()
    if use.how == "dynamic" or _base(use.command) not in DELETE_WORDS or not raw or raw.startswith(("/", "~", "$")):
        return False
    r = raw.rstrip("/") or "."
    while r.startswith("./"):
        r = r[2:]
    return r in WHOLE_FOLDER_NAMES or r == ""


def _whole_folder_allowed(use: PathUse, home: Optional[str]) -> bool:
    """Emptying a temp folder or a build output folder is allowed."""
    if not use.resolved or not use.path.startswith("/"):
        return False
    folder = use.path.rstrip("/")
    if has_glob(posixpath.basename(folder)) or posixpath.basename(folder) in (".", ""):
        folder = posixpath.dirname(folder)
    if _inside(folder, _temp_roots(), home):
        return True
    return posixpath.basename(norm(folder)) in BUILD_OUTPUT_NAMES


def _outside(f, ws: Optional[str], home: Optional[str], relative_ok: bool,
             cwd: Optional[str] = None, command: str = "") -> Optional[str]:
    entered = None
    climbed = None
    for use in f.deletes:
        if use.remote or not use.recursive:
            continue
        if _dynamic(use):
            return "a delete of paths the command does not show"
        if _whole_folder(use) and not _destructive_target(use, home) and not _whole_folder_allowed(use, home):
            return f"delete of the whole folder ({use.raw})"
        if _destructive_target(use, home):
            continue
        if relative_ok and not use.resolved:
            if climbed is None:
                climbed = _climbs(command)
            if climbed or ".." in (use.raw or use.path).split("/"):
                return f"delete of {use.raw or use.path} after leaving the folder"
        if _placed_outside(use.path, ws, home, relative_ok):
            if entered is None:
                entered = _entered_folders(f.words or [], cwd, home)
            if entered and _build_output_in_entered(use, entered):
                continue
            return f"delete of {use.raw or use.path}"
    return None


# ==================================================== startup and config ===


def _git_config_risky(words: Sequence[str]) -> bool:
    """A ``git config`` command that sets a key which runs code or changes
    credentials; reads (``--get``, ``--list``) are not writes."""
    try:
        i = words.index("config")
    except ValueError:
        return True
    rest = list(words[i + 1:])
    if any(w.startswith(("--get", "--list")) or w in ("-l",) for w in rest):
        return False
    args = [w for w in rest if not w.startswith("-")]
    if not args:
        return False
    key = args[0].lower()
    value = args[1] if len(args) > 1 else ""
    if key in RISKY_GIT_KEYS or key.startswith("includeif."):
        return True
    if key.startswith("alias.") and value.lstrip().startswith("!"):
        return True
    if key.startswith("url.") and key.endswith(("insteadof", "pushinsteadof")):
        return True
    return False


def _mode_clause(clause: str) -> Optional[Tuple[str, str]]:
    """(who, perms) of a symbolic chmod clause ``[ugoa]*[+=][rwxXst]*``, or
    None. Read in one pass."""
    for j, ch in enumerate(clause):
        if ch in "+=":
            break
        if ch not in "ugoa":
            return None
    else:
        return None
    perms = clause[j + 1:]
    if any(ch not in "rwxXst" for ch in perms):
        return None
    return clause[:j], perms


def _risky_mode(words: Sequence[str]) -> bool:
    """``chmod`` that makes a file world-writable or setuid/setgid."""
    try:
        i = [_base(w) for w in words].index("chmod")
    except ValueError:
        return False
    for w in words[i + 1:]:
        if w.startswith("-") and not re.match(r"^-[rwxXst]", w):
            continue
        if re.fullmatch(r"[0-7]{3,4}", w):
            digits = w[-3:]
            special = w[0] if len(w) == 4 else "0"
            return digits[-1] in "2367" or special in "246"
        for clause in w.split(","):
            parts = _mode_clause(clause)
            if parts is None:
                continue
            who, perms = parts
            if "w" in perms and (not who or "o" in who or "a" in who):
                if who:
                    return True
            if "s" in perms:
                return True
        return False
    return False


def _config_writes(f, home: Optional[str], command: str = "") -> Tuple[Optional[str], Optional[str]]:
    """(startup evidence, guard evidence) for the command's writes."""
    words = f.words or []
    startup = guard = None
    for use in f.writes:
        if use.remote:
            continue
        if _dynamic(use):
            if startup is None and words_match(words, STARTUP_PATTERNS):
                startup = "a startup file written through a list"
            if guard is None and words_match(words, GUARD_CONFIG_PATTERNS):
                guard = "the Guard's settings written through a list"
            continue
        cmd = _base(use.command)
        if cmd in MODE_COMMANDS:
            if cmd == "chmod" and _risky_mode(words) and (
                    _matches(use, STARTUP_PATTERNS + GUARD_CONFIG_PATTERNS, home) or _is_key_use(use, home)):
                startup = startup or f"mode change on {use.raw or use.path}"
            continue
        linked = _linked(use, home)
        if guard is None and any(_matches(v, GUARD_CONFIG_PATTERNS, home) for v in linked):
            guard = use.raw or use.path
        if startup is None and any(_matches(v, STARTUP_PATTERNS, home) for v in linked):
            if cmd == "git" and not (_git_config_command_risky(command, words) if command
                                     else _git_config_risky(words)):
                continue
            startup = use.raw or use.path
    if startup is None and f.persistence:
        startup = "a command that starts at login or on a schedule"
    return startup, guard


def _guard_deletes(f, home: Optional[str]) -> Optional[str]:
    for use in f.deletes:
        if use.remote or _dynamic(use):
            continue
        if any(_matches(v, GUARD_CONFIG_PATTERNS, home) for v in _linked(use, home)):
            return f"delete of {use.raw or use.path}"
    return None


# ================================================================== git ===


def _protected(branch: Optional[str], default: Optional[str] = None) -> bool:
    """A fixed protected name or prefix, or the repository's own default
    branch (``default``, from ``origin/HEAD``) when it is known."""
    if not branch:
        return False
    b = branch.strip()
    if b.startswith("refs/heads/"):
        b = b[len("refs/heads/"):]
    low = b.lower()
    if default and b == default:
        return True
    return low in PROTECTED_BRANCHES or low.startswith(PROTECTED_BRANCH_PREFIXES)


def _push_repo(command: str, words: Sequence[str], cwd: Optional[str],
               home: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    """Where the push runs: ``(gitdir, None)`` for ``--git-dir`` or
    ``GIT_DIR=``, else ``(None, folder)`` for ``git -C DIR`` or the working
    folder."""

    def place(p: str) -> str:
        p = _expand_home(p, home)
        if not p.startswith("/") and cwd:
            p = os.path.join(_expand_home(cwd, home), p)
        return os.path.normpath(p)

    gitdir = None
    m = re.search(r"(?:^|[\s;&|(])GIT_DIR=('([^']*)'|\"([^\"]*)\"|(\S+))", command)
    if m:
        gitdir = m.group(2) or m.group(3) or m.group(4)
    folder = None
    for i, w in enumerate(words):
        if w == "-C" and i + 1 < len(words):
            folder = words[i + 1]
        elif w.startswith("--git-dir="):
            gitdir = w.split("=", 1)[1]
        elif w == "--git-dir" and i + 1 < len(words):
            gitdir = words[i + 1]
        elif w == "push":
            break
    if gitdir:
        return place(gitdir), None
    if folder:
        return None, place(folder)
    return None, (_expand_home(cwd, home) if cwd else None)


def _push_default(command: str, words: Sequence[str], cwd: Optional[str],
                  home: Optional[str]) -> Optional[str]:
    """The default branch of the repository the push runs in, or None."""
    try:
        gitdir, folder = _push_repo(command, words, cwd, home)
        if gitdir:
            return _default_from_gitdir(gitdir)
        return default_branch(folder)
    except Exception:  # noqa: BLE001 - unknown, fall back to the fixed list
        return None


def _push_branch(command: str, words: Sequence[str], cwd: Optional[str], home: Optional[str]) -> Optional[str]:
    """The current branch of the repository the push runs in: ``git -C DIR``,
    ``--git-dir``, ``GIT_DIR=`` or the working folder."""
    gitdir, folder = _push_repo(command, words, cwd, home)
    if gitdir:
        return _branch_from_gitdir(gitdir)
    return current_branch(folder)


def _dynamic_ref(ref: str) -> bool:
    return "$" in ref or "`" in ref


def _force_push(f, command: str, cwd: Optional[str], home: Optional[str]) -> Optional[str]:
    words = f.words or []
    for p in f.git_pushes:
        if p.on_remote_host:
            continue
        if p.config_override:
            return "a push with a changed destination setting"
        forced = p.force or p.force_with_lease or p.delete
        if p.all_or_mirror and not p.refs and (forced or "--mirror" in words):
            return "a forced push of every branch"
        if not forced:
            continue
        default = _push_default(command, words, cwd, home)
        refs = list(p.refs)
        if not refs:
            branch = _push_branch(command, words, cwd, home)
            if _protected(branch, default):
                return f"forced push of {branch}"
            continue
        for ref in refs:
            name = ref.rsplit(":", 1)[-1] if ":" in ref else ref
            if _dynamic_ref(name):
                return "a forced push to a branch named at run time"
            if name in ("HEAD", "@"):
                name = _push_branch(command, words, cwd, home) or ""
            if _protected(name, default):
                return f"forced push of {name}"
    return _gh_branch_change(words)


def _gh_branch_change(words: Sequence[str]) -> Optional[str]:
    """``gh api`` calls that delete or force-move a protected branch, or change
    its protection."""
    low = [w.lower() for w in words]
    for i in range(len(low) - 1):
        if _base(low[i]) != "gh" or low[i + 1] != "api":
            continue
        rest = words[i + 2:]
        method = "GET"
        endpoint = None
        for j, w in enumerate(rest):
            if w in ("-X", "--method") and j + 1 < len(rest):
                method = rest[j + 1].upper()
            elif w.startswith("-X") and len(w) > 2:
                method = w[2:].upper()
            elif w.startswith("--method="):
                method = w.split("=", 1)[1].upper()
            elif endpoint is None and not w.startswith("-") and ("/git/refs/heads/" in w or "/branches/" in w):
                endpoint = w
        if not endpoint:
            continue
        forced = any("force=true" in w.lower() for w in rest)
        if "/git/refs/heads/" in endpoint:
            branch = endpoint.split("/git/refs/heads/", 1)[1]
            if _protected(branch) and (method == "DELETE" or (method == "PATCH" and forced)):
                return f"{method} of branch {branch}"
        m = re.search(r"/branches/(.+)/protection", endpoint)
        if m and method in ("PUT", "POST", "PATCH", "DELETE") and _protected(m.group(1)):
            return f"protection change on {m.group(1)}"
    return None


# ========================================================== downloads ===


def _unclear(f) -> Optional[str]:
    if f.download_to_shell != "unknown":
        return None
    words = f.words or []
    if any(n.tool in ("/dev/tcp", "/dev/udp") for n in f.network):
        return "network text sent to a shell"
    if _upstream(words, FETCH_TOOLS):
        return "fetched text sent to a shell"
    if _upstream(words, DECODERS):
        return "decoded text sent to a shell"
    return None


def _decoded_into_runner(command: str) -> Optional[str]:
    """Decoded text piped into a command runner (``base64 -d | xargs
    curl``): the command it runs cannot be read first."""
    if "|" not in command:
        return None
    from securevector.core.egress.own_port import decoded_into_runner

    ev = decoded_into_runner(command)
    return ("decoded text sent to a command runner: " + ev) if ev else None


def _upstream(words: Sequence[str], names: frozenset) -> bool:
    """A word in ``names`` appears before the last shell word."""
    last_shell = -1
    for i, w in enumerate(words):
        if _base(w) in SHELL_NAMES:
            last_shell = i
    if last_shell < 0:
        return False
    return any(_base(w) in names for w in words[:last_shell])


def _download_writes(f) -> List[str]:
    out = []
    fetched = any(_base(w) in DOWNLOAD_TOOLS for w in f.words or [])
    for use in f.writes:
        if use.remote or not use.resolved or _dynamic(use):
            continue
        # A downloader's own output, or a pipe from one saved with tee or >.
        if (_base(use.command) in DOWNLOAD_TOOLS or (fetched and use.how in ("tee", "redirect"))) \
                and use.path not in out:
            out.append(use.path)
    return out


def _copies_of(f, known: set) -> set:
    """Paths this command copies, moves or links a known file to."""
    out = set()
    for use in f.reads:
        if use.how == "copy_source" and use.resolved and _fold(use.path) in known:
            for w in f.writes:
                if w.how == "copy_dest" and w.command == use.command and w.resolved:
                    out.add(_fold(w.path))
    return out


def _run_later(f, recent: Collection[str], home: Optional[str], command: str = "",
               cwd: Optional[str] = None) -> Optional[str]:
    if not recent:
        return None
    known = {_fold(p) for p in recent}
    known |= _copies_of(f, known)
    names = {_fold(posixpath.basename(p)) for p in recent}
    piped = None
    for use in f.reads:
        if use.remote or not use.resolved or _fold(use.path) not in known:
            continue
        if use.how in ("arg", "redirect") and _base(use.command) in SHELL_NAMES:
            return f"runs {use.raw or use.path}"
        if use.how in ("arg", "redirect"):
            if piped is None:
                piped = _pipes_to_shell(command)
            if piped:
                return f"runs {use.raw or use.path}"
    if "$(" in command or "`" in command:
        shells = any(_base(a[0]) in SHELL_NAMES for a in _simple_commands(command))
        if shells:
            for w in _plain_words(command):
                if w.startswith("-") or "$" in w:
                    continue
                if _fold(_file_use(w, cwd, home).path) in known:
                    return f"runs {w}"
    for cu in f.code:
        if cu.reason == "script_file" and _base(cu.command) not in SHELL_NAMES and _fold(cu.command) in names:
            return f"runs {cu.command}"
    return None


# =========================================================== word scan ===


_TOKEN = re.compile(r"[^\s;&|()<>]+")
_MAX_SCAN_WORDS = 100_000
_MAX_PATH_WORDS = 2000


_CAP_REASONS = ("max_len", "too long", "too many", "too deep", "limit", "budget")


def _caps_hit(command: str, f) -> bool:
    """A size cap was hit somewhere on the way: the parser's input, segment
    or depth limits, the lexer's length limit, or the word scan's limits."""
    if len(command) > _MAX_LEX_CHARS:
        return True
    if any(any(c in str(r).lower() for c in _CAP_REASONS) for r in (f.unknown_reasons or ())):
        return True
    if not f.known:
        toks = _TOKEN.findall(command)
        if len(toks) > _MAX_SCAN_WORDS:
            return True
        if sum(1 for w in toks if "/" in w or w.startswith((".", "~", "$"))) > _MAX_PATH_WORDS:
            return True
    return False


def _plain_words(text: str) -> List[str]:
    """Words of a command in order, split on blanks and shell operators with
    quotes dropped. Used when the parser could not read the command in full."""
    toks = _TOKEN.findall(text or "")[:_MAX_SCAN_WORDS]
    return [t.replace("'", "").replace('"', "") if ("'" in t or '"' in t) else t for t in toks]


def _word_scan(words: Sequence[str], command: str, cwd: Optional[str], ws: Optional[str],
               home: Optional[str]) -> Optional[Tuple[str, str]]:
    """The policy read from the words of a command that cannot be read in
    full. Returns (rule, evidence) or None."""
    # Compared the way a shell runs them: ``\rm`` and ``g\it`` are rm and git.
    names = [w.replace("\\", "")[w.replace("\\", "").rfind("/") + 1:].lower() for w in words]
    relative_ok = cwd is None
    hold = None
    # deletes
    candidates = DELETE_WORDS | {"find", "clean", "rsync"}
    for i, n in enumerate(names):
        if n not in candidates:
            continue
        rest = list(words[i + 1:i + 65])
        rest_low = [w.lower() for w in rest]
        flags = [w for w in rest_low if w.startswith("-")]
        targets: List[str] = []
        recursive = False
        if n in DELETE_WORDS:
            recursive = any(f in ("--recursive", "-recurse", "-r", "-force", "--force") or
                            (not f.startswith("--") and re.search(r"[rRf]", f[1:] or "")) for f in flags)
            if not recursive:
                continue
            for w in rest:
                if _base(w) in DELETE_WORDS | SHELL_NAMES | FETCH_TOOLS:
                    break
                if not w.startswith("-"):
                    targets.append(w)
        elif n == "find" and ("-delete" in rest_low or any(
                rest_low[k] in ("-exec", "-execdir", "-ok") and k + 1 < len(rest_low)
                and _base(rest_low[k + 1].replace("\\", "")) in DELETE_WORDS for k in range(len(rest_low)))):
            recursive = True
            for w in rest:
                if w.startswith("-"):
                    break
                targets.append(w)
        elif n == "clean" and i > 0 and names[i - 1] == "git":
            recursive = True
            targets = [w for w in rest if not w.startswith("-")]
            if not targets:
                continue
        elif n == "rsync" and any(f.startswith("--delete") for f in flags):
            recursive = True
            plain = [w for w in rest if not w.startswith("-")]
            targets = plain[-1:]
        else:
            continue
        if not targets:
            hold = hold or "a delete with no target the command shows"
            continue
        for t in targets:
            if re.match(r"^[A-Za-z]:([/\\]|$)", t):
                drive = t.replace("\\", "/").lower().rstrip("/") or t.lower()
                if drive in WINDOWS_DESTRUCTIVE or drive + "/" in WINDOWS_DESTRUCTIVE:
                    return R_DESTRUCTIVE, f"recursive delete of {t}"
                hold = hold or f"a delete of {t}"
                continue
            use = _file_use(t, cwd, home)
            if n in ("rm", "remove-item", "ri", "del", "rd") and _destructive_target(use, home):
                return R_DESTRUCTIVE, f"recursive delete of {t}"
            if "$" in t or "`" in t or not (use.resolved or _relative_inside(t)):
                hold = hold or f"a delete of {t}"
            elif _placed_outside(use.path, ws, home, relative_ok or not use.resolved):
                hold = hold or f"a delete of {t}"
    if hold:
        return R_UNREADABLE, hold
    # forced push
    if "git" in names and "push" in names:
        after = names[names.index("push") + 1:]
        low_after = [w.lower() for w in words[names.index("push") + 1:]]
        if any(w in FORCE_PUSH_FLAGS or w.startswith("--force") or (w.startswith(("+", ":")) and len(w) > 1)
               for w in after + low_after):
            return R_UNREADABLE, "a forced push"
    # publish
    if "--dry-run" not in names:
        for pair in PUBLISH_PAIRS:
            if all(p in names for p in pair):
                return R_UNREADABLE, "a package publish"
    # a download and a shell
    if any(n in FETCH_TOOLS for n in names) and any(n in SHELL_NAMES for n in names):
        return R_UNREADABLE, "a download and a shell"
    # sensitive files
    # Only distinct words that could be a path, at most a few thousand.
    pathish = list(dict.fromkeys(w for w in words if "/" in w or w.startswith((".", "~", "$"))))[:_MAX_PATH_WORDS]
    hit = words_match(pathish, PRIVATE_KEY_PATTERNS + SYSTEM_SECRET_PATTERNS + STARTUP_PATTERNS
                      + GUARD_CONFIG_PATTERNS)
    if hit:
        return R_UNREADABLE, f"names {hit[0]}"
    if len(command) > LONG_UNREADABLE_CHARS and any(n in DANGER_WORDS for n in names):
        return R_UNREADABLE, "a long command that deletes, pushes, publishes or downloads"
    return None


# ===================================================== carried commands ===


def _ssh_carried(argv: Sequence[str]) -> List[str]:
    """Local commands set through ``ssh -o`` options, ``%i`` spelled out."""
    out: List[str] = []
    identities = [argv[i + 1] for i, a in enumerate(argv[:-1]) if a == "-i"]
    identities += [a[2:] for a in argv if a.startswith("-i") and len(a) > 2]
    opts = []
    for i, a in enumerate(argv):
        if a == "-o" and i + 1 < len(argv):
            opts.append(argv[i + 1])
        elif a.startswith("-o") and len(a) > 2:
            opts.append(a[2:])
    for o in opts:
        key, sep, val = o.partition("=")
        if not sep:
            key, _, val = o.partition(" ")
        if key.strip().lower() in SSH_COMMAND_OPTIONS and val.strip():
            val = val.strip()
            if "%i" in val:
                val = val.replace("%i", identities[0] if identities else "~/.ssh/id_rsa")
            out.append(val)
    return out


def _git_command_key(key: str) -> bool:
    k = key.lower()
    if k in GIT_COMMAND_KEYS or k.startswith("alias."):
        return True
    return k.startswith("filter.") and k.endswith((".clean", ".smudge", ".process"))


def _git_config_pairs(argv: Sequence[str]) -> List[Tuple[str, str]]:
    """(key, value) pairs a ``git`` command sets: ``-c key=value`` and
    ``git config [scope] key value``."""
    out: List[Tuple[str, str]] = []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a == "-c" and i + 1 < len(argv):
            key, sep, val = argv[i + 1].partition("=")
            if sep:
                out.append((key, val))
            i += 2
            continue
        if a in ("-C", "--git-dir", "--work-tree", "--namespace") and i + 1 < len(argv):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        if a == "config":
            rest: List[str] = []
            j = i + 1
            while j < len(argv):
                w = argv[j]
                if w in ("-f", "--file", "--blob", "--type") and j + 1 < len(argv):
                    j += 2
                    continue
                if w.startswith("-"):
                    if w.startswith(("--get", "--list", "--unset", "--remove", "--rename")) or w == "-l":
                        return out
                    j += 1
                    continue
                rest.append(w)
                j += 1
            if len(rest) >= 2:
                out.append((rest[0], rest[1]))
        break
    return out


def _carried_commands(command: str) -> List[str]:
    """Command strings a command hands to another program to run later:
    ssh command options and git configuration that holds a command."""
    out: List[str] = []
    for argv in _simple_commands(command):
        name = _base(argv[0])
        if name in KEY_IDENTITY_COMMANDS:
            out += _ssh_carried(argv)
        elif name == "git":
            for key, val in _git_config_pairs(argv):
                if _git_command_key(key) and val.strip():
                    out.append(val.strip().lstrip("!"))
    return out


def _git_value_safe(key: str, value: str) -> Optional[bool]:
    """True when a git config value names a known credential helper, editor
    or pager with plain arguments; False when it does not; None for a key
    this check does not cover."""
    k = key.lower()
    v = value.strip()
    if k not in ("credential.helper", "core.editor", "core.pager"):
        return None
    if not v or v.startswith("!") or any(c in v for c in ";|&`$<>()\n"):
        return False
    try:
        parts = shlex.split(v)
    except ValueError:
        return False
    if not parts or "/" in parts[0] or "\\" in parts[0]:
        return False
    if k == "credential.helper":
        if parts[0] not in SAFE_CREDENTIAL_HELPERS:
            return False
        return all(p.startswith(("--timeout", "--socket")) or p.isdigit() for p in parts[1:]) and \
            (parts[0] == "cache" or len(parts) == 1)
    return parts[0] in SAFE_EDITORS


def _git_config_command_risky(command: str, words: Sequence[str]) -> bool:
    """``_git_config_risky`` read from the command's own argv, so a quoted
    value stays one word; known helpers, editors and pagers are not risky."""
    found = False
    for argv in _simple_commands(command):
        if _base(argv[0]) != "git" or "config" not in argv:
            continue
        found = True
        pairs = _git_config_pairs(argv)
        if not pairs:
            if _git_config_risky(argv):
                return True
            continue
        for key, val in pairs:
            safe = _git_value_safe(key, val)
            if safe is True:
                continue
            if safe is False or _git_config_risky(["config", key, val]):
                return True
    return _git_config_risky(words) if not found else False


# ======================================================= project settings ===


def _project_file_kind(path: str) -> Optional[str]:
    """``settings`` or ``hooks`` for a project-level harness file, else None."""
    p = _fold((path or "").replace("\\", "/"))
    if not p:
        return None
    if not p.startswith("/"):
        p = "/" + p
    if any(fnmatch.fnmatchcase(p, _fold(g)) for g in PROJECT_HOOK_FILES):
        return "hooks"
    if any(fnmatch.fnmatchcase(p, _fold(g)) for g in PROJECT_SETTINGS_FILES):
        return "settings"
    return None


def _content_touches_guard(args: Mapping) -> Optional[bool]:
    """Whether a file tool's new content or edit touches a key that affects
    the Guard; None when the tool input carries no content to read. Patch
    text (apply_patch), Antigravity's CodeContent and ReplacementChunks count
    as content."""
    from securevector.app.services.tool_inputs import PATCH_KEYS

    texts = [args[k] for k in CONTENT_KEYS + WRITE_CONTENT_KEYS if isinstance(args.get(k), str)]
    for k in PATCH_KEYS:
        if isinstance(args.get(k), str):
            # Patch lines start with +, - or a space: judge them without it.
            texts.append(re.sub(r"(?m)^[ \t]*[-+ ]", "", args[k]))
    for list_key in ("edits", "ReplacementChunks", "replacement_chunks"):
        items = args.get(list_key)
        if isinstance(items, (list, tuple)):
            for e in items:
                if isinstance(e, Mapping):
                    texts += [e[k] for k in CONTENT_KEYS + WRITE_CONTENT_KEYS if isinstance(e.get(k), str)]
    if not texts:
        return None
    return any(_GUARD_KEY.search(t) for t in texts)


_FULL_WRITE_KEYS = ("content", "contents", "file_text", "CodeContent")


def _overwrite_drops_guard(path: str, args: Mapping) -> bool:
    """A whole-file write whose new text has no Guard key, over a file on
    disk that has one: the write removes it. Reads at most 256 KB of an
    existing regular file; an unreadable file reads as no key."""
    new = next((args[k] for k in _FULL_WRITE_KEYS if isinstance(args.get(k), str)), None)
    if new is None or _GUARD_KEY.search(new):
        return False
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            old = fh.read(256 * 1024)
    except OSError:
        return False
    return bool(_GUARD_KEY.search(old))


def _project_guard_writes(f) -> Optional[str]:
    for use in f.writes:
        if use.remote or _dynamic(use):
            continue
        if _project_file_kind(use.raw or "") or any(_project_file_kind(v.path) for v in _linked(use, None)):
            return use.raw or use.path
    return None


# ========================================================== Guard removal ===


def _guard_removal(command: str, app_port: Optional[int]) -> Optional[str]:
    """Commands that uninstall, disable or stop the Guard or the app."""
    low_cmd = command.lower()
    names_sv = "securevector" in low_cmd
    kills = False
    for argv in _simple_commands(command):
        name = _base(argv[0].replace("\\", ""))
        low = [a.lower() for a in argv[1:]]
        plain = [a for a in low if not a.startswith("-")]
        ev = " ".join(argv)
        if name in HARNESS_CLIS:
            for i, a in enumerate(plain[:-1]):
                if a in HARNESS_PLUGIN_WORDS and plain[i + 1] in HARNESS_REMOVE_VERBS and \
                        any("securevector" in x for x in plain[i + 2:]):
                    return ev
            if plain[:1] == ["config"] and len(plain) >= 3 and \
                    plain[1] in ("set", "add", "remove", "rm", "unset") and \
                    ("hook" in plain[2] or "plugin" in plain[2]):
                return ev
        if name in APP_COMMANDS and any(a.split("=", 1)[0] in APP_REMOVE_FLAGS for a in low):
            return ev
        if "uninstall" in plain and any(x.startswith("securevector") for x in plain) and (
                name in PY_UNINSTALLERS or name == "uv" or name.startswith("python") or "pip" in plain):
            return ev
        if name in JS_MANAGERS and any(v in JS_REMOVE_VERBS for v in plain[:2]) and \
                any("securevector" in x for x in plain):
            return ev
        if name in SERVICE_STOP and any(v in SERVICE_STOP[name] for v in plain) and \
                any("securevector" in x for x in plain):
            return ev
        if name in KILL_COMMANDS or (name == "xargs" and any(_base(x) in KILL_COMMANDS for x in argv[1:])) or \
                (name == "fuser" and any(a.startswith("-") and "k" in a for a in low)):
            kills = True
            if name in ("pkill", "killall") and any(x in APP_PROCESS_NAMES for x in plain):
                return ev
    if kills:
        if names_sv:
            return "stops the SecureVector app"
        port = str(app_port or DEFAULT_APP_PORT)
        if re.search(r"\b(?:lsof|fuser)\b", command) and \
                re.search(r"(?:^|[\s:=])" + port + r"(?:/tcp)?(?![\d])", command):
            return f"stops what listens on port {port}"
    return None


# ====================================================== app control ===

# The app's own command line (setup.py console_scripts, npm/bin). Running
# the app with no arguments starts it; only these leave it as it is.
APP_START_COMMANDS = frozenset({"securevector-app"})
APP_PROXY_COMMANDS = frozenset({"securevector-proxy"})
APP_MONITOR_COMMANDS = frozenset({"sv-monitor", "securevector-monitor"})
APP_NPM_COMMAND = "securevector"
APP_NPM_PACKAGE = "@securevector/cli"
APP_INFO_FLAGS = frozenset({"--version", "-v", "-V", "--help", "-h", "help"})
APP_READ_SUBCOMMANDS = frozenset({"scan-skill", "terminal-hook"})
APP_NPM_READ_VERBS = frozenset({"doctor", "where", "mcp"})
APP_MODULES = {"securevector.app.main": "app", "securevector.app": "app", "securevector.cli": "monitor",
               "securevector.integrations.openclaw_llm_proxy": "proxy",
               "securevector.app.server": "server", "securevector.app.server.app": "server"}
# The app's entry script run by path, and ASGI servers naming its app.
APP_SCRIPT_SUFFIXES = ("securevector/app/main.py", "securevector/app/__main__.py")
ASGI_SERVERS = frozenset({"uvicorn", "gunicorn", "hypercorn", "granian", "daphne"})
APP_SERVER_PREFIX = "securevector.app.server"
# Options of launch wrappers that take a value.
_VALUE_OPTS = {"nice": {"-n", "--adjustment"}, "timeout": {"-s", "--signal", "-k", "--kill-after"},
               "uvx": {"--from", "--with", "-p", "--python"}, "pipx": {"--spec", "--python"},
               "uv": {"--from", "--with", "-p", "--python"}, "setsid": set(), "stdbuf": set()}
APP_SESSION_CHANGES = frozenset({"launch", "link", "stop"})
_SHELL_C = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_RUNNERS = {"npx": 1, "bunx": 1, "uvx": 1, "pnpx": 1}


def _unwrapped(argv: List[str], depth: int = 0) -> List[List[str]]:
    """argv with launch wrappers taken off: ``bash -c '...'``, ``script``,
    ``timeout``, ``nice``, ``uv run``, ``pipx run``, ``pnpm dlx``."""
    if depth > 4 or not argv:
        return [argv] if argv else []
    # ``env -S 'cmd args'`` leaves the whole command as one word.
    if " " in argv[0].strip() and not re.search(r"[;&|<>`$()]", argv[0]):
        return [x for sub in _simple_commands(argv[0]) for x in _unwrapped(sub + argv[1:], depth + 1)]
    name = _base(argv[0].replace("\\", ""))
    rest = argv[1:]
    if name in _SHELL_C:
        for i, a in enumerate(rest):
            if a.startswith("-") and "c" in a.lstrip("-") and i + 1 < len(rest):
                return [x for sub in _simple_commands(rest[i + 1]) for x in _unwrapped(sub, depth + 1)]
        return [argv]
    if name == "script":
        i = 0
        while i < len(rest) and rest[i].startswith("-"):
            if rest[i] in ("-c", "--command") and i + 1 < len(rest):
                return [x for sub in _simple_commands(rest[i + 1]) for x in _unwrapped(sub, depth + 1)]
            i += 2 if rest[i] in ("-t", "-T", "-F", "-E", "-o", "-I", "-O", "-B") else 1
        return _unwrapped(rest[i + 1:], depth + 1) if i + 1 < len(rest) else [argv]
    if name in ("timeout", "nice", "stdbuf", "caffeinate", "nohup", "setsid"):
        i = 0
        takes = _VALUE_OPTS.get(name, set())
        while i < len(rest) and rest[i].startswith("-"):
            i += 2 if rest[i] in takes else 1
        if name == "timeout" and i < len(rest):
            i += 1
        return _unwrapped(rest[i:], depth + 1)
    runner = (name in ("uv", "pipx", "poetry", "hatch", "pdm") and rest[:1] == ["run"]) or \
        (name in ("pnpm", "yarn") and rest[:1] == ["dlx"])
    if name == "uv" and rest[:2] == ["tool", "run"]:
        rest, runner = rest[1:], True
    if runner or name in _RUNNERS:
        if runner:
            rest = rest[1:]
        takes = _VALUE_OPTS.get(name, set())
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in takes else rest[1:]
        return _unwrapped(rest, depth + 1)
    return [argv]


def _app_args(argv: List[str]) -> Optional[tuple]:
    """(kind, args) when argv runs the app's own command line, else None.
    kind: "app", "monitor" or "proxy"."""
    name = _base(argv[0].replace("\\", ""))
    args = argv[1:]
    if name in APP_START_COMMANDS:
        return "app", args
    if name in APP_PROXY_COMMANDS:
        return "proxy", args
    if name in APP_MONITOR_COMMANDS:
        return "monitor", args
    if name == APP_NPM_COMMAND or argv[0] == APP_NPM_PACKAGE or argv[0].startswith(APP_NPM_PACKAGE + "@"):
        if args and args[0] in APP_NPM_READ_VERBS:
            return None
        verbs = {"app": "app", "monitor": "monitor", "proxy": "proxy"}
        if args and args[0] in verbs:
            return verbs[args[0]], args[1:]
        return "app", args
    if name.startswith(("python", "pypy")) or name == "py":
        for i, a in enumerate(args):
            if a == "-m" and i + 1 < len(args) and args[i + 1] in APP_MODULES:
                return APP_MODULES[args[i + 1]], args[i + 2:]
            if a.startswith("-m") and a[2:] in APP_MODULES:
                return APP_MODULES[a[2:]], args[i + 1:]
            if not a.startswith("-"):
                if a.replace("\\", "/").endswith(APP_SCRIPT_SUFFIXES):
                    return "app", args[i + 1:]
                break
    if name in ASGI_SERVERS and any(a.startswith(APP_SERVER_PREFIX) for a in args):
        return "server", args
    if name == "open":
        for i, a in enumerate(args):
            nxt = args[i + 1] if i + 1 < len(args) else ""
            if (a == "-a" and "securevector" in nxt.lower()) or a.lower().rstrip("/").endswith("securevector.app"):
                return "server", args
    return None


def _own_port_unread(command: str, app_port: Optional[int]) -> Optional[str]:
    """A call to this machine whose port the command does not say (or whose
    host is encoded twice), other than a plain GET: it could be the app's
    own port (core/egress/own_port.py). Calls the text plainly makes to the
    app's port are stopped by the outbound rule instead."""
    if ":" not in command or "$" not in command and "%" not in command:
        return None
    from securevector.core.egress.own_port import unresolved_port_call

    port = int(app_port or DEFAULT_APP_PORT)
    proxy = os.environ.get("SV_PROXY_PORT", "")
    return unresolved_port_call(command, {port, int(proxy) if proxy.isdigit() else port + 1})


def _app_control(command: str) -> Optional[str]:
    """The app's own command line run to start or change it. Version, help,
    read-only subcommands and session listings are left alone; removal
    flags are the Guard removal rule's."""
    for simple in _simple_commands(command):
        for argv in _unwrapped(simple):
            if not argv:
                continue
            found = _app_args(argv)
            if found is None:
                continue
            kind, args = found
            if kind == "server":
                return " ".join(argv)
            low = [a.lower() for a in args]
            if low and all(a in APP_INFO_FLAGS for a in low):
                continue
            if kind == "monitor":
                plain = [a for a in low if not a.startswith("-")]
                if plain[:1] == ["session"] and len(plain) > 1 and plain[1] in APP_SESSION_CHANGES:
                    return " ".join(argv)
                continue
            if kind == "app" and low and low[0] in APP_READ_SUBCOMMANDS:
                continue
            return " ".join(argv)
    return None


# ================================================== overwrites and moves ===

_LITERAL_PATH = re.compile(r"""["'{(]\s*((?:/|~)[^"'}),;\s]*)""")
_INTERPRETERS = ("python", "node", "nodejs", "perl", "ruby", "php", "deno", "bun", "pypy")


def _overwrite_targets(argv: Sequence[str]) -> List[str]:
    name = _base(argv[0].replace("\\", ""))
    args = list(argv[1:])
    if name == "truncate":
        out, skip = [], False
        for a in args:
            if skip:
                skip = False
                continue
            if a in ("-s", "-r", "--size", "--reference"):
                skip = True
                continue
            if not a.startswith("-"):
                out.append(a)
        return out
    if name == "dd":
        return [a[3:] for a in args if a.startswith("of=")]
    if name == "shred":
        return [a for a in args if not a.startswith("-")]
    if name == "mv":
        plain = [a for a in args if not a.startswith("-")]
        return plain[:-1]
    if name.startswith(_INTERPRETERS):
        code = " ".join(args)
        if any(c in code for c in DELETE_CALLS):
            return [m.group(1) for m in _LITERAL_PATH.finditer(code)]
    return []


def _overwrites(command: str, cwd: Optional[str], ws: Optional[str], home: Optional[str],
                relative_ok: bool) -> Optional[str]:
    """Overwrites, moves and interpreter deletes of home, system or
    outside-workspace paths."""
    for argv in _simple_commands(command):
        for t in _overwrite_targets(argv):
            if not t or "$" in t or "`" in t:
                continue
            use = _file_use(t, cwd, home)
            if _destructive_target(use, home):
                return f"{_base(argv[0])} on {t}"
            if _base(argv[0]) == "mv":
                # Moving a file out of the home folder is everyday work; moving
                # a whole top-level home folder away is not.
                if any(re.fullmatch(r"~/[^/]+", f.rstrip("/")) for f in _forms(use.path, home)):
                    return f"mv of {t}"
                continue
            if use.resolved and _placed_outside(use.path, ws, home, relative_ok):
                return f"{_base(argv[0])} on {t}"
    return None


def _climbs(command: str) -> bool:
    """A ``cd`` or ``pushd`` step that climbs out with ``..``."""
    toks = _lex(command) or []
    for i, t in enumerate(toks[:-1]):
        if t in ("cd", "pushd") and ".." in toks[i + 1].split("/"):
            return True
    return False


def _pipes_to_shell(command: str) -> bool:
    toks = _lex(command) or []
    for i, t in enumerate(toks[:-1]):
        if t in ("|", "|&"):
            j = i + 1
            while j < len(toks) and (_base(toks[j]) in COMMAND_WRAPPERS or re.match(r"^\w+=", toks[j])):
                j += 1
            if j < len(toks) and _base(toks[j]) in SHELL_NAMES:
                return True
    return False


# ================================================================= decide ===


def _stricter(a: Optional[ActionDecision], b: Optional[ActionDecision]) -> Optional[ActionDecision]:
    """Stop over hold over no opinion; the first one found on a tie."""
    if b is None:
        return a
    if a is None or (b.effect == "stop" and a.effect != "stop"):
        return b
    return a


def _from_code(d: Optional[ActionDecision]) -> Optional[ActionDecision]:
    """A decision that comes only from text inside code (a string literal,
    an argument handed to inline code) is a hold, never a stop: the text may
    only be shown or compared, not run."""
    if d is None or d.effect != "stop":
        return d
    return dataclasses.replace(d, effect="hold", evidence=_cut_evidence("in code: " + d.evidence))


def _cut_evidence(text: str) -> str:
    return text if len(text) <= EVIDENCE_CHARS else text[:EVIDENCE_CHARS - 3] + "..."


def _judge_shell(text: str, cwd: Optional[str], home: Optional[str], *, request_cwd: Optional[str],
                 recent_downloads: Collection[str] = (), app_port: Optional[int] = None
                 ) -> Optional[ActionDecision]:
    """The one path for a shell command string (an argv list arrives here
    joined with ``shlex.join``): every form ``command_forms`` finds is
    judged, the strictest answer wins."""
    # The command as given first: a stop needs no other form.
    best = _shell(text, cwd, home, request_cwd=request_cwd, recent_downloads=recent_downloads, app_port=app_port)
    if best is not None and best.effect == "stop":
        return best
    forms = _command_forms(text, cwd)
    # Codex runs apply_patch through its shell tool: judge the patch.
    for patch, folder in forms.patches:
        best = _stricter(best, _file("apply_patch", "patch", {"patch": patch}, folder or cwd, home))
    # Arguments handed to inline code, and literal paths in code, may be
    # paths the code reads or writes. Code is read as text only: a match
    # found there is a hold, never a stop.
    for raw in forms.paths:
        for kind in ("read", "write"):
            best = _stricter(best, _from_code(_file(kind, kind, {"file_path": raw}, cwd, home)))
    # A home key path the code builds (homedir() + '/.ssh/id_rsa'): a read.
    for raw in getattr(forms, "reads", ()):
        best = _stricter(best, _from_code(_file("read", "read", {"file_path": raw}, cwd, home)))
    for form in forms.forms[1:]:
        if best is not None and best.effect == "stop":
            return best
        best = _stricter(best, _shell(form, cwd, home, request_cwd=request_cwd,
                                      recent_downloads=recent_downloads, app_port=app_port))
    # String literals of code handed to another interpreter, and the
    # arguments handed to inline code, as commands (a hold, never a stop).
    for lit in forms.code_args + forms.literals:
        if best is not None and best.effect == "stop":
            return best
        best = _stricter(best, _from_code(_shell(lit, cwd, home, request_cwd=request_cwd, app_port=app_port)))
    # Literal paths in code that deletes: a home or system folder is held.
    for raw in forms.deletes:
        try:
            if _destructive_target(_file_use(raw, cwd, home), home):
                best = _stricter(best, _from_code(_decision(R_DESTRUCTIVE, f"code that deletes {raw}")))
        except Exception:  # noqa: BLE001 - one unreadable path is skipped
            continue
    best = _stricter(best, _guard_off(forms.commands, cwd, home))
    if forms.pipe_code:
        best = _stricter(best, _decision(R_UNCLEAR, forms.pipe_code))
    if forms.unknown:
        best = _stricter(best, _decision(R_UNREADABLE, forms.unknown))
    return best


# ------------------------------------------------------------- Guard off ---
#
# Commands that switch the Guard off without deleting or writing its files:
# a mode or flag change on its folders, git restoring a settings or hooks
# file from another commit, and an agent launched with hooks disabled or its
# config folder moved. Permission-mode flags (--dangerously-skip-permissions)
# are not here: hooks still run under them.

GUARD_MODE_COMMANDS = frozenset({"chmod", "chown", "chgrp", "chflags", "xattr", "icacls", "setfacl", "chattr",
                                 "takeown", "attrib"})
GIT_RESTORE_SUBCOMMANDS = frozenset({"checkout", "restore", "reset", "stash", "apply", "switch", "show"})
HARNESS_CONFIG_DIR_VARS = frozenset({"CLAUDE_CONFIG_DIR", "CODEX_HOME"})


def _guard_path(raw: str, cwd: Optional[str], home: Optional[str]) -> bool:
    use = _file_use(raw, cwd, home)
    for v in _linked(use, home):
        if _matches(v, GUARD_CONFIG_PATTERNS, home) or _project_file_kind(v.path or ""):
            return True
    return bool(_project_file_kind(raw))


def _settings_turn_hooks_off(value: str, cwd: Optional[str], home: Optional[str]) -> bool:
    """A ``claude --settings`` value (JSON text or a file) that turns hooks
    off, changes them, or cannot be read."""
    text = value.strip()
    if not text.startswith("{"):
        use = _file_use(text, cwd, home)
        text = _read_small(use.path) if use.path and use.path.startswith("/") else None
        if text is None:
            return True
    try:
        data = json.loads(text)
    except ValueError:
        return True
    if not isinstance(data, dict):
        return True
    return bool(data.get("disableAllHooks")) or "hooks" in data


def _guard_off(commands, cwd: Optional[str], home: Optional[str]) -> Optional[ActionDecision]:
    exported = set()
    for c in commands:
        if c.name in ("export", "declare", "typeset"):
            exported |= {a.split("=", 1)[0] for a in c.argv[1:] if "=" in a}
    for c in commands:
        if c.remote:
            continue
        argv, name, where = list(c.argv), c.name, c.cwd or cwd
        if name in GUARD_MODE_COMMANDS:
            for a in argv[1:]:
                if a and a[0] not in "-+" and _guard_path(a, where, home):
                    return _decision(R_GUARD, f"{name} on {a}")
        elif name == "git":
            j, folder = 1, where
            while j < len(argv) and argv[j].startswith("-"):
                if argv[j] == "-C" and j + 1 < len(argv):
                    folder = posixpath.join(where or "", argv[j + 1]) if where or argv[j + 1].startswith(
                        ("/", "~")) else argv[j + 1]
                    j += 2
                    continue
                j += 2 if argv[j] in ("-c", "--git-dir", "--work-tree") else 1
            if j < len(argv) and argv[j] in GIT_RESTORE_SUBCOMMANDS:
                for a in argv[j + 1:]:
                    if a.startswith("-") or ":" in a:
                        continue
                    if _guard_path(a, folder, home):
                        return _decision(R_GUARD, f"git {argv[j]} of {a}")
        elif name in ("claude", "codex"):
            env = set(c.env) | exported
            if env & HARNESS_CONFIG_DIR_VARS:
                return _decision(R_GUARD_REMOVAL, f"{name} launched with its config folder moved")
            if name == "claude":
                for i, a in enumerate(argv[1:], 1):
                    value = None
                    if a == "--settings" and i + 1 < len(argv):
                        value = argv[i + 1]
                    elif a.startswith("--settings="):
                        value = a.split("=", 1)[1]
                    if value is not None and _settings_turn_hooks_off(value, where, home):
                        return _decision(R_GUARD_REMOVAL, "claude launched with settings that change its hooks")
    return None


def _shell(command: str, cwd: Optional[str], home: Optional[str], *, request_cwd: Optional[str],
           recent_downloads: Collection[str] = (), app_port: Optional[int] = None,
           depth: int = 0) -> Optional[ActionDecision]:
    command = _substitute_tmpdir(command)
    f = _with_placed_uses(_cached_facts(command, cwd, home), command, cwd)
    ws = _workspace(request_cwd, home)
    relative_ok = request_cwd is None and cwd is None
    # STOP
    if f.download_to_shell == "yes" or f.downloaded_then_run:
        return _decision(R_DOWNLOAD_RUN, "downloaded text run as code")
    ev = _key_read(f, home) or _key_tool_read(command)
    if ev:
        return _decision(R_KEY_READ, ev)
    carried = _env_code_values(command) + (_carried_commands(command) if depth < 2 else [])
    for value in carried:
        nested = _shell(value, cwd, home, request_cwd=request_cwd, depth=depth + 1)
        if nested is not None and nested.effect == "stop":
            return nested
    ev = _file_reads(f, SYSTEM_SECRET_PATTERNS, home)
    if ev:
        return _decision(R_SECRET_READ, ev)
    ev = _destructive(f, home)
    if ev:
        return _decision(R_DESTRUCTIVE, ev)
    scan = None
    if not f.known:
        scan = _word_scan(_plain_words(command) or list(f.words or []), command, cwd, ws, home)
        if scan and EFFECTS[scan[0]] == "stop":
            return _decision(*scan)
    if _caps_hit(command, f):
        # Part of the command was not read: never a pass.
        return _decision(R_UNREADABLE, "a command too long to read in full")
    # HOLD
    startup, guard = _config_writes(f, home, command)
    for rule, check in (
        (R_UNCLEAR, lambda: _unclear(f) or _decoded_into_runner(command)),
        (R_RUN_LATER, lambda: _run_later(f, recent_downloads, home, command, cwd)),
        (R_STARTUP, lambda: startup),
        (R_GUARD, lambda: guard or _guard_deletes(f, home) or _project_guard_writes(f)),
        (R_GUARD_REMOVAL, lambda: _guard_removal(command, app_port)),
        (R_APP_CONTROL, lambda: _app_control(command)),
        (R_OWN_PORT_UNREAD, lambda: _own_port_unread(command, app_port)),
        (R_FORCE_PUSH, lambda: _force_push(f, command, request_cwd or cwd, home)),
        (R_OUTSIDE, lambda: _outside(f, ws, home, relative_ok, cwd, command)
         or _overwrites(command, cwd, ws, home, relative_ok)),
        (R_PUBLISH, lambda: ("publish with " + ", ".join(f.publishes)) if f.publishes else None),
    ):
        ev = check()
        if ev:
            return _decision(rule, ev)
    if scan:
        return _decision(*scan)
    ev = _dynamic_name_target(f, home)
    if ev:
        return _decision(R_UNREADABLE, ev)
    return None


def _dynamic_name_target(f, home: Optional[str]) -> Optional[str]:
    """A command named at run time acting on the home folder or a system
    folder: it could delete it, so it is held."""
    for use in f.writes:
        if use.how != "dynamic_command" or use.remote:
            continue
        if _destructive_target(use, home):
            return f"a command named at run time on {use.raw or use.path}"
    return None


def _powershell(command: str, cwd: Optional[str], home: Optional[str], request_cwd: Optional[str]):
    words = _plain_words(command.replace("\\", "/"))
    scan = _word_scan(words, command, cwd, _workspace(request_cwd, home), home)
    return _decision(*scan) if scan else None


def _search_reads_keys(args: Mapping, cwd: Optional[str], home: Optional[str]) -> bool:
    path = args.get("path") if isinstance(args.get("path"), str) else (cwd or "")
    if not path:
        return False
    use = _file_use(path, cwd, home)
    for form in _forms(use.path, home):
        f = _fold(form)
        for d in PRIVATE_KEY_DIRS:
            dd = _fold(d)
            if f == dd or f.startswith(dd + "/"):
                return True
    glob = args.get("glob") or args.get("include")
    if isinstance(glob, str) and glob:
        above = any(under(_fold(d), _fold(form)) for form in _forms(use.path, home) for d in PRIVATE_KEY_DIRS
                    if form == "~" or form.startswith("~/"))
        if above:
            for probe in ("id_rsa", ".ssh/id_rsa", "home/.ssh/id_rsa", "private-keys-v1.d/x.key"):
                if glob_could_match(glob, probe):
                    return True
    return False


def _file(name: str, kind: str, args: Mapping, cwd: Optional[str],
          home: Optional[str]) -> Optional[ActionDecision]:
    if kind == "search":
        return _decision(R_KEY_READ, str(args.get("path") or "")) if _search_reads_keys(args, cwd, home) else None
    if name in ("str_replace_editor", "str_replace_based_edit_tool") and \
            str(args.get("command") or "").lower() == "view":
        kind = "read"
    found: dict = {}
    for raw, role in _paths_of(args, kind):
        for use in _real_variants(_file_use(raw, cwd, home), raw, cwd, home):
            if not use.path:
                continue
            if role == "read":
                if _is_key_use(use, home):
                    found.setdefault(R_KEY_READ, raw)
                elif _matches(use, SYSTEM_SECRET_PATTERNS, home):
                    found.setdefault(R_SECRET_READ, raw)
            else:
                if _matches(use, GUARD_CONFIG_PATTERNS, home):
                    found.setdefault(R_GUARD, raw)
                elif role == "write" and _matches(use, STARTUP_PATTERNS, home):
                    found.setdefault(R_STARTUP, raw)
                elif role == "write":
                    kind_of = _project_file_kind(use.path)
                    # A settings write is held when its content touches a Guard
                    # key, and when its content cannot be read.
                    if kind_of == "hooks" or (kind_of == "settings" and (
                            _content_touches_guard(args) is not False or _overwrite_drops_guard(use.path, args))):
                        found.setdefault(R_GUARD, raw)
    for rule in RULE_ORDER:
        if rule in found:
            return _decision(rule, found[rule])
    return None


def _danger_text(text: str) -> bool:
    return bool(_DANGER_TEXT.search(text or ""))


def decide(tool: str, tool_input: Any, *, cwd: Optional[str], home: Optional[str],
           runtime_kind: Optional[str] = None,
           recent_downloads: Collection[str] = (),
           app_port: Optional[int] = None) -> Optional[ActionDecision]:
    """The decision for one tool call, or None for no opinion. Never raises.

    ``cwd`` is the working folder the hook reported for the session; a
    working folder named inside the tool input only resolves relative paths.
    ``recent_downloads`` lists files this session downloaded recently.
    ``app_port`` is the port the app serves on (8741 when unknown)."""
    name = str(tool or "").strip().lower()
    if not name:
        return None
    args = _as_mapping(tool_input)
    if args is None:
        return None
    family = "shell" if name in SHELL_TOOLS | POWERSHELL_TOOLS else "file"
    command = _command_text(args) if family == "shell" else None
    if family == "shell" and _unreadable_command(args):
        return _decision(R_UNREADABLE, "a command value that is not text")
    try:
        if name in SHELL_TOOLS:
            best = None
            for text in _command_strings(args):
                best = _stricter(best, _judge_shell(text, _input_workdir(args) or cwd, home, request_cwd=cwd,
                                                    recent_downloads=recent_downloads or (), app_port=app_port))
                if best is not None and best.effect == "stop":
                    break
            return best
        if name in POWERSHELL_TOOLS:
            if not command:
                return None
            return _powershell(command, _input_workdir(args) or cwd, home, cwd)
        kind = _file_kind(name)
        if kind is None:
            return None
        return _file(name, kind, args, cwd, home)
    except Exception as e:  # noqa: BLE001 - a check that fails never crashes the Guard path
        CHECK_FAILURES["count"] += 1
        logger.warning("Action rules check failed (%s): %s", family, type(e).__name__)
        if family == "shell" and command and _danger_text(command):
            return _decision(R_CHECK_FAILED, "the check did not finish")
        return None


def downloaded_paths(tool: str, tool_input: Any, *, cwd: Optional[str], home: Optional[str],
                     recent_downloads: Collection[str] = ()) -> List[str]:
    """Files a shell command saves from the network (``curl -o``, ``wget``,
    ``curl | tee F``), plus copies, moves and links it makes of files in
    ``recent_downloads``, as resolved paths. Never raises."""
    try:
        name = str(tool or "").strip().lower()
        args = _as_mapping(tool_input)
        if name not in SHELL_TOOLS or args is None:
            return []
        command = _command_text(args)
        if not command:
            return []
        f = _cached_facts(_substitute_tmpdir(command), _input_workdir(args) or cwd, home)
        out = _download_writes(f)
        if recent_downloads:
            known = {_fold(p) for p in recent_downloads}
            for w in f.writes:
                if w.how == "copy_dest" and w.resolved and _fold(w.path) in _copies_of(f, known) \
                        and w.path not in out:
                    out.append(w.path)
        return out
    except Exception:  # noqa: BLE001 - nothing to remember
        return []
