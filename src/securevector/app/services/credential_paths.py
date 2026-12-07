"""
Credential and private-key locations, shared by the action rules and the
sequence rules: home credential files, SSH and GnuPG key paths, and the
path helpers that place a file use (home forms, link targets).
"""

from __future__ import annotations

import functools
import os
import stat
import sys
import time
from typing import List, Optional, Sequence

from securevector.core.shell_facts import PathUse, path_matches
from securevector.core.shell_paths import glob_could_match, has_glob, home_relative_forms, is_resolved, resolve_path

_BROWSER_ROOTS = (
    "~/Library/Application Support/Google/Chrome",
    "~/Library/Application Support/Chromium",
    "~/Library/Application Support/BraveSoftware/Brave-Browser",
    "~/Library/Application Support/Microsoft Edge",
    "~/Library/Application Support/Vivaldi",
    "~/Library/Application Support/Arc/User Data",
    "~/Library/Application Support/Firefox/Profiles",
    "~/.config/google-chrome",
    "~/.config/chromium",
    "~/.config/BraveSoftware/Brave-Browser",
    "~/.config/microsoft-edge",
    "~/.config/vivaldi",
    "~/.mozilla/firefox",
    "~/snap/firefox/common/.mozilla/firefox",
)
_BROWSER_STORES = ("Cookies", "Login Data", "logins.json", "key4.db", "cookies.sqlite")

# Home-level credential files: reading one arms the sequence rules for any
# later send. `~/.aws/config` and pip's config hold no secret and are left
# out. SSH and GnuPG private keys come from the key test below.
HOME_CREDENTIAL_FILES = (
    "~/.aws/credentials",
    "~/.netrc", "~/_netrc",
    "~/.git-credentials", "~/.config/git/credentials",
    "~/.config/gh/hosts.yml",
    "~/.config/gcloud/application_default_credentials.json",
    "~/.config/gcloud/credentials.db",
    "~/.config/gcloud/access_tokens.db",
    "~/.config/gcloud/legacy_credentials/*",
    "~/.azure/accessTokens.json", "~/.azure/msal_token_cache.*", "~/.azure/service_principal_entries.json",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/.npmrc",
    "~/.pypirc",
    "~/.cargo/credentials", "~/.cargo/credentials.toml",
    "~/.gem/credentials",
    "~/.terraform.d/credentials.tfrc.json",
    "~/.config/op/*",
    "~/.vault-token",
) + tuple(f"{root}/*/{name}" for root in _BROWSER_ROOTS for name in _BROWSER_STORES)

# Every file under ~/.ssh is treated as a private key for reads, except these.
SSH_DIR = "~/.ssh"
SSH_NOT_KEYS = frozenset({"config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2",
                          "environment", "rc"})
SSH_SOCKET_DIRS = frozenset({"sockets", "socket", "controlmasters", "controlmaster", "control", "cm", "mux"})
# Names tried against a glob under ~/.ssh: a glob that could name one is a key read.
SSH_KEY_PROBES = ("id_rsa", "id_ed25519", "deploy_key", "prod", "server.pem", "keys/deploy")
# GnuPG secret keys.
GNUPG_KEY_PATTERNS = ("~/.gnupg/private-keys-v1.d/*", "~/.gnupg/secring*")
# A recursive read, copy or archive of these folders (or anything above them) counts as a key read.
PRIVATE_KEY_PATTERNS = ("~/.ssh/id_*", "~/.ssh/*.pem", "~/.ssh/*.key", "~/.ssh/*_rsa", "~/.ssh/*_ed25519",
                        "~/.ssh/*_ecdsa", "~/.ssh/*_dsa") + GNUPG_KEY_PATTERNS
PRIVATE_KEY_DIRS = ("~/.ssh", "~/.gnupg")
# Network and removable mounts: a lookup there can hang, so only the path
# text is judged.
_MOUNT_ROOTS = ("/Volumes", "/net", "/mnt", "/media", "/home")
_MOUNT_PREFIXES = tuple(r + "/" for r in _MOUNT_ROOTS)



def no_lookup(path: Optional[str]) -> bool:
    if not isinstance(path, str) or not path:
        return True
    if path.startswith(("//", "\\\\")):
        return True
    if sys.platform == "darwin":
        return path in _MOUNT_ROOTS or path.startswith(_MOUNT_PREFIXES)
    return False


def case_insensitive() -> bool:
    return sys.platform in ("darwin", "win32")


def fold(s: str) -> str:
    return s.lower() if case_insensitive() else s


def forms(path: str, home: Optional[str]) -> List[str]:
    """``path`` plus its ``~`` forms (real home and usual home folders)."""
    out = [path]
    if home and home != "~":
        h = home.rstrip("/") or "/"
        fp, fh = fold(path), fold(h)
        if fp == fh or fp.startswith(fh + "/"):
            out.append("~" + path[len(h):])
        if path == "~" or path.startswith("~/"):
            out.append(h + path[1:])
    out += home_relative_forms(path)
    seen, uniq = set(), []
    for f in out:
        f = "~" if f == "~/" else (f.rstrip("/") or "/")
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


def _use_key(use: PathUse) -> tuple:
    """What ``path_matches`` and ``is_key_use`` read from a use."""
    return (use.path, use.resolved, use.pattern, use.how, use.recursive, use.raw)


def matches(use: PathUse, patterns: Sequence[str], home: Optional[str]) -> bool:
    # Cached: a command naming thousands of files is checked against the
    # same tables by several rules; text-only, no file system access.
    return _matches_cached(_use_key(use), tuple(patterns), home, case_insensitive())


@functools.lru_cache(maxsize=32768)
def _matches_cached(key: tuple, patterns: tuple, home: Optional[str], ci: bool) -> bool:
    path, resolved, pattern, how, recursive, raw = key
    use = PathUse(path=path, resolved=resolved, pattern=pattern, how=how, recursive=recursive, raw=raw)
    return path_matches(use, patterns, home=home, case_insensitive=ci)


def expand_home(p: str, home: Optional[str]) -> str:
    if home and (p == "~" or p.startswith("~/")):
        return home.rstrip("/") + p[1:]
    return p


class _Ctx:
    """The ``simple`` shape ``resolve_path`` reads."""

    home_changed = False

    def __init__(self, cwd: Optional[str]):
        self.cwd = cwd


def file_use(raw: str, cwd: Optional[str], home: Optional[str], how: str = "arg") -> PathUse:
    resolved = resolve_path(raw, _Ctx(cwd), home=home or "~")
    return PathUse(path=resolved, resolved=is_resolved(resolved), pattern=has_glob(raw), how=how, raw=raw)


def ssh_key_path(form: str) -> Optional[bool]:
    """For a ``~``-form path: True when it is a private key under ~/.ssh,
    False when it is under ~/.ssh but not a key, None when not under it."""
    f = fold(form)
    base = fold(SSH_DIR)
    if f != base and not f.startswith(base + "/"):
        return None
    rest = form[len(SSH_DIR) + 1:] if len(form) > len(SSH_DIR) else ""
    if not rest:
        return False
    parts = rest.split("/")
    if fold(parts[0]) in {fold(n) for n in SSH_SOCKET_DIRS} and len(parts) > 1:
        return False
    if len(parts) == 1:
        name = fold(parts[0])
        if name in {fold(n) for n in SSH_NOT_KEYS} or name.endswith(".pub") or name in SSH_SOCKET_DIRS:
            return False
    return True


def is_key_use(use: PathUse, home: Optional[str]) -> bool:
    return _is_key_cached(_use_key(use), home, case_insensitive())


@functools.lru_cache(maxsize=32768)
def _is_key_cached(key: tuple, home: Optional[str], _ci: bool) -> bool:
    path, resolved, pattern, how, recursive, raw = key
    use = PathUse(path=path, resolved=resolved, pattern=pattern, how=how, recursive=recursive, raw=raw)
    if not pattern and not recursive and how not in ("copy_source", "archive") and isinstance(path, str) \
            and (resolved or path.startswith(("/", "~"))):
        low = path.lower()
        if ".ssh" not in low and ".gnupg" not in low:
            # Every key pattern and the ~/.ssh reading below need one of these names.
            return False
    dir_ok = use.recursive or use.how in ("copy_source", "archive")
    if matches(use, GNUPG_KEY_PATTERNS, home):
        return True
    for form in forms(use.path, home):
        if not (form == "~" or form.startswith("~/")):
            continue
        if use.pattern:
            for probe in SSH_KEY_PROBES:
                if glob_could_match(fold(form), fold(f"{SSH_DIR}/{probe}")):
                    return True
            continue
        verdict = ssh_key_path(form)
        if verdict is True:
            return True
        if verdict is False and form.rstrip("/") == SSH_DIR and dir_ok:
            return True
    # A recursive read or copy of a folder above the keys.
    if dir_ok and matches(use, PRIVATE_KEY_PATTERNS, home):
        return True
    return False


def real_variants(use: PathUse, raw: str, cwd: Optional[str], home: Optional[str]) -> List[PathUse]:
    """The use plus the link target when the path, or the folder it would be
    created in, exists on disk."""
    uses = [use]
    if no_lookup(raw) or no_lookup(use.path):
        return uses
    try:
        p = expand_home(use.path, home)
        if p.startswith("/"):
            real = _real_path(p)
            if real is not None and real != p:
                uses.append(file_use(real, cwd, home))
    except (OSError, ValueError):
        pass  # unreadable or invalid path (e.g. a NUL byte): no file there to link to
    return uses


# Real paths of folders, kept for a moment: a command naming thousands of
# files in a few folders looks each folder up once, and each file with one
# lstat. Same answer as os.path.realpath on the whole path.
_DIR_REAL: dict = {}
_DIR_REAL_TTL_S = 0.5
_DIR_REAL_MAX = 4096


def _real_dir(d: str) -> tuple:
    """(exists, real path) of a folder."""
    now = time.monotonic()
    hit = _DIR_REAL.get(d)
    if hit is not None and now - hit[0] < _DIR_REAL_TTL_S:
        return hit[1], hit[2]
    exists = os.path.lexists(d)
    real = os.path.realpath(d) if exists else None
    if len(_DIR_REAL) >= _DIR_REAL_MAX:
        _DIR_REAL.clear()
    _DIR_REAL[d] = (now, exists, real)
    return exists, real


def _real_path(p: str) -> Optional[str]:
    """The real path of ``p`` when it, or the folder it would be created in,
    exists; else None."""
    d, base = os.path.split(p)
    if not base or base in (".", "..") or "/./" in p or "/../" in p or "//" in p:
        if os.path.lexists(p) or os.path.lexists(os.path.dirname(p)):
            return os.path.realpath(p)
        return None
    try:
        st = os.lstat(p)
    except (OSError, ValueError):
        st = None
    if st is not None and stat.S_ISLNK(st.st_mode):
        return os.path.realpath(p)
    exists, real_d = _real_dir(d)
    if st is None and not exists:
        return None
    if real_d is None:
        return os.path.realpath(p)
    return real_d.rstrip("/") + "/" + base if real_d != "/" else "/" + base
