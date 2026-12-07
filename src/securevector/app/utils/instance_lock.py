"""One running app per data folder.

The app takes an exclusive OS-level lock on ``app.lock`` in the data folder
when it serves the API (web, desktop window, web with the LLM proxy) and
keeps it for the life of the process. The operating system drops the lock
when the process ends, however it ends, so a file left behind by a process
that is gone is simply taken over. The file records the holder's pid, port
and start time, for the "already running" message.

POSIX uses ``fcntl.flock`` on the file and on the data folder itself, so
deleting or replacing the file during a run does not let a second copy in.
Windows locks one byte far past the file's text with ``msvcrt.locking`` so
the text stays readable by other processes.

The server takes the lock in its startup (``server/app.py`` lifespan), so
every way of serving the app takes it; ``main()`` takes it first to print a
plain message; ``create_app`` takes it too, so a server run with the
lifespan off is covered. Locks are kept per data folder. Commands that
only open the database (plugin install, scan-skill, API clients) take no
lock and run beside the app.

Limit: a process running as the same OS user can still write the
database file directly; this lock does not stop that.
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

LOCK_FILENAME = "app.lock"
_WIN_LOCK_OFFSET = 1 << 20

# data folder -> (lock file fd, folder fd or None)
_held: dict = {}


class AlreadyRunning(RuntimeError):
    def __init__(self, port: Optional[int]):
        super().__init__(f"SecureVector is already running on port {port}.")
        self.port = port


def _data_dir() -> Path:
    from securevector.app.utils.platform import get_app_data_dir

    return get_app_data_dir()


def _try_lock(fd: int) -> bool:
    if sys.platform == "win32":
        import msvcrt

        os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    import fcntl

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _unlock(fd: int) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, _WIN_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass  # closing the descriptor next releases the lock anyway


def _read(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _open(path: Path) -> int:
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0)
    return os.open(str(path), flags, 0o600)


def _key(data_dir: Optional[Path]) -> Path:
    return Path(data_dir or _data_dir()).resolve()


def _dir_lock(folder: Path) -> Optional[int]:
    """POSIX: an fd on the folder itself, locked; None on Windows. Raises
    BlockingIOError when another process holds it."""
    if sys.platform == "win32":
        return None
    import fcntl

    fd = os.open(str(folder), os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise BlockingIOError("folder locked")
    return fd


def acquire(port: Optional[int], data_dir: Optional[Path] = None) -> None:
    """Take the lock for this process, or raise AlreadyRunning with the
    holder's port. Calling it again in the holding process keeps the lock
    and updates the recorded port when one is given."""
    folder = _key(data_dir)
    path = folder / LOCK_FILENAME
    if folder not in _held:
        try:
            dfd = _dir_lock(folder)
        except BlockingIOError:
            raise AlreadyRunning(_read(path).get("port"))
        fd = _open(path)
        if not _try_lock(fd):
            os.close(fd)
            if dfd is not None:
                os.close(dfd)
            raise AlreadyRunning(_read(path).get("port"))
        _held[folder] = (fd, dfd)
    elif port is None:
        return
    fd = _held[folder][0]
    text = json.dumps({"pid": os.getpid(), "port": port,
                       "started": datetime.now(timezone.utc).isoformat(timespec="seconds")})
    os.lseek(fd, 0, os.SEEK_SET)
    os.ftruncate(fd, 0)
    os.write(fd, text.encode("utf-8"))


def held(data_dir: Optional[Path] = None) -> bool:
    """This process holds the lock for the folder."""
    return _key(data_dir) in _held


def release(data_dir: Optional[Path] = None) -> None:
    """Drop this process's lock on the folder (the OS also drops it when the
    process ends). With no folder: every lock this process holds."""
    folders = [_key(data_dir)] if data_dir is not None else list(_held)
    for folder in folders:
        fds = _held.pop(folder, None)
        if not fds:
            continue
        fd, dfd = fds
        _unlock(fd)
        for x in (fd, dfd):
            if x is None:
                continue
            try:
                os.close(x)
            except OSError:
                pass  # already closed: nothing left to release


def release_all() -> None:
    release()


def holder(data_dir: Optional[Path] = None) -> Optional[dict]:
    """What another process holding the lock recorded, or None when no
    other process holds it."""
    folder = _key(data_dir)
    path = folder / LOCK_FILENAME
    if folder in _held:
        return None
    try:
        dfd = _dir_lock(folder)
    except BlockingIOError:
        return _read(path) or {"port": None}
    except OSError:
        dfd = None
    try:
        if not path.exists():
            return None
        fd = _open(path)
        try:
            if _try_lock(fd):
                _unlock(fd)
                return None
            return _read(path) or {"port": None}
        finally:
            os.close(fd)
    finally:
        if dfd is not None:
            import fcntl

            fcntl.flock(dfd, fcntl.LOCK_UN)
            os.close(dfd)
