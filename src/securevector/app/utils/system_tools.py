"""System programs run by absolute path from fixed system folders.

The caller check (services.decisions, services.agent_callers) asks lsof and
ps who is on the other end of a connection. A program earlier on PATH must
not answer for them, so they are never looked up on PATH.
"""

from __future__ import annotations

import os
from typing import Optional

SYSTEM_DIRS = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")


def system_tool(name: str) -> Optional[str]:
    """The absolute path of `name` in a system folder, or None."""
    for folder in SYSTEM_DIRS:
        path = os.path.join(folder, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None
