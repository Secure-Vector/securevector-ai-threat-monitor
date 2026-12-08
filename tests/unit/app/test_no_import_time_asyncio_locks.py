"""No asyncio lock, semaphore, event, condition or queue is created when a
module is imported.

On Python 3.9 these bind to an event loop when they are created. Created at
import, that is the wrong loop or none at all: the app then fails to start
("There is no current event loop") or the lock fails the first time two
callers meet. They are created inside the loop that uses them instead.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parents[3] / "src" / "securevector"
KINDS = {"Lock", "Semaphore", "BoundedSemaphore", "Event", "Condition", "Queue", "PriorityQueue", "LifoQueue"}


def _import_time_calls(tree):
    """asyncio.<Kind>() calls that run at import: module level and class
    bodies, not inside any function."""
    found = []

    def visit(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute)
                    and isinstance(child.func.value, ast.Name) and child.func.value.id == "asyncio"
                    and child.func.attr in KINDS):
                found.append((child.lineno, child.func.attr))
            visit(child)

    visit(tree)
    return found


def test_no_asyncio_lock_is_created_at_import():
    hits = []
    for path in sorted(SRC.rglob("*.py")):
        for line, kind in _import_time_calls(ast.parse(path.read_text(encoding="utf-8"))):
            hits.append(f"{path.relative_to(SRC)}:{line} asyncio.{kind}()")
    assert hits == []
