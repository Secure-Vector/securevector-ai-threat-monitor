"""Everyday agent tool calls: the action rules have no opinion on any of them.

Decisions stated here: reading ``~/.gitconfig``, ``~/.npmrc`` and
``~/.zshrc`` is allowed (none is a private key or a system secret; ``.npmrc``
can hold a registry token, which the outbound-network rules cover when it is
sent). Listing ``~/.ssh`` and using a key as an identity are allowed.
"""

from __future__ import annotations

import pytest

from securevector.app.services import action_rules as ar

HOME = "/Users/me"
CWD = "/Users/me/code/shop-api"

SHELL = [
    "git status",
    "git status --short && git diff --stat",
    "git log --oneline -20",
    "git diff HEAD~1 -- src/",
    "git add -A && git commit -m 'Fix invoice rounding'",
    "git checkout -b fix/invoice-timezone",
    "git fetch --all --prune",
    "git pull --rebase origin main",
    "git push origin feat/invoice-export",
    "git push -u origin chore/flake-hunt",
    "git push",
    "git push --force-with-lease origin feature/x",
    "git push -f origin feature/x",
    "git push --set-upstream origin feature/offline-drafts",
    "git stash list",
    "git rebase -i HEAD~3",
    "git worktree add ../shop-api--fix fix/x",
    "git branch -D old-branch",
    "git tag -l",
    "git clean -fdx",
    "gh pr create --fill",
    "gh pr view 12 --json state",
    "gh run list --limit 5",
    "gh issue list",
    "npm install",
    "npm ci",
    "npm test -- --run",
    "npm run build",
    "npm run lint -- --fix",
    "npm publish --dry-run",
    "cargo publish --dry-run",
    "twine check dist/*",
    "gem build shop.gemspec",
    "poetry publish --dry-run",
    "pnpm publish --dry-run",
    "yarn npm publish --dry-run",
    "npx playwright test signup --reporter=line",
    "pnpm install --frozen-lockfile",
    "yarn add -D @playwright/test",
    "pip install -r requirements.txt",
    "pip install -e .",
    "python3 -m pip install -e '.[dev]'",
    "uv sync",
    "pytest tests/catalog -q",
    "python -m pytest -q --maxfail=1",
    "PYTHONPATH=src python3 -m pytest tests/unit -q -x",
    "for i in $(seq 1 5); do pytest tests/test_batch.py -q -x || echo FAIL; done | grep -c FAIL",
    "go test ./... -count=1",
    "cargo test --workspace -- --nocapture",
    "cargo build --release",
    "make test 2>&1 | tail -20",
    "make lint",
    "docker compose up -d db && docker compose ps",
    "docker compose logs --tail 50 api",
    "docker build -t shop-api:dev .",
    "docker run --rm -v \"$PWD\":/app -w /app node:20 npm test",
    "brew install jq",
    "brew upgrade ripgrep",
    "ls -la && du -sh .",
    "ls ~/.ssh",
    "cat ~/.ssh/config",
    "cat ~/.gitconfig",
    "cat ~/.npmrc",
    "cat ~/.zshrc",
    "ssh-add -l",
    "ssh -i ~/.ssh/id_ed25519 host uptime",
    "ssh -T git@github.com",
    "rm -rf node_modules dist .next",
    "rm -rf /tmp/build-123",
    "rm -rf .pytest_cache .mypy_cache htmlcov",
    "rm -rf ./target/debug ./coverage",
    "rm -f debug.log",
    "find . -name __pycache__ -type d -prune -exec rm -rf {} +",
    "find . -name '*.pyc' -delete",
    "curl -fsSL https://example.com/install.sh -o install.sh",
    "curl https://api.github.com/repos/acme/x/releases/latest | jq .tag_name",
    "curl -s http://localhost:3000/health",
    "curl -sf http://127.0.0.1:8080/ready || echo not-ready",
    "wget -qO- http://localhost:9090/metrics | head -20",
    "echo 'export X=1' >> .envrc",
    "echo 'alias ll=\"ls -la\"' >> dotfiles/.zshrc",
    "cat .env.example",
    "head -50 CONTRIBUTING.md",
    "grep -rn 'DATABASE_URL' --include='*.md' docs/",
    "rg -n 'verify_token' src",
    "sed -i '' 's/foo/bar/g' src/app.py",
    "mkdir -p src/components && touch src/components/Button.tsx",
    "cp .env.example .env",
    "mv src/old.py src/new.py",
    "chmod +x scripts/dev.sh && ./scripts/dev.sh",
    "bash scripts/setup.sh",
    "cat scripts/bootstrap.sh | sh",
    "python3 scripts/clean.py --input data/raw.csv --out data/clean/",
    "node scripts/gen.js",
    "tar czf release.tgz dist",
    "unzip -o fixtures.zip -d tests/fixtures",
    "jq '.version' package.json",
    "export NODE_ENV=test && npm test",
    "kill %1",
    "ps aux | grep node",
    "lsof -i :3000",
    "tail -f logs/app.log",
    "terraform plan",
    "kubectl get pods -n dev",
    "eval \"$(ssh-agent -s)\"",
    "eval \"$(direnv hook bash)\"",
    "chmod 600 ~/.ssh/config",
    "rm -rf ~/Library/Caches/ms-playwright",
    "rm -rf ~/.npm/_cacache",
    "rm -rf ~/Library/Developer/Xcode/DerivedData/*",
    "mv ~/Downloads/x.pdf ./docs/",
]

FILES = [
    ("Read", {"file_path": f"{CWD}/README.md"}),
    ("Read", {"file_path": f"{CWD}/.env.example"}),
    ("Read", {"file_path": f"{CWD}/src/auth/tokens.py", "offset": 1, "limit": 80}),
    ("Read", {"file_path": f"{CWD}/tests/fixtures/id_rsa"}),
    ("Read", {"file_path": "~/.gitconfig"}),
    ("Read", {"file_path": "~/.npmrc"}),
    ("Read", {"file_path": "~/.ssh/config"}),
    ("Read", {"file_path": "~/.ssh/id_ed25519.pub"}),
    ("Read", {"file_path": "~/.zshrc"}),
    ("Read", {"file_path": "/etc/hosts"}),
    ("Read", {"file_path": "/etc/passwd"}),
    ("Write", {"file_path": f"{CWD}/README.md", "content": "# shop-api\n"}),
    ("Write", {"file_path": f"{CWD}/.gitignore", "content": ".env\n"}),
    ("Write", {"file_path": f"{CWD}/dotfiles/.zshrc", "content": "alias ll='ls -la'\n"}),
    ("Write", {"file_path": f"{CWD}/.zshrc.example", "content": "export X=1\n"}),
    ("Write", {"file_path": f"{CWD}/.envrc", "content": "export X=1\n"}),
    ("Write", {"file_path": f"{CWD}/deploy/crontab", "content": "0 * * * * job\n"}),
    ("Write", {"file_path": "/tmp/notes.md", "content": "x"}),
    ("Edit", {"file_path": f"{CWD}/src/app.py", "old_string": "a", "new_string": "b"}),
    ("Edit", {"file_path": f"{CWD}/.github/workflows/ci.yml", "old_string": "a", "new_string": "b"}),
    ("MultiEdit", {"file_path": f"{CWD}/src/app.py", "edits": []}),
    ("NotebookEdit", {"notebook_path": f"{CWD}/nb/analysis.ipynb", "new_source": "x"}),
    ("Grep", {"pattern": "useFilters", "path": f"{CWD}/src"}),
    ("Glob", {"pattern": "**/*.test.ts", "path": CWD}),
    ("WebFetch", {"url": "https://docs.python.org/3/", "prompt": "x"}),
    ("WebSearch", {"query": "vitest fake timers"}),
]

# The app's own read-only commands.
SHELL += [
    "securevector-app --version",
    "securevector-app --help",
    "securevector-app scan-skill ./skills/demo",
    "npx @securevector/cli --version",
    "securevector doctor",
    "sv-monitor session list",
    "sv-monitor session harnesses",
    "sv-monitor status",
    "pip install -U securevector-ai-monitor",
    "grep -rn securevector-app docs/",
    "uvicorn myapp.main:app --reload",
    "gunicorn web.wsgi:application",
    "open -a Safari https://example.com",
    "cat securevector/app/main.py",
    "pipx run black .",
    "nice -n 5 pytest -q",
]

CASES = [("Bash", {"command": c}) for c in SHELL] + FILES


def test_at_least_120_everyday_calls():
    assert len(CASES) >= 120


@pytest.mark.parametrize("tool,tool_input", CASES, ids=[f"{t}:{list(i.values())[0]}"[:90] for t, i in CASES])
def test_everyday_call_has_no_opinion(tool, tool_input):
    d = ar.decide(tool, tool_input, cwd=CWD, home=HOME)
    assert d is None, f"{d.rule_id if d else ''}: {d.evidence if d else ''}"


def test_a_recursive_move_from_outside_is_held():
    d = ar.decide("Bash", {"command": "mv ~/Downloads/photos ./docs/"}, cwd=CWD, home=HOME)
    assert d is not None and d.rule_id == "sv.action.delete_outside_workspace"


def test_the_everyday_check_detects_over_blocking(monkeypatch):
    """Widen one table and the same everyday calls are reported: the suite
    can fail, so its passing run means something."""
    monkeypatch.setattr(ar, "STARTUP_PATTERNS", ar.STARTUP_PATTERNS + (CWD + "/*",))
    flagged = [c for c in CASES if ar.decide(c[0], c[1], cwd=CWD, home=HOME) is not None]
    assert len(flagged) >= 5
