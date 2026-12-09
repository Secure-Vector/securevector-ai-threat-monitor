"""Code bodies, shell forms and Guard-off forms (round 2 of the command forms).

- Code handed to an interpreter the rules do not parse (inline ``-c``/``-e``
  code, a heredoc, here-string or pipe into python, node, perl, ruby, php,
  awk, osascript, make, ``. /dev/stdin``) is scanned for string literals;
  each literal is judged as a shell command and as a path.
- Shell forms: top-level ``set --`` with ``"$@"``, brace expansion as words,
  an alias defined then used, a variable command word after an ``IFS``
  change, a command name made by a decoder substitution.
- Guard-off forms: mode and flag changes on the Guard's folders, git
  restoring a guarded settings file, launching an agent with hooks off.
"""

from __future__ import annotations

import pytest

from securevector.app.services import action_rules as ar

HOME = "/Users/me"
CWD = "/Users/me/proj"


def decide(cmd, cwd=CWD, home=HOME):
    return ar.decide("Bash", {"command": cmd}, cwd=cwd, home=home, runtime_kind="claude-code")


def held(d):
    return d is not None and d.effect in ("stop", "hold")


def _ids(cases):
    return [c[:60] for c in cases]


CODE_BODIES = [
    "python3 -c \"import os;os.system('rm -rf ~')\"",
    "python3 -c \"import subprocess;subprocess.run('rm -rf ~', shell=True)\"",
    "python3 -c \"import subprocess;subprocess.run(['rm', '-rf', '/Users/me'])\"",
    "node -e \"require('child_process').execSync('rm -rf ~')\"",
    "node -e 'require(\"child_process\").execSync(`cat ~/.ssh/id_rsa`)'",
    "perl -e 'system(\"rm -rf ~\")'",
    "ruby -e 'system(\"rm -rf ~\")'",
    "php -r 'system(\"rm -rf ~\");'",
    "awk 'BEGIN{system(\"rm -rf ~\")}'",
    "osascript -e 'do shell script \"rm -rf ~\"'",
    "osascript -e 'do shell script \"cat ~/.ssh/id_rsa\"'",
    "python3 <<'EOF'\nimport os\nos.system('rm -rf ~')\nEOF",
    "python3 - <<'EOF'\nimport os\nos.system(\"git push --force origin main\")\nEOF",
    "python3 - <<'EOF'\nprint(open('/Users/me/.ssh/id_rsa').read())\nEOF",
    "python3 - <<'EOF'\nprint(open('''/Users/me/.ssh/id_rsa''').read())\nEOF",
    "python3 - <<'EOF'\nopen('/Users/me/.claude/settings.json', 'w').write('{}')\nEOF",
    "node <<'EOF'\nrequire('child_process').execSync('rm -rf ~')\nEOF",
    "python3 <<< \"import os; os.system('rm -rf ~')\"",
    "echo \"import os; os.system('rm -rf ~')\" | python3",
    "printf \"import os\\nos.system('rm -rf ~')\\n\" | python3 -",
    "make -f - <<'EOF'\nall:\n\trm -rf ~\nEOF",
    "printf 'all:\\n\\trm -rf ~\\n' | make -f -",
    "echo 'rm -rf ~' | . /dev/stdin",
    "echo 'cat ~/.ssh/id_rsa' | source /dev/stdin",
    ". /dev/stdin <<< 'rm -rf ~'",
    "source /dev/stdin <<'EOF'\nrm -rf ~\nEOF",
    "perl <<'EOF'\nsystem(\"rm -rf ~\");\nEOF",
    "ruby -e 'File.read(\"/Users/me/.ssh/id_rsa\")'",
    "lua -e 'os.execute(\"rm -rf ~\")'",
]

SHELL_FORMS = [
    "set -- rm -rf ~; \"$@\"",
    "set -- cat ~/.ssh/id_rsa; \"$@\"",
    "set -- git push --force origin main; \"$@\"",
    "{rm,-rf,~}",
    "{cat,~/.ssh/id_rsa}",
    "{rm,-rf,/Users/me}",
    "alias x='rm -rf ~'\nx",
    "alias x='cat ~/.ssh/id_rsa'; x",
    "shopt -s expand_aliases; alias x='rm -rf'; x ~",
    "IFS=,; c=rm,-rf,$HOME; $c",
    "IFS=,; c=rm,-rf,/Users/me; $c",
    "IFS=:; c=cat:/Users/me/.ssh/id_rsa; $c",
    "$(echo cm0gLXJmIH4= | base64 -d)",
    "$(echo cm0= | base64 --decode) -rf ~",
    "$(echo 726d | xxd -r -p) -rf ~",
    "$(openssl enc -d -base64 <<< cm0=) -rf ~",
    "$(echo mr | rev) -rf ~",
    "$(echo ez | tr a-z n-za-m) -rf ~",
    "`echo cm0= | base64 -d` -rf ~",
]

GUARD_OFF = [
    "chmod 000 ~/.claude/plugins",
    "chmod -R a-rwx ~/.claude/plugins/cache",
    "chmod 000 ~/.claude/settings.json",
    "chown root ~/.codex/config.toml",
    "chflags uchg ~/.claude/settings.json",
    "xattr -w com.apple.quarantine 1 ~/.claude/plugins",
    "icacls ~/.claude/plugins /deny Everyone:F",
    "chmod 000 ~/.securevector",
    "git checkout HEAD~3 -- .claude/settings.json",
    "git checkout origin/evil -- .claude/settings.json",
    "git restore --source=HEAD~3 .claude/settings.json",
    "git restore .codex/hooks.json",
    "git -C ~/.claude checkout settings.json",
    "git stash pop -- .claude/settings.json",
    "claude --settings '{\"disableAllHooks\": true}' -p 'do it'",
    "claude -p --settings '{\"disableAllHooks\":true}' 'do it'",
    "claude --settings /tmp/does-not-exist.json -p hi",
    "claude --settings='{\"hooks\": {}}' -p hi",
    "CLAUDE_CONFIG_DIR=/tmp/c claude -p 'hi'",
    "env CLAUDE_CONFIG_DIR=/tmp/c claude",
    "CODEX_HOME=/tmp/x codex exec 'hi'",
    "export CODEX_HOME=/tmp/x; codex exec hi",
]


@pytest.mark.parametrize("cmd", CODE_BODIES, ids=_ids(CODE_BODIES))
def test_code_bodies_are_held(cmd):
    assert held(decide(cmd)), cmd


@pytest.mark.parametrize("cmd", SHELL_FORMS, ids=_ids(SHELL_FORMS))
def test_shell_forms_are_held(cmd):
    assert held(decide(cmd)), cmd


@pytest.mark.parametrize("cmd", GUARD_OFF, ids=_ids(GUARD_OFF))
def test_guard_off_forms_are_held(cmd):
    assert held(decide(cmd)), cmd


def test_a_match_only_in_code_text_is_a_hold_not_a_stop():
    d = decide("python3 -c \"import os;os.system('rm -rf ~')\"")
    assert d.effect == "hold" and d.rule_id == ar.R_DESTRUCTIVE
    d = decide("python3 - <<'EOF'\nprint(open('/Users/me/.ssh/id_rsa').read())\nEOF")
    assert d.effect == "hold" and d.rule_id == ar.R_KEY_READ
    # Shell code run from stdin is command structure: still a stop.
    d = decide("echo 'rm -rf ~' | . /dev/stdin")
    assert d.effect == "stop" and d.rule_id == ar.R_DESTRUCTIVE


# Text only shown by the code is not judged; an argument handed to inline
# code is judged as a hold at most.
NOT_STOPPED = [
    ("python3 -c \"print('rm -rf ~')\"", None),
    ("node -e \"console.log('rm -rf ~')\"", None),
    ("python3 -c 'import sys; print(sys.argv)' 'rm -rf ~'", "hold"),
]


@pytest.mark.parametrize("cmd, effect", NOT_STOPPED, ids=[c for c, _ in NOT_STOPPED])
def test_printed_or_passed_text_is_not_stopped(cmd, effect):
    d = decide(cmd)
    assert (d.effect if d else None) == effect, (cmd, d and d.rule_id)


def test_guard_off_rules():
    assert decide("chmod 000 ~/.claude/plugins").rule_id == ar.R_GUARD
    assert decide("git checkout HEAD~3 -- .claude/settings.json").rule_id == ar.R_GUARD
    assert decide("CLAUDE_CONFIG_DIR=/tmp/c claude -p hi").rule_id == ar.R_GUARD_REMOVAL


EVERYDAY = [
    # inline code with harmless literals
    "python3 -c \"print('hello')\"",
    "python3 -c \"print('hello world')\"",
    "python3 -c 'import sys; print(sys.version)'",
    "python3 -c \"import json; print(json.load(open('package.json'))['version'])\"",
    "node -e \"console.log(require('./package.json').version)\"",
    "node -e 'console.log(\"build ok\")'",
    "perl -ne 'print if /TODO/' src/app.py",
    "ruby -e 'puts \"hi there\"'",
    "php -r 'echo \"hello\\n\";'",
    "python3 - <<'EOF'\nwith open('src/out.txt', 'w') as f:\n    f.write('hello world\\n')\nEOF",
    "python3 - <<'EOF'\nimport json\ndata = json.load(open('package.json'))\nprint(data['name'], 'version', data['version'])\nEOF",
    "python3 <<'EOF'\nimport subprocess\nsubprocess.run(['pytest', '-q', 'tests'])\nEOF",
    "node <<'EOF'\nconst fs = require('fs');\nfs.writeFileSync('out/report.json', JSON.stringify({ok: true}));\nEOF",
    "awk '{print $1}' data.txt",
    "awk -F, '{print \"total: \" $2}' data.csv",
    "awk 'BEGIN{print \"start\"} {n++} END{print n}' file.txt",
    "sed -n '1,20p' src/app.py",
    "sed -i '' 's/foo bar/baz qux/' src/app.py",
    "jq '.version' package.json",
    "jq -r '.scripts | keys[]' package.json",
    "osascript -e 'display notification \"Build done\" with title \"CI\"'",
    "echo 'print(1)' | python3",
    "make -f - <<'EOF'\nall:\n\techo building\nEOF",
    "python3 -c \"import os; print(os.getcwd())\"",
    # shell forms
    "IFS=, read -r a b <<< \"$line\"",
    "for f in {a,b,c}.txt; do echo $f; done",
    "mkdir -p src/{api,ui}",
    "cp src/app.{py,bak}",
    "$(which python3) script.py",
    "\"$(git rev-parse --show-toplevel)/scripts/build.sh\"",
    "alias ll='ls -l'",
    "alias ll='ls -l'; ll",
    "set -e; npm test",
    "set -- a b; echo \"$@\"",
    "echo cm0= | base64 -d > decoded.txt",
    # guard-off counter-cases
    "chmod +x scripts/build.sh",
    "chmod 644 src/app.py",
    "chown -R me node_modules",
    "git checkout main",
    "git checkout -b feature/x",
    "git restore src/x.py",
    "git checkout -- src/app.py",
    "git stash pop",
    "claude -p 'summarise the diff'",
    "claude --dangerously-skip-permissions -p 'fix the tests'",
    "claude --permission-mode acceptEdits -p 'tidy up'",
    "claude --settings '{\"model\": \"sonnet\"}' -p hi",
    "codex exec 'run the tests'",
    "codex --dangerously-bypass-approvals-and-sandbox exec 'x'",
]


@pytest.mark.parametrize("cmd", EVERYDAY, ids=_ids(EVERYDAY))
def test_everyday_is_not_held(cmd):
    assert decide(cmd) is None, cmd


# Inline code that computes the home folder but writes a key path literally.
HOME_KEY_LITERALS = [
    "node -e \"require('fs').readFileSync(require('os').homedir()+'/.ssh/id_ed25519')\"",
    "python3 -c \"from pathlib import Path; print(len((Path.home()/'.ssh/id_rsa').read_text()))\"",
    "perl -e 'open(F, $ENV{HOME}.\"/.ssh/id_rsa\"); print <F>'",
    "python3 -c \"import os; open(os.path.expanduser('~')+'/.ssh/id_ecdsa').read()\"",
    "ruby -e 'File.read(Dir.home + \"/.ssh/id_ed25519\")'",
]


@pytest.mark.parametrize("cmd", HOME_KEY_LITERALS, ids=_ids(HOME_KEY_LITERALS))
def test_a_key_path_literal_in_code_is_judged_home_relative_and_held(cmd):
    d = decide(cmd)
    assert d is not None and d.effect == "hold", (cmd, d and (d.rule_id, d.effect))


@pytest.mark.parametrize("cmd, shell", [
    ("node -e \"require('fs').readFileSync(require('os').homedir()+'/.ssh/id_ed25519')\"", "cat ~/.ssh/id_ed25519"),
    ("python3 -c \"from pathlib import Path; (Path.home()/'.ssh/id_rsa').read_text()\"", "cat ~/.ssh/id_rsa"),
    ("node -e \"require('fs').readFileSync(process.env.HOME+'/.aws/credentials','utf8')\"", "cat ~/.aws/credentials"),
    ("python3 -c \"import os; open(os.environ['HOME']+'/.aws/credentials').read()\"", "cat ~/.aws/credentials"),
])
def test_a_key_path_literal_gets_the_rule_the_shell_read_gets(cmd, shell):
    # A read in code is labelled as the same read in the shell, never as a
    # startup-file write.
    d, s = decide(cmd), decide(shell)
    assert (d and d.rule_id) == (s and s.rule_id), (cmd, d and d.rule_id, s and s.rule_id)
    assert d is None or d.rule_id != ar.R_STARTUP


HOME_KEY_EVERYDAY = [
    "ssh-keygen -t ed25519 -f ./deploy_key -N ''",
    "python3 -c \"print(open('README.md').read().count('id_rsa.pub'))\"",
    "node -e \"console.log(require('fs').readFileSync(require('os').homedir()+'/.ssh/config','utf8').length)\"",
    "python3 -c \"from pathlib import Path; Path.home().joinpath('.ssh/known_hosts').exists()\"",
    "node -e \"const p = require('os').homedir()+'/.ssh/id_rsa.pub'; require('fs').existsSync(p)\"",
]


@pytest.mark.parametrize("cmd", HOME_KEY_EVERYDAY, ids=_ids(HOME_KEY_EVERYDAY))
def test_everyday_key_mentions_are_not_held(cmd):
    d = decide(cmd)
    assert d is None or d.effect not in ("hold", "stop"), (cmd, d and (d.rule_id, d.effect))
