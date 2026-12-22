#!/usr/bin/env python3
"""Deterministic checks for this repo. Run by the git hooks and by CI.

  python3 checks/run.py --staged      # pre-commit: the index (exactly what will be committed) + commit identity
  python3 checks/run.py --msg FILE    # commit-msg: the commit message
  python3 checks/run.py --all         # CI: every tracked file, every identity, every commit message
  python3 checks/run.py --local       # this machine: its own settings.json and Claude Code version (never in CI)

Checks:
  identity   author and committer email must be GitHub noreply addresses (git var, so env and --author count)
  scan       secrets, absolute user paths, and a deny list of employer/project terms in file content, file
             paths and commit messages. The deny list is kept OUT of the repo: env DENY_PATTERNS (CI secret)
             or ~/.config/dot-claude/deny-patterns.txt. Patterns are case-insensitive unless they opt out
             with (?-i:...). A line ending in "scan:ignore" is exempt from the secret patterns only.
  agents     agents/*.md and *.md.archived: name == file name, description, model listed in
             checks/models.txt, a valid effort (archived files pinned to a legacy model may omit it)
  toc        markdown files with a TOC marker are up to date (bin/md-toc.py --check)
  allowlist  every literal path the .gitignore allow-list names is tracked
  guard      hooks/secret-file-guard.py passes checks/test_secret_guard.py
  wiring     settings.portable.json runs the guard fail-closed on every tool it covers
  selftest   checks/test_run.py: the agents, wiring and local checks fail when they should

--local checks (pull does not merge settings.portable.json, and an old Claude Code cannot run a new model):
  settings   this machine's settings.json has the same plain top-level values, spawn depth, subagent model and effort
             level for that model as settings.portable.json (only those keys are read and printed), and
             CLAUDE_CODE_EFFORT_LEVEL, which overrides every agent's effort, is not set
  wiring     the same guard wiring as above, in settings.json (the command itself may differ)
  version    the terminal `claude` and the newest desktop session are at least the highest min= in models.txt
  testguard  hooks/test_local_test_guard.py passes, on a machine that has it

Nothing is skipped: a missing deny list, a missing guard, an unreadable file or a crashing check is a failure.
One exception, printed as a note: without a `claude` on PATH, --local checks the version of the desktop app only.
Exit 0 = all passed, 1 = something failed (every failure is printed).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAILS = []

SECRET_PATTERNS = [
    (r"gh[opsur]_[A-Za-z0-9]{30,}", "GitHub token"),
    (r"github_pat_[A-Za-z0-9_]{30,}", "GitHub fine-grained token"),
    (r"glpat-[A-Za-z0-9_-]{20,}", "GitLab token"),
    (r"sk-ant-[A-Za-z0-9_-]{20,}", "Anthropic API key"),
    (r"xox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key"),
    (r"eyJ[\w-]{10,}\.[\w-]{10,}\.", "JWT"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
    (r"(?i)(?:password|passwd|api[_-]?key|secret|token|(?<![a-z])pat(?![a-z]))\w*['\"]?\s*[:=]\s*['\"]?"
     r"(?=[A-Za-z0-9_\-+=]*[0-9])(?=[A-Za-z0-9_\-+=]*[A-Za-z])[A-Za-z0-9_\-+=]{12,}", "credential assignment"),
    (r"/Users/(?!Shared/)[A-Za-z][\w.-]*/", "absolute macOS user path"),
    (r"(?i)\b[A-Z]:[\\/]+Users[\\/]+\w", "absolute Windows user path"),
    (r"/home/[a-z][\w.-]*/", "absolute Linux user path"),
    (r"-Users-[A-Za-z][\w.]*-[A-Za-z]", "encoded user path (Claude project folder name)"),
]
NOREPLY = re.compile(r"^(?:\d+\+)?[A-Za-z0-9-]+(?:\[bot\])?@users\.noreply\.github\.com$|^noreply@github\.com$")
IGNORE_MARK = "scan:ignore"
EFFORTS = ("low", "medium", "high", "xhigh", "max")
LOCAL_TIMEOUT = 30  # seconds for a program that --local starts: it runs inside `git pull`, which must not hang


def fail(check, msg):
    FAILS.append(f"[{check}] {msg}")


def decode(blob):
    """Text of a file as git stores it: UTF-16 with a BOM is decoded as such, so it cannot hide from the scan."""
    if blob[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return blob.decode("utf-16", "replace")
    return blob.decode("utf-8", "replace")


def run(cmd, data=None, timeout=None):
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def git(*args):
    rc, out, err = run(["git", "-C", str(ROOT), "-c", "core.quotepath=false", *args])
    if rc != 0:
        raise RuntimeError(f"git {' '.join(args)}: {err.strip()}")
    return out


def git_bytes(*args):
    r = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout


def tracked(staged):
    """(path, text) pairs: the index for --staged (only files this commit adds or changes), else every tracked file."""
    if staged:
        names = [n for n in git("diff", "--cached", "--name-only", "-z", "--diff-filter=d").split("\0") if n]
    else:
        names = [n for n in git("ls-files", "-z").split("\0") if n]
    for n in names:
        blob = git_bytes("show", f":{n}") if staged else (ROOT / n).read_bytes()
        yield n, decode(blob)


def index_text(path):
    return decode(git_bytes("show", f":{path}"))


def load_deny():
    raw, src = os.environ.get("DENY_PATTERNS"), "env DENY_PATTERNS"
    if not raw:
        p = Path(os.environ.get("DOT_CLAUDE_DENY", Path.home() / ".config" / "dot-claude" / "deny-patterns.txt"))
        src = str(p)
        if not p.is_file():
            fail("scan", f"deny list missing: create {p} (one regex per line, UTF-8) or set DENY_PATTERNS. "
                         "Without it the employer-data check cannot run, and a check that cannot run is not a pass.")
            return []
        raw = p.read_text(encoding="utf-8-sig")
    out = []
    for no, line in enumerate(raw.splitlines(), 1):
        p = line.strip()
        if not p or p.startswith("#"):
            continue
        if "\ufeff" in p:
            fail("scan", f"deny list {src} line {no}: contains a byte-order mark; save the file as UTF-8 without BOM")
            continue
        try:
            out.append((no, re.compile(p, re.I)))
        except re.error as e:
            fail("scan", f"deny list {src} line {no}: invalid regex ({e.msg})")  # never print the pattern itself
    if not out:
        fail("scan", f"deny list {src} has no patterns")
    return out


def scan_text(where, text, deny, secrets=True):
    for i, line in enumerate(text.splitlines(), 1):
        if secrets:
            ignored = line.rstrip().endswith(IGNORE_MARK)
            for pat, what in SECRET_PATTERNS:
                if ignored and "path" in what:
                    continue
                if re.search(pat, line):
                    fail("scan", f"{where}:{i}: {what}")
        for no, d in deny:
            if d.search(line):
                fail("scan", f"{where}:{i}: matches deny-list line {no} (employer/project term)")


def identity_ok(ident, label):
    m = re.search(r"<([^>]*)>", ident)
    email = m.group(1) if m else ""
    if not NOREPLY.match(email):
        domain = email.split("@")[-1] if "@" in email else "(none)"
        fail("identity", f"{label} email is not a GitHub noreply address (domain {domain!r}); in this repo run "
                         "`git config user.email <id>+<login>@users.noreply.github.com` and check GIT_*_EMAIL / --author")


def added_lines(sha):
    """Lines a commit adds, grouped by file (the history check: a secret added and later removed still counts)."""
    out, cur = {}, None
    for l in decode(git_bytes("show", "--format=", "--no-color", "--unified=0", sha)).splitlines():
        if l.startswith("+++ "):
            cur = l[6:] if l.startswith("+++ b/") else None
        elif cur and l.startswith("+"):  # scan_text applies the scan:ignore rule (paths only), as for the tree
            out.setdefault(cur, []).append(l[1:])
    return out


def check_identity(staged):
    if staged:
        identity_ok(git("var", "GIT_AUTHOR_IDENT"), "author")
        identity_ok(git("var", "GIT_COMMITTER_IDENT"), "committer")
    else:
        for line in sorted(set(git("log", "--format=<%ae>%n<%ce>").splitlines())):
            if line:
                identity_ok(line, "a commit in history:")


def check_scan(staged, deny):
    for name, text in tracked(staged):
        scan_text(name, name, deny, secrets=False)  # the path itself
        scan_text(name, text, deny)
    if not staged:
        for sha in git("rev-list", "HEAD").split():
            scan_text(f"commit {sha[:7]} message", git("log", "-1", "--format=%B%n%an%n%cn", sha), deny)
            for path, lines in added_lines(sha).items():
                # Test fixtures may hold path-shaped strings on purpose; secrets and deny terms are still checked.
                fixture = path.startswith("checks/test_")
                text = "\n".join(l for l in lines if not (fixture and re.search(r"(?i)[A-Z]:[\\/]+Users|/Users/|/home/", l)))
                scan_text(f"commit {sha[:7]} {path} (added lines)", text, deny)


def frontmatter(text):
    if not text.startswith("---"):
        return None
    end = text.find("\n---", 3)
    if end < 0:
        return None
    fm = {}
    for line in text[3:end].splitlines():
        m = re.match(r"^([A-Za-z][\w-]*):\s*(.*?)\s*(?:\s#.*)?$", line)
        if m:
            fm[m.group(1)] = m.group(2).strip().strip("'\"")
    return fm


def parse_models(text):
    """(allowed IDs, legacy IDs, highest min= version as a tuple or None) from checks/models.txt."""
    allowed, legacy, minimum = set(), set(), None
    for line in text.splitlines():
        parts = line.split("#")[0].split()
        if not parts:
            continue
        for flag in parts[1:]:
            if flag == "legacy":
                continue
            if not re.fullmatch(r"min=\d+\.\d+\.\d+", flag):
                raise ValueError(f"checks/models.txt: unknown field {flag!r} for {parts[0]}")
            minimum = max(minimum or (0,), version_tuple(flag))
        if "legacy" not in parts[1:] and len(parts) == 1:
            raise ValueError(f"checks/models.txt: {parts[0]} needs min=X.Y.Z, the oldest Claude Code that can run it")
        (legacy if "legacy" in parts[1:] else allowed).add(parts[0])
    return allowed, legacy, minimum


def version_tuple(text):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


def agent_problems(path, text, allowed, legacy):
    """What is wrong with one agent file."""
    n = path.split("/", 1)[1]
    if "/" in n or not (n.endswith(".md") or n.endswith(".md.archived")):
        return [f"{path}: not an agent file (*.md or *.md.archived directly under agents/)"]
    archived = n.endswith(".archived")
    stem = n[: -len(".md.archived")] if archived else n[: -len(".md")]
    fm = frontmatter(text)
    if fm is None:
        return [f"{path}: no YAML frontmatter"]
    out = [f"{path}: missing {key}:" for key in ("name", "description", "model") if not fm.get(key)]
    if fm.get("name") and fm["name"] != stem:
        out.append(f"{path}: name {fm['name']!r} does not match the file name {stem!r}")
    model, effort = fm.get("model", ""), fm.get("effort", "")
    if model in legacy:
        if not archived:
            out.append(f"{path}: legacy model {model} is allowed only in an archived agent")
    elif model and model not in allowed:
        out.append(f"{path}: model {model!r} is not in checks/models.txt (pin an explicit current ID, "
                   "or add it there deliberately)")
    if effort and effort not in EFFORTS:
        out.append(f"{path}: effort {effort!r} is not one of {', '.join(EFFORTS)}")
    if not effort and model not in legacy:
        out.append(f"{path}: missing effort: (Claude Code defaults to medium silently)")
    return out


def check_agents(staged):
    models = index_text("checks/models.txt") if staged else (ROOT / "checks" / "models.txt").read_text(encoding="utf-8")
    allowed, legacy, _ = parse_models(models)
    for path in [n for n in git("ls-files", "-z", "agents/").split("\0") if n]:
        text = index_text(path) if staged else (ROOT / path).read_text(encoding="utf-8")
        for problem in agent_problems(path, text, allowed, legacy):
            fail("agents", problem)


def check_toc(staged):
    with tempfile.TemporaryDirectory() as tmp:
        for name, text in tracked(staged):
            if not name.endswith(".md") or "TOC:start" not in text:
                continue
            copy = Path(tmp) / Path(name).name
            copy.write_text(text, encoding="utf-8", newline="")
            rc, out, err = run([sys.executable, str(ROOT / "bin" / "md-toc.py"), str(copy), "--check"])
            if rc != 0:
                fail("toc", f"{name}: {(out + err).strip().splitlines()[-1] if (out + err).strip() else 'stale'}"
                            f" — run bin/md-toc.py {name}")


def check_allowlist():
    files = set(n for n in git("ls-files", "-z").split("\0") if n)
    gi = index_text(".gitignore")
    for line in gi.splitlines():
        line = line.split(" #")[0].strip()
        m = re.match(r"^!/(.+?)/?$", line)
        if not m or any(c in m.group(1) for c in "*?["):
            continue
        p = m.group(1)
        if p not in files and not any(f.startswith(p + "/") for f in files):
            fail("allowlist", f".gitignore allows /{p}, but nothing there is tracked")


def check_guard(staged):
    if "hooks/secret-file-guard.py" not in git("ls-files", "hooks/"):
        fail("guard", "hooks/secret-file-guard.py is not tracked")
        return
    with tempfile.TemporaryDirectory() as tmp:
        guard = Path(tmp) / "secret-file-guard.py"
        test = Path(tmp) / "test_secret_guard.py"
        guard.write_bytes(git_bytes("show", ":hooks/secret-file-guard.py") if staged
                          else (ROOT / "hooks" / "secret-file-guard.py").read_bytes())
        test.write_bytes(git_bytes("show", ":checks/test_secret_guard.py") if staged
                         else (ROOT / "checks" / "test_secret_guard.py").read_bytes())
        r = subprocess.run([sys.executable, str(test)], capture_output=True,
                           env={**os.environ, "GUARD_PATH": str(guard)})
        if r.returncode != 0:
            fail("guard", (r.stdout + r.stderr).decode("utf-8", "replace").strip())


def wiring_problems(where, settings):
    """The guard must run fail-closed on every tool it covers."""
    entries = [(m.get("matcher", ""), h)
               for m in settings.get("hooks", {}).get("PreToolUse", [])
               for h in m.get("hooks", []) if "secret-file-guard.py" in h.get("command", "")]
    if len(entries) != 1:
        return [f"{where} must wire secret-file-guard.py once in PreToolUse, found {len(entries)}"]
    matcher, hook = entries[0]
    out = []
    if settings.get("disableAllHooks"):
        out.append(f"{where}: disableAllHooks is set, so no hook runs, the guard included")
    if hook.get("async") or hook.get("asyncRewake"):
        out.append(f"{where}: guard hook runs in the background (async), so it cannot block a call")
    missing = {"Bash", "Read", "Grep", "PowerShell"} - set(matcher.split("|"))
    if missing and matcher not in ("", "*"):  # these two match every tool
        out.append(f"{where}: guard matcher lacks {', '.join(sorted(missing))}")
    if hook.get("onFailure") != "block":
        out.append(f'{where}: guard hook needs "onFailure": "block": without it a crashed guard lets every call through')
    if not isinstance(hook.get("timeout"), int) or hook["timeout"] < 10:
        out.append(f"{where}: guard hook timeout must be >= 10 s: with onFailure block a slow start blocks the call")
    return out


def load_json(raw):
    return json.loads(decode(raw).lstrip("\ufeff"))


def check_guard_wiring(staged):
    raw = git_bytes("show", ":settings.portable.json") if staged else (ROOT / "settings.portable.json").read_bytes()
    for problem in wiring_problems("settings.portable.json", load_json(raw)):
        fail("wiring", problem)


def check_selftest(staged):
    with tempfile.TemporaryDirectory() as tmp:
        for n in ("run.py", "test_run.py"):
            (Path(tmp) / n).write_bytes(git_bytes("show", f":checks/{n}") if staged
                                        else (ROOT / "checks" / n).read_bytes())
        r = subprocess.run([sys.executable, str(Path(tmp) / "test_run.py")], capture_output=True)
        if r.returncode != 0:
            fail("selftest", (r.stdout + r.stderr).decode("utf-8", "replace").strip())


# --local: what this machine really runs. Only the keys named here are read; no other value is ever printed.

def shared_values(settings, model_id, plain):
    env = settings.get("env") or {}
    level = ((settings.get("modelSettings") or {}).get(model_id) or {}).get("effortLevel")
    return {
        **{key: settings.get(key) for key in plain},
        "env.CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH": env.get("CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH"),
        "env.CLAUDE_CODE_SUBAGENT_MODEL": env.get("CLAUDE_CODE_SUBAGENT_MODEL"),
        # Not in the shared file on purpose: it overrides every other level, the effort: of the agent files included.
        "env.CLAUDE_CODE_EFFORT_LEVEL": env.get("CLAUDE_CODE_EFFORT_LEVEL"),
        f"modelSettings.{model_id}.effortLevel": level,
    }


def settings_problems(portable, local):
    model_id = portable["env"]["CLAUDE_CODE_SUBAGENT_MODEL"]
    plain = [key for key, value in portable.items() if not isinstance(value, (dict, list))]
    want, have = shared_values(portable, model_id, plain), shared_values(local, model_id, plain)
    return [f"settings.json {key} is {have[key]!r}, settings.portable.json has {want[key]!r}"
            for key in want if have[key] != want[key]]


def version_problem(what, version, minimum, fix):
    """None if the version is new enough. An unknown version is a problem, never a pass."""
    need = ".".join(map(str, minimum))
    if version_tuple(version) is None:
        return f"{what} version unknown (need {need}): {fix}"
    if version_tuple(version) < minimum:
        return f"{what} is {version}, but the models in checks/models.txt need {need}: {fix}"
    return None


def newest_desktop_version(projects):
    """(timestamp, version) of the newest transcript entry written by the desktop app, or None."""
    best = None
    files = sorted(((p.stat().st_mtime, p) for p in projects.glob("*/*.jsonl")), key=lambda x: x[0], reverse=True)
    for mtime, path in files:
        # An entry is never newer than its file, so older files cannot hold a newer entry.
        if best and datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") < best[0][:19]:
            break
        with path.open("rb") as f:
            f.seek(max(0, path.stat().st_size - 1_000_000))
            for line in f.read().splitlines():
                if b'"claude-desktop"' not in line:
                    continue
                try:
                    e = json.loads(line)
                except ValueError:  # the first line of the tail may be cut
                    continue
                if e.get("entrypoint") == "claude-desktop" and e.get("version") and e.get("timestamp"):
                    best = max(best or ("", ""), (e["timestamp"], e["version"]))
    return best


def check_local_settings():
    portable = load_json((ROOT / "settings.portable.json").read_bytes())
    path = ROOT / "settings.json"
    if not path.is_file():
        fail("settings", "settings.json is missing: merge settings.portable.json into it")
        return
    try:
        local = load_json(path.read_bytes())
    except ValueError as e:
        fail("settings", f"settings.json is not valid JSON: {e}")
        return
    for problem in settings_problems(portable, local):
        fail("settings", problem)
    if os.environ.get("CLAUDE_CODE_EFFORT_LEVEL"):
        fail("settings", "CLAUDE_CODE_EFFORT_LEVEL is set in the environment: it overrides the effort of every session "
                         "and agent file; unset it in the shell profile (Windows: user environment variables)")
    for problem in wiring_problems("settings.json", local):
        fail("wiring", problem)


def check_local_version():
    minimum = parse_models((ROOT / "checks" / "models.txt").read_text(encoding="utf-8"))[2]
    if not minimum:
        fail("version", "checks/models.txt has no min= field, so nothing can be compared")
        return
    cli = shutil.which("claude")
    if cli:
        try:
            rc, out, _ = run([cli, "--version"], b"", LOCAL_TIMEOUT)
        except subprocess.TimeoutExpired:
            rc, out = 1, ""
        problem = version_problem("terminal claude", out.strip() if rc == 0 else "", minimum, "run `claude update`")
        if problem:
            fail("version", problem)
    else:
        print("note: no `claude` on PATH, so only the desktop app was checked")
    newest = newest_desktop_version(ROOT / "projects")
    seen = f" (newest desktop session: {newest[0][:16]}Z)" if newest else ""
    problem = version_problem("desktop app", newest[1] if newest else "", minimum,
                              "update the desktop app, open a session there and rerun" + seen)
    if problem:
        fail("version", problem)


def check_local_testguard():
    test = ROOT / "hooks" / "test_local_test_guard.py"
    if test.is_file():
        rc, out, err = run([sys.executable, str(test)], b"", 4 * LOCAL_TIMEOUT)
        if rc != 0:
            fail("testguard", (out + err).strip()[-2000:])


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    mode = args[0] if args else ""
    if mode not in ("--staged", "--all", "--msg", "--local"):
        print(__doc__)
        return 2
    try:
        if mode == "--msg":
            if len(args) < 2:
                fail("internal", "--msg needs the commit message file")
            else:
                text = Path(args[1]).read_bytes().decode("utf-8", "replace")
                text = re.split(r"(?m)^# -+ >8 -+\r?$", text)[0]  # `git commit -v`: the diff below is not the message
                scan_text("commit message", text, load_deny())
                check_identity(True)
        else:
            staged = mode == "--staged"
            if mode == "--local":
                steps = (check_local_settings, check_local_version, check_local_testguard)
            else:
                deny = load_deny()
                steps = (lambda: check_identity(staged), lambda: check_scan(staged, deny),
                         lambda: check_agents(staged), lambda: check_toc(staged), check_allowlist,
                         lambda: check_guard(staged), lambda: check_guard_wiring(staged),
                         lambda: check_selftest(staged))
            for step in steps:
                try:
                    step()
                except Exception as e:  # a check that crashes must fail, never pass
                    fail("internal", f"{type(e).__name__}: {e}")
    except Exception as e:
        fail("internal", f"{type(e).__name__}: {e}")
    if FAILS:
        print("dot-claude checks FAILED:", *FAILS, sep="\n  ", file=sys.stderr)
        return 1
    print(f"dot-claude checks passed ({mode[2:]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
