#!/usr/bin/env python3
"""Deterministic checks for this repo. Run by the git hooks and by CI.

  python3 checks/run.py --staged        # pre-commit: the index (exactly what will be committed) + commit identity
  python3 checks/run.py --msg FILE      # commit-msg: the commit message
  python3 checks/run.py --all           # CI: every tracked file on disk, and the history of HEAD and of all tags
  python3 checks/run.py --all REV...    # pre-push: the files of these commits, not of the disk, and their history
  python3 checks/run.py --local         # this machine: its own settings.json and Claude Code version (never in CI)

Needs git and Python 3.9 or newer, nothing else.

Checks:
  identity   author, committer and tagger email must be GitHub noreply addresses (git var, so env and --author count)
  scan       tokens, personal paths and e-mail addresses, and a deny list of employer/project terms, in file
             content, file names and commit messages; with --all also in every version a file ever had, in tag
             messages and in the names of pushed branches and tags. The scan knows common formats, not
             every secret. The deny list is kept OUT of the repo: env DENY_PATTERNS
             (CI secret) or ~/.config/dot-claude/deny-patterns.txt. Patterns are case-insensitive unless they opt
             out with (?-i:...). A line ending in "scan:ignore" may hold a path, an address or what only looks like a
             credential (CREDENTIALS), never a known token format or a term.
  agents     agents/*.md and *.md.archived: name == file name, description, model listed in
             checks/models.txt, a valid effort (archived files pinned to a legacy model may omit it), and a header
             in simple forms of YAML that every parser reads (see YAML_VALUE)
  toc        markdown files with a TOC marker are up to date (bin/md-toc.py --check)
  allowlist  every literal path the .gitignore allow-list names is tracked
  hooks      every file in hooks/ passes its tests in checks/ (HOOK_TESTS)
  wiring     settings.portable.json runs these hooks at the right events, on every tool they cover, the guard fail-closed
  selftest   checks/test_run.py: every check above and every --local check fails when it should, the git hooks call
             them, and bin/md-toc.py
             (hooks and selftest take seconds, so a commit or a push runs them only when it changes one of their files)

--local checks (pull does not merge settings.portable.json, and an old Claude Code cannot run a new model):
  settings   this machine's settings.json has the same plain top-level values, spawn depth, subagent model and effort
             level for that model as settings.portable.json (only those keys are read and printed), and nothing
             overrides the model or the effort in the agent files: no effort cap, no forced model, no effort level or
             other subagent model in the environment
  wiring     the same wiring as above, in settings.json (the commands themselves may differ), and these commands work:
             the guard denies a call that reads a credentials file, the mask hides a value, the reminder runs
  version    the terminal `claude` and the newest desktop session are at least the highest min= in models.txt
  testguard  hooks/test_local_test_guard.py passes, on a machine that has it

Nothing is skipped: a missing deny list, a missing guard, an unreadable file or a crashing check is a failure.
Exceptions, each printed as a note: --local checks only the Claude Code it finds (terminal, desktop app or both), and
nothing in a clone that is not this machine's Claude Code folder.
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
HISTORY_START = []  # e.g. ["^<commit>"]: the history scan then starts after that commit

TOKENS = [
    (r"gh[opsur]_[A-Za-z0-9]{30,}", "GitHub token"),
    (r"github_pat_[A-Za-z0-9_]{30,}", "GitHub fine-grained token"),
    (r"\bgl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|soat|ffct)-[A-Za-z0-9_.-]{20,}", "GitLab token"),
    (r"\bsk-(?:ant|proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|\bsk-[A-Za-z0-9]{32,}", "Anthropic or OpenAI API key"),
    (r"\bxox[abeprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/\w+/\w+/\w+", "Slack token"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}", "AWS access key"),
    (r"\bAIza[A-Za-z0-9_-]{35}", "Google API key"),
    (r"\bnpm_[A-Za-z0-9]{36}", "npm token"),
    (r"\bhf_[A-Za-z0-9]{30,}", "Hugging Face token"),
    (r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}", "Stripe key"),
    (r"\bATATT[A-Za-z0-9_=-]{20,}", "Atlassian token"),
    (r"\bsntry[su]_[A-Za-z0-9+/=_-]{30,}", "Sentry token"),
    (r"\bsq[apu]_[a-f0-9]{40}", "SonarQube token"),
    (r"\bctx7sk-[A-Za-z0-9-]{20,}", "Context7 key"),
    (r"eyJ[\w-]{10,}\.[\w-]{10,}\.", "JWT"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
]
# These see a credential in what stands around it, so they can be wrong. PASS and PWD count only in an environment file.
CREDENTIALS = [
    (r"(?i)(?:password|passwd|api[_-]?key|secret|token|(?<![a-z])pat(?![a-z]))\w*['\"]?\s*[:=]\s*['\"]?(?!claude-)"
     r"(?=[A-Za-z0-9_\-+=]*[0-9])(?=[A-Za-z0-9_\-+=]*[A-Za-z])[A-Za-z0-9_\-+=]{12,}", "credential assignment"),
    (r"(?i)(?:password|passwd|api[_-]?key|secret|token)\w*['\"]?\s*[:=]\s*(['\"])(?!claude-)(?=[^'\"]*[0-9])(?=[^'\"]*[A-Za-z])"
     r"[^\s'\"$<>{}()\\]{8,}\1", "quoted credential"),
    (r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASS|PWD|SECRET|TOKEN|API_?KEY)\w*=(?!/)(?=\S*[0-9])(?=\S*[A-Za-z])"
     r"[^\s'\"$<>{}()\\]{8,}", "credential in an environment file"),
    (r"(?i)^\s*(?:-\s+)?[\w.-]*(?:password|passwd|secret|token|api[_-]?key)\w*:\s+(?!/|claude-)(?=\S*[0-9])(?=\S*[a-z])"
     r"[^\s'\"$<>{}()\\,;]{8,}\s*$", "credential in a configuration file"),
    (r"(?i)\bbearer\s+(?!claude-)(?=\S*[0-9])[A-Za-z0-9._~+/-]{20,}|\bbasic\s+(?=\S*[0-9])[A-Za-z0-9+/]{20,}={0,2}(?![\w.-])",
     "authorization header"),
    (r"://[^\s/:@'\"`$<>{}]*:[^\s/:@'\"`$<>{}]+@", "password in a URL"),
]
START = r"(?:(?<![\w.])|(?<=\s-\w))"  # of an absolute path: not inside a URL, but also right after a flag such as -I
PERSONAL = [  # support@github.com signs the commits of Dependabot
    (START + r"(?<!\b[A-Za-z]:)/Users/(?!Shared\b)[A-Za-z][\w.-]*", "absolute macOS user path"),
    (r"(?i)\b[A-Z]:[\\/]+Users[\\/]+\w", "absolute Windows user path"),
    (START + r"/home/[a-z][\w.-]*", "absolute Linux user path"),
    (r"-Users-[A-Za-z][\w.]*-[A-Za-z]", "encoded user path (Claude project folder name)"),
    (r"(?i)\b(?!git@|noreply@|support@github\.com\b)[\w.+-]+@(?!\dx\.|(?:[\w-]+\.)*(?:example\.\w+|noreply\.github\.com)\b)[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b",
     "e-mail address"),
]
NOREPLY = re.compile(r"^(?:\d+\+)?[A-Za-z0-9-]+(?:\[bot\])?@users\.noreply\.github\.com$|^noreply@github\.com$")
IGNORE_MARK = "scan:ignore"
EFFORTS = ("low", "medium", "high", "xhigh", "max")
# Every hook of this repository and the file with its tests.
HOOK_TESTS = {"hooks/secret-file-guard.py": "checks/test_secret_guard.py", "hooks/secret-mask.py": "checks/test_secret_mask.py",
              "hooks/pull-reminder.py": "checks/test_pull_reminder.py"}
LOCAL_TIMEOUT = 30  # seconds for a program that --local starts: it runs inside `git pull`, which must not hang


def fail(check, msg):
    FAILS.append(f"[{check}] {msg}")


def decode(blob):
    """Text of a file as git stores it. UTF-16 must not hide from the scan; without a BOM its ASCII part is enough."""
    if blob[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return blob.decode("utf-16", "replace")
    return blob.replace(b"\0", b"").decode("utf-8", "replace")


def run(cmd, data=None, timeout=None, env=None):
    r = subprocess.run(cmd, input=data, capture_output=True, timeout=timeout, env=env)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def git(*args):
    rc, out, err = run(["git", "-C", str(ROOT), "-c", "core.quotepath=false", "-c", "log.showSignature=false", *args])
    if rc != 0:
        raise RuntimeError(f"git {' '.join(args)}: {err.strip()}")
    return out


def git_bytes(*args, data=None):
    r = subprocess.run(["git", "-C", str(ROOT), *args], input=data, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout


# One state of the files is named by `rev`: None = the files on disk, "" = the index, otherwise a commit.

def files(rev, *folders):
    """The tracked paths."""
    out = git("ls-tree", "-r", "-z", "--name-only", rev, *folders) if rev else git("ls-files", "-z", *folders)
    return [n for n in out.split("\0") if n]


def on_remote_main():
    """The main branch of every remote: what it has was checked when it was pushed, by the rules of that time."""
    return git("for-each-ref", "--format=%(objectname)", "refs/remotes/*/main").split()


def objects(names):
    """(type, content) of git objects, in the order of their names: an ID, or `REV:path` (`:path` is the index)."""
    data, at = git_bytes("cat-file", "--batch", data="".join(f"{n}\n" for n in names).encode("utf-8")), 0
    for _ in names:
        end = data.index(b"\n", at)
        _, kind, size = data[at:end].rsplit(b" ", 2)  # "NAME missing" ends in an error here, and an error is a failure
        at = end + 1 + int(size) + 1
        yield kind, data[end + 1:at - 1]


def read(path, rev):
    return (ROOT / path).read_bytes() if rev is None else next(objects([f"{rev}:{path}"]))[1]


def tracked(rev):
    """(path, text) of every tracked file; for the index only of the files that this commit adds or changes."""
    names = files(rev) if rev != "" else [n for n in git("diff", "--cached", "--name-only", "-z", "--diff-filter=d").split("\0") if n]
    found = map(lambda n: read(n, None), names) if rev is None else (data for _, data in objects([f"{rev}:{n}" for n in names]))
    return zip(names, map(decode, found))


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
            fail("scan", f"deny list {src} line {no}: invalid regex, at character {e.pos}")  # e.msg can quote the pattern
    if not out:
        fail("scan", f"deny list {src} has no patterns")
    return out


def scan_text(where, text, deny, personal=True):
    for i, line in enumerate(text.splitlines(), 1):
        marked = line.rstrip().endswith(IGNORE_MARK)
        for pat, what in TOKENS + (CREDENTIALS if not marked else []) + (PERSONAL if personal and not marked else []):
            if re.search(pat, line):
                fail("scan", f"{where}:{i}: {what}")
        for no, d in deny:
            if d.search(line):
                fail("scan", f"{where}:{i}: matches deny-list line {no} (employer/project term)")


def scan_name(where, name, deny):
    """The name of a file, a branch or a tag never starts with a slash, so a user path in it hangs on another folder."""
    scan_text(where, re.sub(r"(^|/)(?=Users/)", " /", name), deny)


def identity_ok(ident, label):
    m = re.search(r"<([^>]*)>", ident)
    email = m.group(1) if m else ""
    if not NOREPLY.match(email):
        domain = email.split("@")[-1] if "@" in email else "(none)"
        fail("identity", f"{label} email is not a GitHub noreply address (domain {domain!r}); in this repo run "
                         "`git config user.email <id>+<login>@users.noreply.github.com` and check GIT_*_EMAIL / --author")


def check_identity():
    """Who git would write into a commit now."""
    identity_ok(git("var", "GIT_AUTHOR_IDENT"), "author")
    identity_ok(git("var", "GIT_COMMITTER_IDENT"), "committer")


def check_scan(rev, deny):
    for name, text in tracked(rev):
        scan_name(name, name, deny)
        scan_text(name, text, deny)


def check_history(tips, deny):
    """All that the commits and annotated tags in `tips` publish: people, messages, file names and every version of a file.

    Whole versions, not diffs: a diff hides what git calls binary, quotes some names and depends on git settings.
    """
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        raise RuntimeError("this clone is shallow, so its history cannot be checked: git fetch --unshallow")
    span = [*tips, *HISTORY_START]
    for person in sorted(set(git("log", "--format=<%ae>%n<%ce>", *tips).splitlines())):
        identity_ok(person, "a commit in history:")
    for message in git("log", "-z", "--format=%h%n%B%n%an%n%cn", *span).split("\0"):
        sha, _, text = message.partition("\n")
        scan_text(f"commit {sha} message", text, deny)
    for tip in tips:
        kind, data = next(objects([tip]))
        while kind == b"tag":  # an annotated tag; it can point to another one
            text = decode(data)
            identity_ok(next((x for x in text.splitlines() if x.startswith("tagger ")), ""), f"tag {tip[:10]}: tagger")
            scan_text(f"tag {tip[:10]} message", text, deny)
            kind, data = next(objects([text.split()[1]]))
    changes = git_bytes("diff-tree", "--stdin", "--root", "-r", "-m", "-z", "--no-commit-id", "--no-renames", "--raw", "--no-abbrev",
                        "--diff-filter=d", data=git_bytes("rev-list", *span)).split(b"\0")
    versions = {}  # the ID of a content -> the paths that had it
    for change, path in zip(changes[::2], changes[1::2]):  # ":100644 100644 OLD NEW M", then the path
        versions.setdefault(change.split()[3].decode(), []).append(decode(path))
    for name in sorted({p for paths in versions.values() for p in paths}):
        scan_name("a file name in history", name, deny)
    for (oid, paths), (_, data) in zip(versions.items(), objects(versions)):
        # Old test fixtures hold path-shaped strings on purpose; everything else counts in them too.
        fixture = all(p.startswith("checks/test_") for p in paths)
        scan_text(f"history of {paths[0]} (git log --find-object={oid[:10]})", decode(data), deny, personal=not fixture)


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
        if len(parts) == 1:
            raise ValueError(f"checks/models.txt: {parts[0]} needs min=X.Y.Z, the oldest Claude Code that can run it")
        (legacy if "legacy" in parts[1:] else allowed).add(parts[0])
    return allowed, legacy, minimum


def version_tuple(text):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else None


# The forms of a value that are easy to judge: "quoted", 'quoted', a flat [list], a block (| or >), or plain text without
# ": " that does not start with a character that means something in YAML. A comment may follow.
YAML_VALUE = re.compile(r"""\s*(?: "(?:[^"\\]|\\.)*" | '(?:[^']|'')*' | \[[^\[\]{}"'\#]*\] | [|>][+-]?
    | (?![\s?:,\[\]{}\#&*!|>'"%@`-]) (?:(?!:(?:\s|$)).)+ )? \s*(?:(?<=\s)\#.*)?$""", re.X)


def yaml_problems(path, text):
    """Header lines that are not in one of these forms. Claude Code may read them, GitHub shows an error instead of the header."""
    out, nested, seen = [], False, set()
    for line in text[3:text.find("\n---", 3)].splitlines()[1:]:
        key, value = re.match(r"((?:[A-Za-z][\w-]*:(?=\s|$))?)(.*)", line).groups()
        if not line.strip() or line.lstrip().startswith("#") or nested and line[0] in " -":
            continue  # what is nested below a key without a value, or in a block, is not judged
        nested = not value.strip() or value.strip()[0] in "|>"
        if key in seen:
            out.append(f"{path}: {key} stands twice in the header")
        seen |= {key} - {""}
        if not key or not YAML_VALUE.match(value):
            out.append(f"{path}: the value of {key} is no valid YAML: put it on one line in double quotes" if key
                       else f"{path}: a header line is no valid YAML: {line[:40]!r}")
    return out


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
    out = yaml_problems(path, text) + [f"{path}: missing {key}:" for key in ("name", "description", "model") if not fm.get(key)]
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


def check_agents(rev):
    allowed, legacy, _ = parse_models(decode(read("checks/models.txt", rev)))
    for path in files(rev, "agents/"):
        for problem in agent_problems(path, decode(read(path, rev)), allowed, legacy):
            fail("agents", problem)


def check_toc(rev):
    with tempfile.TemporaryDirectory() as tmp:
        tool = Path(tmp) / "md-toc.py"
        tool.write_bytes(read("bin/md-toc.py", rev))
        for name, text in tracked(rev):
            if not name.endswith(".md") or not re.search(r"(?m)^<!-- TOC:start", text):
                continue
            copy = Path(tmp) / Path(name).name
            copy.write_bytes(text.encode("utf-8"))
            rc, out, err = run([sys.executable, str(tool), str(copy), "--check"])
            if rc not in (0, 3):  # 3: the marker is only an example in a code block
                fail("toc", f"{name}: {(out + err).strip()} — run bin/md-toc.py {name}")


def check_allowlist(rev):
    known = set(files(rev))
    for line in decode(read(".gitignore", rev)).splitlines():
        line = line.split(" #")[0].strip()
        m = re.match(r"^!/(.+?)/?$", line)
        if not m or any(c in m.group(1) for c in "*?["):
            continue
        p = m.group(1)
        if p not in known and not any(f.startswith(p + "/") for f in known):
            fail("allowlist", f".gitignore allows /{p}, but nothing there is tracked")


def unchanged(rev, *paths):
    """Whether a commit (rev "") or a push leaves these files as they were, so that their tests need not run again."""
    if rev == "":
        return not git("diff", "--cached", "--name-only", "--", *paths)
    return bool(rev) and any(git("ls-tree", "-r", r, *paths) == git("ls-tree", "-r", rev, *paths) for r in on_remote_main())


def check_hooks(rev):
    needed = [*HOOK_TESTS, *HOOK_TESTS.values(), "checks/run.py"]  # one test compares the token formats of the mask with those of this file
    tracked_here = files(rev, "hooks/", "checks/")
    lacking = [name for name in needed if name not in tracked_here]
    for name in lacking:
        fail("hooks", f"{name} is not tracked")
    for name in tracked_here:
        if name.startswith("hooks/") and name not in HOOK_TESTS:
            fail("hooks", f"{name} has no test: write one in checks/ and add both to HOOK_TESTS in checks/run.py")
    if lacking or unchanged(rev, *needed):
        return
    with tempfile.TemporaryDirectory() as tmp:
        for name in needed:
            (Path(tmp) / name).parent.mkdir(exist_ok=True)
            (Path(tmp) / name).write_bytes(read(name, rev))
        env = {k: v for k, v in os.environ.items() if k not in ("GUARD_PATH", "MASK_PATH", "REMINDER_PATH")}  # they name another copy to test
        tests = [subprocess.Popen([sys.executable, str(Path(tmp) / test)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
                 for test in HOOK_TESTS.values()]
        for test in tests:
            out = test.communicate()[0]
            if test.returncode != 0:
                fail("hooks", out.decode("utf-8", "replace").strip())


INVENTED = "invented" + "-v4lue" * 3  # what the mask must hide when a variable called CHECK_TOKEN holds it
A_FILE = "a file that holds it"
# Event, file in hooks/, what its matcher must cover (* is everything), how it runs ("block": a crash must block the call);
# and for --local: a call, the answer that shows that the hook works, and what to say otherwise.
WIRING = (
    ("PreToolUse", "secret-file-guard.py", {"Bash", "Read", "Grep", "PowerShell"}, "block", {"tool_name": "Read", "tool_input": {"file_path": "credentials.json"}},
     lambda said: said["permissionDecision"] == "deny", "did not deny a call that reads credentials.json"),
    ("PreToolUse", "secret-mask.py", {"Write"}, "wait", {"tool_name": "Write", "tool_input": {"file_path": A_FILE, "content": "[hidden: CHECK_TOKEN]"}},
     lambda said: said["permissionDecision"] == "deny", "did not stop a Write that puts the mask in place of a secret"),
    ("PostToolUse", "secret-mask.py", {"*"}, "wait", {"tool_name": "Bash", "tool_input": {}, "tool_response": {"stdout": INVENTED}},
     lambda said: said["updatedToolOutput"] == {"stdout": "[hidden: CHECK_TOKEN]"}, "did not hide a secret in an output"),
    ("PostToolUseFailure", "secret-mask.py", {"*"}, "wait", {"tool_name": "Bash", "tool_input": {}, "error": INVENTED},
     lambda said: "CHECK_TOKEN" in said["additionalContext"], "did not report a secret in the output of a failed call"),
    ("SessionStart", "pull-reminder.py", {"startup"}, "background", {}, lambda said: "pull-reminder.py failed" not in said["additionalContext"], "did not run"))
# python3 "$HOME/.claude/hooks/NAME", py -3 ..., "C:/some where/python.exe" ...; `&` is PowerShell's way to run a quoted path
HOOK_COMMAND = r"""(?:&\ |exec\ )? (?:"(?:[^"]*/)?PYTHON" | (?:[^\s"'|;&\#]*/)?PYTHON) (?:\ -3)?\ +
    (?:"[^"]*/hooks/NAME" | [^\s"'|;&]*/hooks/NAME)""".replace("PYTHON", r"py(?:thon[\d.]*)?(?:\.exe)?")


def wired(settings, event, script):
    """(matcher, hook) of every entry that runs this file at this event."""
    return [(m.get("matcher") or "", h) for m in settings.get("hooks", {}).get(event, []) for h in m.get("hooks", []) if script in h.get("command", "")]


def wiring_problems(where, settings):
    """Every shared hook must run once per event, on all its tools, and nothing may hide that it failed."""
    out = [f"{where}: disableAllHooks is set, so no hook runs, the guard included"] if settings.get("disableAllHooks") else []
    for event, script, needs, mode, *_ in WIRING:
        entries, name = wired(settings, event, script), f"{where}: {script} in {event}"
        if len(entries) != 1:
            out.append(f"{where} must wire {script} once in {event}, found {len(entries)}")
            continue
        matcher, hook = entries[0]
        if not re.fullmatch(HOOK_COMMAND.replace("NAME", re.escape(script)), hook["command"].replace("\\", "/").strip(), re.X):
            out.append(f"{name}: the command must be Python with hooks/{script} and nothing else: what stands before or after it "
                       "(such as `|| true`) can hide a failure")
        if hook.get("if"):
            out.append(f'{name} has an "if" rule, so it runs only for the calls that match it')
        if mode == "background" and not hook.get("async"):
            out.append(f'{name} needs "async": true: without it a slow network delays every start')
        if mode != "background" and (hook.get("async") or hook.get("asyncRewake")):
            out.append(f"{name} runs in the background (async), so it can neither block a call nor change its output")
        if matcher not in ("", "*") and not needs <= set(matcher.split("|")):  # these two match everything
            out.append(f"{name}: the matcher lacks {', '.join(sorted(needs - set(matcher.split('|'))))}")
        if mode == "block" and hook.get("onFailure") != "block":
            out.append(f'{name} needs "onFailure": "block": without it a crashed guard lets every call through')
        if mode != "block" and hook.get("onFailure") == "block":
            out.append(f'{name} must not have "onFailure": "block": this hook is a second layer, and a crash of it would stop all work')
        if mode != "background" and (not isinstance(hook.get("timeout"), int) or hook["timeout"] < 10):
            out.append(f"{name}: the timeout must be >= 10 s: a slow start would block the call or let the output through unchecked")
    return out


def hook_shell(hook):
    """What Claude Code runs a hook command with: sh, on Windows Git Bash, or PowerShell where that is missing or asked for."""
    if os.name == "posix":
        return ["/bin/sh", "-c"]
    bash = [Path(folder) / "bin" / "bash.exe" for folder in Path(shutil.which("git") or "").parents]  # Git\cmd or Git\mingw64\bin
    bash = [b for b in (Path(os.environ.get("CLAUDE_CODE_GIT_BASH_PATH", "")), *bash) if b.is_file()]
    return [str(bash[0]), "-c"] if bash and hook.get("shell") != "powershell" else ["powershell", "-NoProfile", "-Command"]


def trial_problems(where, settings):
    """Run every wired command once: settings that look right can still point to nothing."""
    out = []
    with tempfile.TemporaryDirectory() as tmp:
        place = Path(tmp) / "x"
        place.write_text(INVENTED, encoding="utf-8")
        for event, script, *_, call, good, problem in WIRING:
            hook = wired(settings, event, script)[0][1]
            data = json.dumps({"hook_event_name": event, "cwd": str(ROOT), **call}).replace(A_FILE, place.as_posix()).encode()
            try:
                rc, said, _ = run([*hook_shell(hook), hook["command"]], data, hook.get("timeout", LOCAL_TIMEOUT), {**os.environ, "CHECK_TOKEN": INVENTED})
                if rc == 0 and (good(json.loads(said)["hookSpecificOutput"]) if said.strip() else event == "SessionStart"):  # no news, no text
                    continue
                why = f"exit code {rc}"
            except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as e:
                why = type(e).__name__
            out.append(f"{where}: {script} in {event} {problem} ({why}): run its command by hand to see why")
    return out


def load_json(raw):
    return json.loads(decode(raw).lstrip("\ufeff"))


def check_wiring(rev):
    for problem in wiring_problems("settings.portable.json", load_json(read("settings.portable.json", rev))):
        fail("wiring", problem)


def check_selftest(rev):
    paths = ("checks/run.py", "checks/test_run.py", "bin/md-toc.py", ".githooks/")
    if unchanged(rev, *paths):
        return
    with tempfile.TemporaryDirectory() as tmp:
        for name in files(rev, *paths):
            (Path(tmp) / name).parent.mkdir(exist_ok=True)
            (Path(tmp) / name).write_bytes(read(name, rev))
        r = subprocess.run([sys.executable, str(Path(tmp) / "checks" / "test_run.py")], capture_output=True)
        if r.returncode != 0:
            fail("selftest", (r.stdout + r.stderr).decode("utf-8", "replace").strip())


# --local: what this machine really runs. Only the keys named here are read; no other value is ever printed.

SHARED_ENV = ("CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH", "CLAUDE_CODE_SUBAGENT_MODEL")
# Not in the shared file on purpose: they override the effort: or the model: of every agent file.
OVERRIDES = ("CLAUDE_CODE_EFFORT_LEVEL", "CLAUDE_CODE_SUBAGENT_MODEL_FORCE")


def shared_values(settings, model_id, plain):
    env, own = settings.get("env") or {}, (settings.get("modelSettings") or {}).get(model_id) or {}

    def cap(level):  # an effort cap holds for the agent files too; "max" caps nothing
        return None if level == "max" else level

    return {
        **{key: settings.get(key) for key in plain},
        **{f"env.{name}": env.get(name) for name in SHARED_ENV + OVERRIDES},
        "maxEffortLevel": cap(settings.get("maxEffortLevel")),
        f"modelSettings.{model_id}.effortLevel": own.get("effortLevel"),
        f"modelSettings.{model_id}.maxEffortLevel": cap(own.get("maxEffortLevel")),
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
            end, size, lines = path.stat().st_size, 1_000_000, []
            while not any(b'"entrypoint"' in line for line in lines[1:]):  # a line can be longer than that, such as a picture
                f.seek(max(0, end - size))
                lines = f.read().splitlines()
                if size >= end:
                    break
                size *= 8
        for line in lines:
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
    unset = "unset it in the shell profile (Windows: user environment variables)"
    for name in filter(os.environ.get, OVERRIDES):
        fail("settings", f"{name} is set in the environment: it overrides every agent file; {unset}")
    for name in SHARED_ENV:
        here, there = os.environ.get(name), (local.get("env") or {}).get(name)
        if here and here != there:
            fail("settings", f"{name} is {here!r} in the environment, but {there!r} in settings.json: a session of the desktop app "
                             f"takes the first; {unset}")
    for problem in wiring_problems("settings.json", local) or trial_problems("settings.json", local):
        fail("wiring", problem)


def check_local_version():
    minimum = parse_models((ROOT / "checks" / "models.txt").read_text(encoding="utf-8"))[2]
    if not minimum:
        fail("version", "checks/models.txt has no min= field, so nothing can be compared")
        return
    cli, newest = shutil.which("claude"), newest_desktop_version(ROOT / "projects")
    if not cli and not newest:
        fail("version", "neither a `claude` on PATH nor a session of the desktop app was found, so no version could be checked")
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
    if newest:
        problem = version_problem("desktop app", newest[1], minimum, "update the desktop app, open a session there and rerun "
                                  f"(newest desktop session: {newest[0][:16]}Z)")
        if problem:
            fail("version", problem)
    else:
        print("note: no session of the desktop app found, so only the terminal `claude` was checked; "
              "if you use the app, open a session there and rerun")


def check_local_testguard():
    test = ROOT / "hooks" / "test_local_test_guard.py"
    if test.is_file():
        rc, out, err = run([sys.executable, str(test)], b"", 4 * LOCAL_TIMEOUT)
        if rc != 0:
            fail("testguard", (out + err).strip()[-2000:])


def is_config_folder():
    folder = Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude")
    return folder.is_dir() and ROOT.samefile(folder)


def attempt(check, *args):
    """A check that crashes must fail, never pass."""
    try:
        check(*args)
    except Exception as e:
        fail("internal", f"{type(e).__name__}: {e}")


def run_tree(rev, deny):
    """Every check that judges one state of the files."""
    start = len(FAILS)
    attempt(check_scan, rev, deny)
    for check in (check_agents, check_toc, check_allowlist, check_hooks, check_wiring, check_selftest):
        attempt(check, rev)
    if rev:
        FAILS[start:] = [f"{text} (in commit {rev[:10]})" for text in FAILS[start:]]


def run_staged(_):
    attempt(check_identity)
    run_tree("", load_deny())


def run_all(args):
    """pre-push gives COMMIT:REF for everything it is about to push."""
    deny = load_deny()
    if args:
        tips, names = [a.partition(":")[0] for a in args], [a.partition(":")[2] for a in args]
        states = sorted({commit for tip in tips for commit in git("rev-list", "-1", tip, "--not", *on_remote_main()).split()})
    else:
        tips, states = ["HEAD", *git("for-each-ref", "--format=%(objectname)", "refs/tags").split()], [None]
        names = [re.sub(r"^refs/(tags|remotes/[^/]+)/", "", n) for n in git("for-each-ref", "--format=%(refname)", "refs/tags", "refs/remotes").split()]
    for name in names:
        scan_name("the name of a pushed branch or tag", name, deny)
    attempt(check_history, tips, deny)
    for rev in states:
        run_tree(rev, deny)


def run_msg(args):
    text = Path(args[0]).read_bytes().decode("utf-8", "replace") if args else fail("internal", "--msg needs the commit message file") or ""
    if os.environ.get("GIT_EDITOR") != ":":  # after an editor git removes its own comments and the diff that `commit -v` adds
        text = re.split(r"(?m)^\S+ -+ >8 -+\r?$", text)[0]
        mark = (run(["git", "-C", str(ROOT), "config", "--get-regexp", r"^core\.comment(char|string)$"])[1].split() or ["#"])[-1]
        if mark != "auto":  # git then picks a character, and which one is not recorded
            text = re.sub(rf"(?m)^{re.escape(mark)}.*$", "", text)
    scan_text("commit message", text, load_deny())
    check_identity()


def run_local(_):
    if not is_config_folder():
        print("note: this clone is not the Claude Code folder of this machine, so there are no settings to compare")
        return
    for check in (check_local_settings, check_local_version, check_local_testguard):
        attempt(check)


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8", errors="replace")
    mode, args = (sys.argv[1:2] or [""])[0], sys.argv[2:]
    modes = {"--staged": run_staged, "--all": run_all, "--msg": run_msg, "--local": run_local}
    if mode not in modes:
        print(__doc__)
        return 2
    attempt(modes[mode], args)
    if FAILS:
        print("dot-claude checks FAILED:", *FAILS, sep="\n  ", file=sys.stderr)
        return 1
    print(f"dot-claude checks passed ({mode[2:]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
