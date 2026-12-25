#!/usr/bin/env python3
"""Cases for checks/run.py, the git hooks and bin/md-toc.py: every check must fail when it should. Run by run.py (selftest)."""
import copy
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402

BAD = []
MD_TOC = Path(__file__).resolve().parent.parent / "bin" / "md-toc.py"
# A git hook hands its own index and folder to every child process. Without this, the made-up commits below would go there.
for key in [k for k in os.environ if k.startswith("GIT_") or k in ("DENY_PATTERNS", "CLAUDE_CODE_EFFORT_LEVEL")]:
    del os.environ[key]


def expect(name, problems, needle):
    """needle None = no problem expected; otherwise exactly one problem that contains it, or one for each text of a list."""
    needles = needle if isinstance(needle, list) else [] if needle is None else [needle]
    ok = len(problems) == len(needles) and all(n in p for n, p in zip(needles, problems))
    if not ok:
        BAD.append(f"{name}: expected {needle!r}, got {problems}")


def failures(check, *args):
    """What one check reports."""
    run.FAILS.clear()
    check(*args)
    return list(run.FAILS)


def put(path, content):
    target = run.ROOT / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content if isinstance(content, bytes) else
                       (content if isinstance(content, str) else json.dumps(content)).encode("utf-8"))


# ---- agent files and the model list ----

def agent(model="new-1", effort="low", name="A", description="d"):
    lines = [f"name: {name}", f"description: {description}", f"model: {model}"] + ([f"effort: {effort}"] if effort else [])
    return "---\n" + "\n".join(lines) + "\n---\nbody: with a colon: is fine\n"


allowed, legacy, minimum = run.parse_models("# c\nnew-2 min=2.1.10  # c\nnew-1 min=2.1.9\nold-1 legacy\n")
expect("models", [] if (allowed, legacy, minimum) == ({"new-1", "new-2"}, {"old-1"}, (2, 1, 10)) else ["wrong"], None)
for name, line in (("a misspelled field", "new-1 lagacy"), ("a current ID without min=", "new-1")):
    try:
        run.parse_models(line + "\n")
        BAD.append(f"models: {name} was accepted")
    except ValueError:
        pass

for name, path, text, needle in (
    ("live ok", "agents/A.md", agent(), None),
    ("live legacy model", "agents/A.md", agent("old-1"), "legacy model"),
    ("live unknown model", "agents/A.md", agent("opus"), "not in checks/models.txt"),
    ("no model", "agents/A.md", agent(""), "missing model"),
    ("no description", "agents/A.md", agent(description=""), "missing description"),
    ("wrong effort", "agents/A.md", agent(effort="hihg"), "'hihg'"),
    ("no effort", "agents/A.md", agent(effort=""), "missing effort"),
    ("wrong name", "agents/A.md", agent(name="B"), "does not match"),
    ("no header", "agents/A.md", "body\n", "no YAML frontmatter"),
    ("a header further down", "agents/A.md", "body\n" + agent(), "no YAML frontmatter"),
    ("header without an end", "agents/A.md", "---\nname: A\n", "no YAML frontmatter"),
    ("another file", "agents/A.txt", agent(), "not an agent file"),
    ("a folder", "agents/x/A.md", agent(), "not an agent file"),
    ("archived legacy without effort", "agents/A.md.archived", agent("old-1", ""), None),
    ("archived legacy, wrong effort", "agents/A.md.archived", agent("old-1", "hihg"), "'hihg'"),
    ("archived current without effort", "agents/A.md.archived", agent(effort=""), "missing effort"),
    ("a colon in a plain value", "agents/A.md", agent(description="not for edits: those stay here"), "description: is no valid YAML"),
    ("a colon at the end", "agents/A.md", agent(description="not for edits:"), "description: is no valid YAML"),
    ("a reserved first character", "agents/A.md", agent(description="@you"), "description: is no valid YAML"),
    ("a colon in a quoted value", "agents/A.md", agent(description='"not for edits: those stay here"'), None),
    ("a colon inside a word", "agents/A.md", agent(description="see https://example.com or a::b"), None),
):
    expect(name, run.agent_problems(path, text, allowed, legacy), needle)
expect("header, a key twice", run.agent_problems("agents/A.md", agent().replace("model:", "model: opus\nmodel:"), allowed, legacy), "model: stands twice")
expect("header, a line without a key", run.agent_problems("agents/A.md", agent(description="d\nmore text"), allowed, legacy), "a header line is no valid")
for value in ('"Use for "quick" checks"', "'don't use for edits'", '"not closed', "[code] search only", "- search only", ", search only",
              "? search only", "[a, b", "{a", "text\n  more text", "x\nhooks:\njust text", '"a"#b', "|text"):
    expect(f"header value {value!r}", run.agent_problems("agents/A.md", agent(description=value), allowed, legacy), "no valid YAML")
for value in ("'it''s fine: yes'", '"a \\"b\\": c"  # why', "[Read, Bash]", 'plain, with "quotes" [in it] -- and #hash', "text  # a comment: with a colon",
              ">-\n  folded: text\n\n  # more", "x\nhooks:\n  PreToolUse:\n    - matcher: Bash\nskills:\n- a\n# comment"):
    expect(f"header value {value!r}", run.agent_problems("agents/A.md", agent(description=value), allowed, legacy), None)

# ---- the scan of one text ----

X = "a1B2" * 10  # stands for the random part of a token; the prefixes are cut, so that this file passes the scan itself
WORDS = ("password", "passwd", "api_key", "api-key", "secret", "token")
for what, text in (
    *(("GitHub token", f"gh{kind}_{X}") for kind in "opsur"), ("GitHub fine-grained token", "github" + "_pat_" + X),
    *(("GitLab token", f"gl{kind}-{X}") for kind in "pat oas dt rt rtr cbt ptt ft imt agent soat ffct".split()),
    *(("Anthropic or OpenAI", f"sk-{kind}{X}") for kind in ("ant-", "proj-", "svcacct-", "admin-", "")),
    ("Slack token", "xo" + "xb-" + X), ("Slack token", "https://hooks.slack" + f".com/services/T1/B2/{X}"),
    ("AWS access key", "AK" + "IA" + "A1B2" * 4), ("AWS access key", "AS" + "IA" + "A1B2" * 4), ("Google API key", "AI" + "za" + X),
    ("npm token", "np" + "m_" + X), ("Hugging Face token", "h" + "f_" + X), *(("Stripe key", f"{kind}_{X}") for kind in ("sk_live", "sk_test", "rk_live")),
    ("Atlassian token", "ATA" + "TT" + X), ("Sentry token", "snt" + "rys_" + X), ("SonarQube token", "sq" + "p_" + "0a1b" * 10),
    ("Context7 key", "ctx7" + "sk-" + X), ("JWT", "ey" + f"J{X}.{X}.{X}"), ("private key", "-----BEGIN RSA PRIVATE" + " KEY-----"),
    *(("credential assignment", f"my_{word} = {X}") for word in WORDS), ("credential assignment", "PAT" + f": {X}"),
    *(("quoted credential", f"{word}: 'p@ss-w0rd!'") for word in WORDS),
    *(("environment file", f"export DB_{word.upper()}=p@ss.w0rd!") for word in WORDS if "-" not in word),
    *(("environment file", f"{word}=p@ss.w0rd!") for word in ("PASSWORD", "SECRET", "TOKEN", "DB_PASS", "MYSQL_PWD")),
    *(("configuration file", f"  - db_{word}: p@ss.w0rd!") for word in WORDS), ("configuration file", "token: abc.def.123"),
    *(("authorization header", f"Authorization: {kind} {X}") for kind in ("Bearer", "Basic")), ("authorization header", "-H 'Authorization: Basic " + X + "=='"),
    ("password in a URL", "https://me:p4ss" + "@example.com"), ("password in a URL", "redis://:p4ss" + "@localhost:6379"),
    *(("macOS user path", f"{before}/Us" + "ers/me/x") for before in ("", "cd ", "rsync host:", "cc -I", "file://", "'", "a=")),
    *(("Linux user path", f"{before}/ho" + "me/me/x") for before in ("", "cd ", "docker run -v", "file://", "$ROOT:")),
    ("Windows user path", "C:" + "\\Users\\me"), ("Windows user path", "c:/Us" + "ers/me"), ("encoded user path", "-Us" + "ers-me-x"),
    ("e-mail address", "me@my" + "-firm.com"), ("e-mail address", "my-support" + "@github.com"), ("e-mail address", "support" + "@github.community"),
):
    personal = "path" in what or "e-mail" in what
    guessed = "credential" in what or "file" in what or "header" in what or "URL" in what
    expect(f"scan, {what}", failures(run.scan_text, "f", text, []), what)
    expect(f"scan, {what} with the mark", failures(run.scan_text, "f", text + "  # scan:ignore", []), None if personal or guessed else what)
    expect(f"scan, {what} in a fixture", failures(run.scan_text, "f", text, [], False), None if personal else what)
expect("scan, harmless", failures(run.scan_text, "f", """
token = read_token_from_file(path)   TOKEN=$OTHER_TOKEN_2   PASSWORD=<your password 1>   password: "${DB_PASSWORD_1}"
/Users/Shared/x   ~/.claude   $HOME/x   %USERPROFILE%   git@github.com:me/x.git   uses: actions/checkout@v4.1.2   me@example.com
1+me@users.noreply.github.com   noreply@anthropic.com   Signed-off-by: dependabot[bot] <support@github.com>   https://example.com:8080/a@b   Bearer $TOKEN   "secret-file-guard.py"
token_model = "claude-opus-5-6"   {"max_tokens_model": "claude-haiku-5-5"}   a basic claude-haiku-5-5-medium-effort rung
https://docs.example.com/home/settings   GET /api/Users/list   ![logo](logo@2x.png)   a basic opus-5-6/medium-effort-run
PWD=/app/v2/data1
TOKEN_FILE=/run/app1/value
token_file: /run/app1/value
token: the 2nd one
model_token: claude-opus-5-6
""", []), None)

# ---- the deny list ----

with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "deny.txt"
    os.environ["DOT_CLAUDE_DENY"] = str(path)
    expect("deny list, no file", failures(run.load_deny), "deny list missing")
    for name, text, needle in (
        ("empty", "# only a comment\n\n", "has no patterns"),
        ("a broken line", "good\nbad(\n", "line 2: invalid regex, at"),
        ("a byte-order mark inside", "good\n\ufeffbad\n", "line 2: contains a byte-order mark"),
        ("ok", "\ufeffgood\n", None),
    ):
        path.write_text(text, encoding="utf-8")
        expect(f"deny list, {name}", failures(run.load_deny), needle)
    path.write_text("(?P=acme)\ngood", encoding="utf-8")
    expect("deny list, a message never quotes the pattern", [p for p in failures(run.load_deny) if "acme" in p], None)
    path.write_text("# c\nAcme\n(?-i:PRJ)-\\d\n", encoding="utf-8")
    deny = run.load_deny()
    for text, needle in (("ACME", "line 2"), ("PRJ-1", "line 3"), ("prj-1", None), ("other", None), ("acme  # scan:ignore", "line 2")):
        expect(f"deny list, {text}", failures(run.scan_text, "f", text, deny), needle)
    os.environ["DENY_PATTERNS"] = "other"
    expect("deny list from the environment", failures(run.scan_text, "f", "other", run.load_deny()), "line 1")
    del os.environ["DOT_CLAUDE_DENY"], os.environ["DENY_PATTERNS"]

# ---- the contents list ----

TOC = "<!-- TOC:start levels=2 (generated by bin/md-toc.py — rerun after adding a section) -->\n## Contents\n\n"
LIST = TOC + "- A\n- B\n<!-- TOC:end -->\n\n"
BODY = "## A\n\n### A1\n\n```sh\n## no heading\n```\n\n## B\n"
QUOTED = "````md\n<!-- TOC:start levels=2 -->\n```\n## in a fence\n<!-- TOC:end -->\n````\n\n~~~\n## also in a fence\n~~~\n\n"
FENCES = "```\n## in a fence\n     ```\n## still in it\n```\n\n"
LISTED = "- ```sh\n  ls\n## in a fence\n  ```\n1. x\n   10) ~~~ a `b`\n## in a fence\n       ~~~\n\n"
with tempfile.TemporaryDirectory() as tmp:
    page = Path(tmp) / "page.md"

    def toc(*args):
        r = subprocess.run([sys.executable, str(MD_TOC), str(page), *args], capture_output=True)
        return r.returncode, page.read_bytes().decode("utf-8")

    OLD_LIST, HEADER, COMMENT = LIST.replace("- A\n", "- Gone\n"), "---\n# c\nname: x\n## y\n---\n\n", "<!-- off\n## in a comment\n```\n-->\n\n"
    for name, before, args, after in (
        ("new list", "# T\n\n" + BODY, [], "# T\n\n" + LIST + BODY),
        ("old list", "# T\n\n" + OLD_LIST + BODY, [], "# T\n\n" + LIST + BODY),
        ("current list", "# T\n\n" + LIST + BODY, [], "# T\n\n" + LIST + BODY),
        ("text between the list and the first heading", "# T\n\n" + OLD_LIST + "text\n\n" + BODY, [], "# T\n\n" + LIST + "text\n\n" + BODY),
        ("a list after the first section", "## 0\n\n" + OLD_LIST + BODY, [], "## 0\n\n" + LIST + BODY),
        ("Windows line endings", ("# T\n\n" + OLD_LIST + BODY).replace("\n", "\r\n"), [], ("# T\n\n" + LIST + BODY).replace("\n", "\r\n")),
        ("Windows line endings, new list", ("# T\n\n" + BODY).replace("\n", "\r\n"), [], ("# T\n\n" + LIST + BODY).replace("\n", "\r\n")),
        ("other line endings below", "# T\n\n" + BODY + "a\r\nb\rc\n", [], "# T\n\n" + LIST + BODY + "a\r\nb\rc\n"),
        ("a YAML header", HEADER + BODY, [], HEADER + LIST + BODY),
        ("a rule in the first line", "---\n\ntext\n\n" + BODY + "\n---\n", [], "---\n\ntext\n\n" + LIST + BODY + "\n---\n"),
        ("a comment", COMMENT + BODY, [], COMMENT + LIST + BODY),
        ("a comment of one line", "<!-- off -->\n" + BODY, [], "<!-- off -->\n" + LIST + BODY),
        ("the end of a code block", "# T\n\n" + FENCES + BODY, [], "# T\n\n" + FENCES + LIST + BODY),
        ("three backticks inside a line", "# T\n\n```a`b\n\n" + BODY, [], "# T\n\n```a`b\n\n" + LIST + BODY),
        ("two levels", "# T\n\n" + BODY, ["--levels", "2,3"], "# T\n\n" + LIST.replace("=2 ", "=2,3 ").replace("- A\n", "- A\n  - A1\n") + BODY),
        ("an example in a code block", "# T\n\n" + QUOTED + "text\n\n" + BODY, [], "# T\n\n" + QUOTED + "text\n\n" + LIST + BODY),
        ("a marker inside a line", "Put `<!-- TOC:start` here.\n\n" + LIST + BODY, [], "Put `<!-- TOC:start` here.\n\n" + LIST + BODY),
        ("code blocks in a list", "# T\n\n" + LISTED + BODY, [], "# T\n\n" + LISTED + LIST + BODY),
        ("no end marker", "# T\n\n" + TOC + "- A\n\n" + BODY, [], None),
        ("no heading", "# T\n", [], None),
        ("a list with no heading below", BODY + "\n" + LIST, [], None),
        ("wrong levels", "# T\n\n" + BODY, ["--levels", "x"], None),
    ):
        page.write_bytes(before.encode("utf-8"))
        stale = toc("--check", *args)
        want = int(before != after) if re.search(r"(?m)^<!-- TOC:start", before.replace(QUOTED, "")) else 3
        expect(f"contents list, {name}: --check", [] if stale == (want, before) else [str(stale)], None)
        got = toc(*args)
        expect(f"contents list, {name}", [] if got == ((0, after) if after else (1, before)) else [str(got)], None)
        if after:
            expect(f"contents list, {name}: again", [] if (toc(), toc("--check")) == ((0, after), (0, after)) else ["changed"], None)
    page = Path(tmp) / "\u0441.md"
    page.write_bytes(("# T\n\n" + BODY).encode("utf-8"))
    os.environ["PYTHONIOENCODING"] = "cp1252"
    got = toc()
    expect("contents list, a path that the console cannot show", [] if got == (0, "# T\n\n" + LIST + BODY) else [str(got)], None)
    del os.environ["PYTHONIOENCODING"]

# ---- settings and wiring ----

def entry_of(script, matcher=None, **more):
    entry = {"hooks": [{"type": "command", "command": f'python3 "$HOME/.claude/hooks/{script}"', **more}]}
    return {"matcher": matcher, **entry} if matcher else entry


PORTABLE = {
    "env": {"CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH": "1", "CLAUDE_CODE_SUBAGENT_MODEL": "new-1"},
    "model": "opus", "switchModelsOnFlag": False, "cleanupPeriodDays": 365,
    "modelSettings": {"new-1": {"effortLevel": "high"}},
    "hooks": {"PreToolUse": [entry_of("secret-file-guard.py", "Bash|Read|Grep|PowerShell", timeout=10, onFailure="block"), entry_of("secret-mask.py", "Write", timeout=10)],
              "PostToolUse": [entry_of("secret-mask.py", timeout=10)], "PostToolUseFailure": [entry_of("secret-mask.py", timeout=10)],
              "SessionStart": [entry_of("pull-reminder.py", "startup|resume", **{"async": True})]},
}


def changed(edit):
    s = copy.deepcopy(PORTABLE)
    edit(s)
    return s


def hook(s, event="PreToolUse", n=0):
    return s["hooks"][event][n]["hooks"][0]


for name, edit, needle in (
    ("same", lambda s: None, None),
    ("extra key", lambda s: s["env"].update(SECRET="x"), None),
    ("no level for the new model", lambda s: s.update(modelSettings={"old-1": {"effortLevel": "high"}}), "new-1.effortLevel is None"),
    ("effort medium", lambda s: s["modelSettings"]["new-1"].update(effortLevel="medium"), "'medium'"),
    ("old subagent model", lambda s: s["env"].update(CLAUDE_CODE_SUBAGENT_MODEL="old-1"), "SUBAGENT_MODEL is 'old-1'"),
    ("other spawn depth", lambda s: s["env"].update(CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH="2"), "SPAWN_DEPTH is '2'"),
    ("effort override", lambda s: s["env"].update(CLAUDE_CODE_EFFORT_LEVEL="low"), "EFFORT_LEVEL is 'low'"),
    ("one model for all", lambda s: s["env"].update(CLAUDE_CODE_SUBAGENT_MODEL_FORCE="1"), "MODEL_FORCE is '1'"),
    ("effort cap", lambda s: s.update(maxEffortLevel="medium"), "json maxEffortLevel is 'medium'"),
    ("effort cap for the model", lambda s: s["modelSettings"]["new-1"].update(maxEffortLevel="low"), "new-1.maxEffortLevel is 'low'"),
    ("effort cap that caps nothing", lambda s: (s.update(maxEffortLevel="max"), s["modelSettings"]["new-1"].update(maxEffortLevel="max")), None),
    ("flag missing", lambda s: s.pop("switchModelsOnFlag"), "switchModelsOnFlag is None"),
    ("plain value missing", lambda s: s.pop("cleanupPeriodDays"), "cleanupPeriodDays is None"),
    ("null block", lambda s: s.update(modelSettings=None), "new-1.effortLevel is None"),
):
    expect(f"settings, {name}", run.settings_problems(PORTABLE, changed(edit)), needle)
expect("settings, no env block", run.settings_problems(PORTABLE, changed(lambda s: s.pop("env")))[:1], "SPAWN_DEPTH is None")

for name, edit, needle in (
    ("same", lambda s: None, None),
    ("py on Windows", lambda s: hook(s).update(command='py -3 "x/hooks/secret-file-guard.py"'), None),
    ("a full path to Python", lambda s: hook(s).update(command='"C:\\Py thon\\python.exe" "D:\\me\\hooks\\secret-file-guard.py"'), None),
    ("a failure swallowed", lambda s: hook(s).update(command="python3 x/hooks/secret-file-guard.py || true"), "must be Python with"),
    ("another folder", lambda s: hook(s).update(command="python3 x/hook/secret-file-guard.py"), "must be Python with"),
    ("only printed", lambda s: hook(s).update(command='echo python3 "x/hooks/secret-file-guard.py"'), "must be Python with"),
    ("only printed, with a path", lambda s: hook(s).update(command="echo /bin/python3 x/hooks/secret-file-guard.py"), "must be Python with"),
    ("never reached", lambda s: hook(s).update(command="true || python3 x/hooks/secret-file-guard.py"), "must be Python with"),
    ("another script", lambda s: hook(s).update(command="python3 x.py x/hooks/secret-file-guard.py"), "must be Python with"),
    ("an inline program", lambda s: hook(s).update(command='python3 -c "" "x/hooks/secret-file-guard.py"'), "must be Python with"),
    ("PowerShell", lambda s: hook(s).update(command='& "C:\\Py thon\\python.exe" "D:\\me\\hooks\\secret-file-guard.py"'), None),
    ("not run at all", lambda s: hook(s).update(command="echo x/hooks/secret-file-guard.py"), "must be Python with"),
    ("only for some calls", lambda s: hook(s).update({"if": "Bash(cat *)"}), '"if" rule'),
    ("fail-open", lambda s: hook(s).update(onFailure="continue"), "onFailure"),
    ("short timeout", lambda s: hook(s).update(timeout=5), "timeout"),
    ("no timeout", lambda s: hook(s).pop("timeout"), "timeout"),
    ("no Grep", lambda s: s["hooks"]["PreToolUse"][0].update(matcher="Bash|Read|PowerShell"), "lacks Grep"),
    ("matches every tool", lambda s: s["hooks"]["PreToolUse"][0].update(matcher="*"), None),
    ("no matcher", lambda s: s["hooks"]["PreToolUse"][0].pop("matcher"), None),
    ("not wired", lambda s: s["hooks"]["PreToolUse"].pop(0), "secret-file-guard.py once in PreToolUse, found 0"),
    ("wired twice", lambda s: s["hooks"]["PreToolUse"].append(s["hooks"]["PreToolUse"][0]), "found 2"),
    ("the mask without Write", lambda s: s["hooks"]["PreToolUse"].pop(), "secret-mask.py once in PreToolUse, found 0"),
    ("the mask for another tool", lambda s: s["hooks"]["PreToolUse"][1].update(matcher="Edit"), "lacks Write"),
    ("the mask not after a call", lambda s: s["hooks"].pop("PostToolUse"), "secret-mask.py once in PostToolUse, found 0"),
    ("the mask not after a failed call", lambda s: s["hooks"].pop("PostToolUseFailure"), "once in PostToolUseFailure, found 0"),
    ("the mask only for Bash", lambda s: s["hooks"]["PostToolUse"][0].update(matcher="Bash"), "secret-mask.py in PostToolUse: the matcher lacks *"),
    ("the mask in the background", lambda s: hook(s, "PostToolUse").update({"async": True}), "async"),
    ("the mask stops the work when it crashes", lambda s: hook(s, "PostToolUse").update(onFailure="block"), 'must not have "onFailure"'),
    ("the mask stops every Write when it crashes", lambda s: hook(s, n=1).update(onFailure="block"), 'must not have "onFailure"'),
    ("the mask with a short timeout", lambda s: hook(s, "PostToolUse").update(timeout=3), "timeout"),
    ("another script in place of the mask", lambda s: hook(s, "PostToolUse").update(command='python3 "x/hooks/secret-mask.py" x'), "must be Python with"),
    ("no reminder", lambda s: s["hooks"].pop("SessionStart"), "pull-reminder.py once in SessionStart, found 0"),
    ("the reminder makes the start wait", lambda s: hook(s, "SessionStart").pop("async"), "slow network"),
    ("the reminder not at a new session", lambda s: s["hooks"]["SessionStart"][0].update(matcher="resume"), "lacks startup"),
    ("the reminder at every start", lambda s: s["hooks"]["SessionStart"][0].pop("matcher"), None),
    ("hooks switched off", lambda s: s.update(disableAllHooks=True), "disableAllHooks"),
    ("in the background", lambda s: hook(s).update({"async": True}), "async"),
    ("in the background, waking up", lambda s: hook(s).update(asyncRewake=True), "async"),
):
    expect(f"wiring, {name}", run.wiring_problems("s", changed(edit)), needle)

# ---- the checks that read git, in a made-up repository ----

ME = "1+me@users.noreply.github.com"


def git(*args, author=ME, committer=ME):
    env = {**os.environ, "GIT_AUTHOR_NAME": "Me", "GIT_COMMITTER_NAME": "Me", "GIT_AUTHOR_EMAIL": author, "GIT_COMMITTER_EMAIL": committer}
    r = subprocess.run(["git", "-C", str(run.ROOT), *args], env=env, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"test_run.py: git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace')}")
    return r.stdout.decode("utf-8", "replace").strip()


def commit(message, files=(), **who):
    for path, content in dict(files).items():
        (run.ROOT / path).unlink() if content is None else put(path, content)
    git("add", "-Af")
    git("commit", "-q", "--allow-empty", "-m", message, **who)


def outcome(mode, *args):
    """(exit code, failures, printed text) of `run.py MODE` in this process."""
    run.FAILS.clear()
    sys.argv = ["run.py", mode, *args]
    out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    with redirect_stdout(out), redirect_stderr(io.TextIOWrapper(io.BytesIO())):
        code = run.main()
    out.flush()
    return code, list(run.FAILS), out.buffer.getvalue().decode("utf-8")


def expect_run(name, mode, needle, note="", args=()):
    code, problems, text = outcome(mode, *args)
    expect(name, problems, needle)
    if code != (0 if needle is None else 1):
        BAD.append(f"{name}: exit code {code}")
    if ("note:" in text) != bool(note) or note not in text:
        BAD.append(f"{name}: expected the note {note!r}, got {text!r}")


TOKEN, TERM = "gh" + "p_" + X, "Acme"
with tempfile.TemporaryDirectory() as tmp:
    run.ROOT = Path(tmp) / "repo"
    run.ROOT.mkdir()
    run.HISTORY_START = []
    (Path(tmp) / "no-config").touch()
    os.environ.update(GIT_CONFIG_GLOBAL=str(Path(tmp) / "no-config"), GIT_CONFIG_NOSYSTEM="1")
    git("init", "-q", "-b", "main")
    for setting in ("diff.noprefix true", "diff.mnemonicPrefix true", "core.quotepath true", "gc.auto 0"):  # three of them once hid files
        git("config", *setting.split())
    good = f"# T\n\n{TOC}- A\n<!-- TOC:end -->\n\n## A\n"
    commit("one", {
        ".gitignore": "/*\n!/a.md\n!/docs/\n!/*.x\n!/hooks/  # c\n", "a.md": "a\n", "docs/b.md": good, **dict.fromkeys(run.HOOK_TESTS, "good"),
        "checks/models.txt": "new-1 min=2.1.9\nold-1 legacy\n", "agents/A.md": agent(), "checks/run.py": "", "settings.portable.json": PORTABLE,
        "bin/md-toc.py": MD_TOC.read_bytes(), "docs/no-list.md": "a `<!-- TOC:start` here\n\n```\n<!-- TOC:start levels=2 -->\n```\n", "docs/other.x": f"{TOC}no end", ".githooks/x": "",
        "checks/test_run.py": "import run\nfrom pathlib import Path\nfor name in ('bin/md-toc.py', '.githooks/x'):\n"
                              "    assert 'BROKEN' not in (Path(__file__).parent.parent / name).read_text(encoding='utf-8')\n",
        **{test: "import os\nfrom pathlib import Path\nassert not {'GUARD_PATH', 'MASK_PATH', 'REMINDER_PATH'} & {*os.environ}\n"
                 f"raise SystemExit('good' not in (Path(__file__).parent.parent / {name!r}).read_text() and {name + ' fails'!r})\n" for name, test in run.HOOK_TESTS.items()},
    })
    start = git("rev-parse", "HEAD")
    CHECKS = {
        "scan": lambda rev: run.check_scan(rev, deny), "agents": run.check_agents, "toc": run.check_toc, "allowlist": run.check_allowlist,
        "hooks": run.check_hooks, "wiring": run.check_wiring, "selftest": run.check_selftest,
    }
    os.environ.update(GUARD_PATH="x", MASK_PATH="x", REMINDER_PATH="x")
    # A state of the files is None (the disk), "" (the index) or a commit. A check must judge the one it was asked for.
    for name, check in CHECKS.items():
        for rev in (None, "", start):
            expect(f"{name}, healthy, {rev!r}", failures(check, rev), None)
    for name, path, content, needle in (
        ("scan", "a.md", TOKEN, "a.md:1: GitHub token"),
        ("scan", "docs/acme.md", "a\n", "docs/acme.md:1: matches deny-list line 2"),
        ("scan", "docs/Us" + "ers/me/a.md", "a\n", "a.md:1: absolute macOS user path"),
        ("scan", "a.md", TOKEN.encode("utf-16"), "a.md:1: GitHub token"),
        ("scan", "a.md", TOKEN.encode("utf-16-be"), "a.md:1: GitHub token"),
        ("agents", "agents/A.md", agent("old-1"), "legacy model"),
        ("agents", "checks/models.txt", "new-2 min=2.1.9\n", "'new-1' is not in checks/models.txt"),
        ("toc", "docs/b.md", good + "## B\n", "docs/b.md: "),
        ("allowlist", ".gitignore", "/*\n!/a.md\n!/gone.md\n", "allows /gone.md"),
        *(("hooks", name, "bad", f"{name} fails") for name in run.HOOK_TESTS),
        *(("hooks", test, "raise SystemExit('a case failed')", "a case failed") for test in run.HOOK_TESTS.values()),
        ("hooks", "hooks/new.py", "good", "hooks/new.py has no test"),
        ("wiring", "settings.portable.json", "{}", ["secret-file-guard.py once", "secret-mask.py once", "secret-mask.py once", "secret-mask.py once", "pull-reminder.py once"]),
        ("selftest", "checks/test_run.py", "raise SystemExit('a case failed')", "a case failed"),
        ("selftest", "checks/run.py", "raise SystemExit('it does not start')", "it does not start"),
        ("selftest", "bin/md-toc.py", "BROKEN", "AssertionError"),
        ("selftest", ".githooks/x", "BROKEN", "AssertionError"),
    ):
        target = run.ROOT / path
        before = target.read_bytes() if target.exists() else None
        put(path, content)
        git("add", "-Af")
        put(path, before) if before is not None else target.unlink()
        expect(f"{name}: a bad {path} in the index", failures(CHECKS[name], ""), needle)
        if before is not None:
            expect(f"{name}: a bad {path} in the index, not on disk", failures(CHECKS[name], None), None)
        git("reset", "-q")
        put(path, content)
        expect(f"{name}: a bad {path} on disk, not in the index", failures(CHECKS[name], ""), None)
        if before is not None:
            expect(f"{name}: a bad {path} on disk", failures(CHECKS[name], None), needle)
        commit("bad")
        bad = git("rev-parse", "HEAD")
        git("reset", "-q", "--hard", start)
        expect(f"{name}: a bad {path} in a commit", failures(CHECKS[name], bad), needle)
    commit("m", {"bin/md-toc.py": "raise SystemExit('no tool')"})
    bad = git("rev-parse", "HEAD")
    git("reset", "-q", "--hard", start)
    expect("toc: the tool of the same commit", failures(run.check_toc, bad)[:1], "docs/b.md: no tool")
    # A commit is judged by what it changes, not by what was there before.
    commit("m", {"b.md": TOKEN, "checks/test_run.py": "raise SystemExit('a case failed')", "checks/test_secret_mask.py": "raise SystemExit('a case failed')"})
    put("a.md", "b\n")
    git("add", "-A")
    for name in ("scan", "selftest", "hooks"):
        expect(f"{name}: another file in the index", failures(CHECKS[name], ""), None)
    git("reset", "-q", "--hard", start)
    git("rm", "-q", "a.md")
    expect("scan: a commit that deletes files", failures(CHECKS["scan"], ""), None)
    git("reset", "-q", "--hard")
    for name in (*run.HOOK_TESTS, *run.HOOK_TESTS.values()):
        git("rm", "-q", "--cached", name)
        expect(f"hooks: {name} not tracked", failures(CHECKS["hooks"], ""), f"{name} is not tracked")
        git("reset", "-q", "--hard")
    os.environ.update(GIT_AUTHOR_NAME="Me", GIT_COMMITTER_NAME="Me", GIT_AUTHOR_EMAIL=ME, GIT_COMMITTER_EMAIL=ME)
    expect("identity", failures(run.check_identity), None)
    for role in ("AUTHOR", "COMMITTER"):
        for wrong in ("me@example.com", ME + ".example.com", "x" + "noreply@github.com"):
            os.environ[f"GIT_{role}_EMAIL"] = wrong
            expect(f"identity: {role} {wrong}", failures(run.check_identity), f"{role.lower()} email")
        os.environ[f"GIT_{role}_EMAIL"] = ME

    # What a commit once held counts, although the tree is clean again.
    path_text = "/Us" + "ers/me "
    OLD = (
        ("a token in an old version", {"b1.md": f"x\n{TOKEN}\n"}, "m", "history of b1.md"),
        ("a non-ASCII file name", {"\u043a\u043b\u044e\u0447.md": TOKEN}, "m", "history of \u043a\u043b\u044e\u0447.md"),
        ("a line that starts with ++", {"b2.md": f"++ b/x\n{TOKEN}\n"}, "m", "history of b2.md"),
        ("a file that git calls binary", {"b3.md": TOKEN.encode("utf-16")}, "m", "history of b3.md"),
        ("a term in an old file name", {"acme.md": "a"}, "m", "a file name in history:1: matches deny-list line 2"),
        ("a user path in an old file name", {f"old{path_text.strip()}/c.md": "a"}, "m", "a file name in history:1: absolute macOS user path"),
        ("a term in a message", {}, f"m\n\nfor {TERM}", "message:3: matches deny-list line 2"),
        ("a token next to a path in a fixture", {"checks/test_x.py": path_text + TOKEN}, "m", "history of checks/test_x.py"),
        ("a path in a fixture and in another file", {"checks/test_y.py": path_text, "y.md": path_text}, "m", "history of checks/test_y.py"),
    )
    for name, contents, message, _ in OLD:
        commit(message, contents)
        commit("clean again", {path: None for path in contents})
    git("checkout", "-q", "-b", "side")  # a merge can add text that neither side had
    commit("side", {"side.md": "s"})
    git("checkout", "-q", "main")
    commit("main", {"main.md": "m"})
    git("merge", "-q", "--no-commit", "--no-ff", "side")
    commit("merge", {"b4.md": f"merged {TOKEN}\n"})
    commit("clean again", {"b4.md": None})
    tip = git("rev-parse", "HEAD")
    subprocess.run(["git", "clone", "-q", "--depth", "1", run.ROOT.as_uri(), str(Path(tmp) / "shallow")], check=True, capture_output=True)

    def expect_old(where, found):
        for name, _, _, needle in OLD + (("text added by a merge", {}, "", "history of b4.md"),):
            expect(f"history{where}: {name}", [p for p in found if needle in p], needle)
        expect(f"history{where}: number of failures", [] if len(found) == len(OLD) + 1 else found, None)

    def history(*tips):
        return failures(run.check_history, tips, deny)

    expect_old("", history("HEAD"))
    git("reset", "-q", "--hard", start)
    expect("history of another branch", history("HEAD"), None)
    expect_old(" of a pushed branch", history("HEAD", tip))
    run.HISTORY_START = [f"^{tip}"]
    expect("history before the start", history("HEAD", tip), None)
    run.HISTORY_START = []
    git("checkout", "-q", "--orphan", "first")
    commit("m", {"b5.md": TOKEN})
    commit("clean again", {"b5.md": None})
    expect("history: the first commit of a branch", history("HEAD"), "history of b5.md")
    git("checkout", "-q", "main")
    for role in ("author", "committer"):
        commit("m", **{role: "me@example.com"})
        expect(f"identity in history: {role}", history("HEAD"), "a commit in history")
        tip = git("rev-parse", "HEAD")
        git("reset", "-q", "--hard", start)
        expect(f"identity in history: {role}, on a pushed branch", history(tip), "a commit in history")
    commit("m", committer="noreply@github.com")
    expect("identity in history: a commit made on github.com", history("HEAD"), None)
    git("reset", "-q", "--hard", start)
    if os.name == "posix":  # `git log` prints what gpg says about a signature between the lines that are asked for
        put("../gpg", "#!/bin/sh\necho 'gpg: Signature made' >&2\nexit 1\n")
        (run.ROOT / "../gpg").chmod(0o755)
        git("config", "gpg.program", str(run.ROOT.parent / "gpg"))
        git("config", "log.showSignature", "true")
        raw = git("cat-file", "commit", "HEAD").replace("\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n -----END PGP SIGNATURE-----\n\n", 1)
        put("../signed", raw + "\n")
        signed = git("hash-object", "-t", "commit", "-w", str(run.ROOT.parent / "signed"))
        expect("history: a signed commit is signed", [] if "gpg:" in git("log", "-1", "--format=%ae", signed) else ["no gpg output"], None)
        expect("history: a signed commit", history(signed), None)

    def tag(name, message, target="HEAD", **who):
        git("tag", "-a", name, "-m", message, target, **who)
        return git("rev-parse", name)

    expect("a clean tag", history(tag("v1", "m")), None)
    bad_tag = tag("v2", f"for {TERM}")
    expect("a term in a tag message", history(bad_tag), "message:6: matches deny-list line 2")
    expect("a term in a tag that another tag points to", history(tag("v3", "m", "v2")), "message:6: matches deny-list line 2")
    expect("a tag by somebody else", history(tag("v4", "m", committer="me@example.com")), "tagger email")
    git("tag", "-d", "v1", "v3", "v4")

    # The whole program: every mode runs every check, on the right state of the files, and a crash is a failure.
    os.environ["DENY_PATTERNS"] = f"# c\n{TERM}"
    expect_run("--all looks at tags", "--all", "message:6: matches deny-list line 2")
    git("tag", "-d", "v2")
    for args in ([], [f"{start}:refs/heads/main"]):
        expect_run(f"--all, healthy, {args}", "--all", None, args=args)
    expect_run("--staged, healthy", "--staged", None)
    expect_run("a term in the name of a branch", "--all", "the name of a pushed branch", args=[f"{start}:refs/heads/acme"])
    for ref, needle in (("refs/tags/v-acme", "the name of a pushed"), ("refs/remotes/origin/x/acme", "the name of a pushed"), ("refs/remotes/acme/main", None),
                        ("refs/heads/acme", None), ("refs/tags/x/Us" + "ers/me", "absolute macOS user path"), ("refs/tags/Us" + "ers/me", "absolute macOS user path"),
                        ("refs/tags/home/page", None)):  # what stays on this machine may have any name
        git("update-ref", ref, start)
        expect_run(f"--all, {ref}", "--all", needle)
        git("update-ref", "-d", ref)
    ALL_BAD = {"a.md": TOKEN, "agents/A.md": agent("old-1"), "docs/b.md": good + "## B\n", ".gitignore": "!/gone.md\n", "settings.portable.json": "{}",
               "hooks/secret-file-guard.py": "bad", ".githooks/x": "BROKEN"}

    def expect_every_check(name, mode, *args, more=()):
        code, problems, _ = outcome(mode, *args)
        found = {p[1:p.index("]")] for p in problems}
        expect(name, [] if code == 1 and found == {*CHECKS, "identity"} else [f"{code} {problems}"], None)
        expect(f"{name}: names the commit", [p for p in problems if ("(in commit " in p) != (bool(args) and "history" not in p)], None)

    for path, content in ALL_BAD.items():
        put(path, content)
    git("commit", "-q", "--allow-empty", "-m", "m", author="me@example.com")
    expect_every_check("--all runs every check", "--all")
    git("reset", "-q", "--soft", start)
    git("add", "-Af")
    os.environ["GIT_AUTHOR_EMAIL"] = "me@example.com"
    expect_every_check("--staged runs every check", "--staged")
    os.environ["GIT_AUTHOR_EMAIL"] = ME
    git("commit", "-q", "-m", "m", author="me@example.com")
    bad = git("rev-parse", "HEAD")
    git("reset", "-q", "--hard", start)
    expect_every_check("--all COMMIT runs every check", "--all", f"{bad}:refs/heads/x")
    expect_every_check("--all with two commits", "--all", f"{start}:refs/heads/x", f"{bad}:refs/heads/y")
    commit("m", {"agents/A.md": agent("old-1")})
    bad = git("rev-parse", "HEAD")
    git("reset", "-q", "--hard", start)
    expect_run("a bad file in a pushed commit", "--all", "legacy model", args=[f"{bad}:refs/heads/x"])
    for branch in ("side", "x/main"):
        git("update-ref", f"refs/remotes/origin/{branch}", bad)
        expect_run(f"a bad file in a commit of the remote branch {branch}", "--all", "legacy model", args=[f"{bad}:refs/heads/main"])
    git("update-ref", "refs/remotes/origin/main", bad)
    expect_run("a bad file in a commit that the main branch of the remote has", "--all", None, args=[f"{bad}:refs/tags/x"])
    put(".githooks/x", "BROKEN")
    put("agents/A.md", agent())
    git("add", "-A")
    expect("selftest: a commit that changes a tested file", failures(run.check_selftest, ""), "AssertionError")
    commit("m")
    bad = git("rev-parse", "HEAD")
    git("update-ref", "refs/remotes/origin/other", bad)
    expect("selftest: a push that changes a tested file", failures(run.check_selftest, bad), "AssertionError")
    git("update-ref", "refs/remotes/origin/main", bad)
    expect("selftest: not again for files that the main branch of the remote has", failures(run.check_selftest, bad), None)
    git("reset", "-q", "--hard", start)
    check_scan, run.check_scan = run.check_scan, lambda *args: 1 / 0
    expect_run("a check that crashes", "--staged", "[internal] ZeroDivisionError")
    run.check_scan = check_scan

    # The commit message. After an editor git removes its own comments and the diff that `git commit -v` puts below a line.
    cut = "\n# ------------------------ >8 ------------------------\n"
    for name, text, edited, not_edited in (
        ("ok", "fix\n", None, None), ("a term", f"fix\n\n{TERM}\n", "commit message:3", "commit message:3"),
        ("a term in the diff", f"fix{cut}{TERM}", None, "commit message:3"), ("a term in a comment", f"fix\n# On branch {TERM}\n", None, "commit message:2"),
    ):
        put("message", text)
        for editor, needle in ((None, edited), (":", not_edited)):  # git sets GIT_EDITOR=: when it opens none
            os.environ.update({"GIT_EDITOR": editor} if editor else {})
            expect_run(f"message, {name}, editor {editor}", "--msg", needle, args=[str(run.ROOT / "message")])
            os.environ.pop("GIT_EDITOR", None)
    for char, text, needle in ((";", f"fix\n# {TERM}\n", "commit message:2"), (";", f"fix\n; {TERM}\n", None), (";", f"fix{cut.replace('#', ';')}{TERM}", None),
                               ("auto", f"fix\n# {TERM}\n", "commit message:2"), ("auto", f"auto {TERM}\n", "commit message:1"),
                               ("auto", f"fix{cut.replace('#', '@')}{TERM}", None)):
        git("config", "core.commentChar", char)
        put("message", text)
        expect_run(f"message, comments start with {char}, {text!r}", "--msg", needle, args=[str(run.ROOT / "message")])
    git("config", "--unset", "core.commentChar")
    put("message", b"fix \xe4\n")
    expect_run("message, not in UTF-8", "--msg", None, args=[str(run.ROOT / "message")])
    put("message", "fix\n")
    os.environ["GIT_AUTHOR_EMAIL"] = "me@example.com"
    expect_run("message, identity", "--msg", "author email", args=[str(run.ROOT / "message")])
    os.environ["GIT_AUTHOR_EMAIL"] = ME
    expect_run("message, no file", "--msg", "needs the commit message file")
    expect_run("message, not there", "--msg", "[internal] FileNotFoundError", args=[str(run.ROOT / "none")])
    del os.environ["DENY_PATTERNS"]
    expect("an unknown mode", [] if outcome("--al")[0] == 2 else ["wrong exit code"], None)
    r = subprocess.run([sys.executable, run.__file__], capture_output=True)
    expect("no mode", [] if r.returncode == 2 and b"--staged" in r.stdout else [str(r)], None)

    run.ROOT = Path(tmp) / "shallow"
    for name, call in (("a shallow clone", lambda: run.check_history(["HEAD"], deny)), ("git fails", lambda: run.git("shallow")),
                       ("git fails", lambda: run.git_bytes("shallow"))):
        try:
            call()
            BAD.append(f"{name}: accepted")
        except RuntimeError as e:
            expect(name, [str(e)], "shallow")
    try:
        run.read("not there", "HEAD")
        BAD.append("a missing file: accepted")
    except ValueError:
        pass

# ---- the git hooks, with a checks/run.py that only says how it was called ----

with tempfile.TemporaryDirectory() as tmp:
    run.ROOT = Path(tmp) / "a clone"
    run.ROOT.mkdir()
    git("init", "-q")
    for path in (MD_TOC.parent.parent / ".githooks").iterdir():
        put(f".githooks/{path.name}", path.read_bytes())
    put("checks/run.py", "import sys\nprint(*sys.argv[1:])\nsys.exit(3)\n")

    def hook_run(name, *args, stdin="", **env):
        r = subprocess.run([run.hook_shell({})[0], str(run.ROOT / ".githooks" / name), *args], input=stdin.encode(), cwd=run.ROOT, capture_output=True,
                           env={**os.environ, **env})
        return r.returncode, (r.stdout + r.stderr).decode("utf-8", "replace").strip()

    NONE, ONE, TWO = "0" * 40, "1" * 40, "2" * 40
    for name, args, stdin, want in (
        ("pre-commit", (), "", (3, "--staged")),
        ("commit-msg", ("a file",), "", (3, "--msg a file")),
        ("post-merge", ("0",), "", (3, "--local")),
        ("post-rewrite", ("rebase",), "x y\n", (3, "--local")),
        ("post-rewrite", ("amend",), "x y\n", (0, "")),
        ("pre-push", ("origin", "url"), f"refs/heads/a {ONE} refs/heads/b {NONE}\n", (3, f"--all {ONE}:refs/heads/b")),
        ("pre-push", ("origin", "url"), f"(delete) {NONE} refs/heads/b {ONE}\n", (0, "")),
        ("pre-push", ("origin", "url"), f"(delete) {NONE} refs/heads/b {ONE}\nrefs/heads/a {ONE} refs/heads/a {TWO}\nrefs/tags/v {TWO} refs/tags/v {NONE}\n",
         (3, f"--all {ONE}:refs/heads/a {TWO}:refs/tags/v")),
        ("pre-push", ("origin", "url"), f"HEAD^{{/two * words}} {ONE} refs/heads/b {NONE}\n", (3, f"--all {ONE}:refs/heads/b")),
        ("pre-push", ("origin", "url"), "", (0, "")),
    ):
        got = hook_run(name, *args, stdin=stdin)
        expect(f"hook {name} {args} {stdin!r}", [] if got == want else [str(got)], None)
    if os.name == "posix":
        tools = Path(tmp) / "bin"
        tools.mkdir()

        def tool(name, text):
            (tools / name).write_text(f"#!/bin/sh\n{text}\n", encoding="utf-8")
            (tools / name).chmod(0o755)

        tool("git", f'exec "{shutil.which("git")}" "$@"')
        OLD_PYTHON = f"""exec "{sys.executable}" -c 'import sys; sys.version_info = (3, 8, 18); exec(sys.argv[1])' "$2\""""
        for name, needle, python in (
            ("no Python", "no Python 3.9 or newer", ()), ("a python3 that only opens a store", "no Python 3.9 or newer", ("python3", "exit 9")),
            ("a python3 that is too old", "no Python 3.9 or newer", ("python3", OLD_PYTHON)), ("a good python", None, ("python", f'exec "{sys.executable}" "$@"')),
        ):
            if python:
                tool(*python)
            got = hook_run("run.sh", "--staged", PATH=str(tools))
            expect(f"hooks, {name}", [] if got == (3, "--staged") else [got[1]] if got[0] == 1 else [str(got)], needle)

for version, needle in (("2.1.354 (Claude Code)", None), ("2.2.0", None), ("2.1.300", "is 2.1.300"), ("2.1.99", "is 2.1.99"),
                        ("", "unknown")):
    problem = run.version_problem("x", version, (2, 1, 354), "fix")
    expect(f"version {version!r}", [problem] if problem else [], needle)


def entry(ts, version, entrypoint="claude-desktop"):
    return {"timestamp": ts, "version": version, "entrypoint": entrypoint}


with tempfile.TemporaryDirectory() as tmp:
    def write(name, mtime, *entries):
        p = Path(tmp) / "proj" / name
        p.parent.mkdir(exist_ok=True)
        p.write_text("cut\n" + "".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
        os.utime(p, (mtime, mtime))

    expect("desktop, none", [] if run.newest_desktop_version(Path(tmp)) is None else ["found one"], None)
    # The file touched last holds an old entry and a newer terminal one, which only quotes the name of the desktop app;
    # the newest desktop entry is in the other file, above an older one and one without a version.
    write("a.jsonl", 1767441600, entry("2026-01-01T08:00:00.000Z", "2.1.1"),
          {**entry("2026-01-03T08:00:00.000Z", "2.1.9", "cli"), "text": "claude-desktop"})
    write("b.jsonl", 1767355200, entry("2026-01-02T08:00:00.000Z", "2.1.2"), entry("2026-01-01T08:00:00.000Z", "2.1.0"),
          entry("2026-01-02T09:00:00.000Z", None), entry(None, "2.1.3"))
    got = run.newest_desktop_version(Path(tmp))
    expect("desktop, by entry time", [] if got == ("2026-01-02T08:00:00.000Z", "2.1.2") else [str(got)], None)
    # A picture at the end of the newest file: one line that is longer than the part of a file that is read first.
    write("c.jsonl", 1767528000, entry("2026-01-04T08:00:00.000Z", "2.1.4"), {"type": "user", "picture": "x" * 9_000_000})
    got = run.newest_desktop_version(Path(tmp))
    expect("desktop, above a long line", [] if got == ("2026-01-04T08:00:00.000Z", "2.1.4") else [str(got)], None)
    write("c.jsonl", 1767528000, {"type": "user", "picture": "x" * 1_500_000, **entry("2026-01-04T09:00:00.000Z", "2.1.5")})  # its fields come after the picture
    got = run.newest_desktop_version(Path(tmp))
    expect("desktop, in a long line", [] if got == ("2026-01-04T09:00:00.000Z", "2.1.5") else [str(got)], None)


with tempfile.TemporaryDirectory() as tmp:
    root = run.ROOT = Path(tmp)
    shell, path_before = run.hook_shell({}), os.environ["PATH"]
    run.hook_shell = lambda _: shell
    os.environ.update(PATH=str(root / "bin"), CLAUDE_CONFIG_DIR=str(root))
    for name in ("CLAUDE_CODE_SUBAGENT_MODEL", "CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH", "CLAUDE_CODE_SUBAGENT_MODEL_FORCE", "CLAUDE_CODE_EFFORT_LEVEL"):
        os.environ.pop(name, None)  # a session of Claude Code sets the first two
    for entries in PORTABLE["hooks"].values():
        for one in entries:
            one["hooks"][0]["command"] = one["hooks"][0]["command"].replace("python3", f'"{Path(sys.executable).as_posix()}"').replace("$HOME/.claude", root.as_posix())
    hook(PORTABLE, "SessionStart")["timeout"] = 30
    DENIES = ("import json, sys\nassert json.load(sys.stdin)['tool_input']['file_path'] == 'credentials.json'\n"
              "print(json.dumps({'hookSpecificOutput': {'permissionDecision': 'deny'}}))\n")
    HIDES = ("import json, os, sys\ncall, secret = json.load(sys.stdin), os.environ['CHECK_TOKEN']\nevent, given = call['hook_event_name'], call['tool_input']\n"
             "if event == 'PreToolUse':\n    assert open(given['file_path']).read() == secret and given['content'] == '[hidden: CHECK_TOKEN]'\n    said = {'permissionDecision': 'deny'}\n"
             "elif event == 'PostToolUse':\n    assert call['tool_response'] == {'stdout': secret}\n    said = {'updatedToolOutput': {'stdout': '[hidden: CHECK_TOKEN]'}}\n"
             "else:\n    assert event == 'PostToolUseFailure' and call['error'] == secret\n    said = {'additionalContext': 'CHECK_TOKEN is in it'}\n"
             "print(json.dumps({'hookSpecificOutput': said}))\n")
    MASK = ["did not stop a Write", "did not hide a secret in an output", "did not report a secret"]
    NEWS = "import json\nprint(json.dumps({'hookSpecificOutput': {'additionalContext': 'behind'}}))\n"

    def fake_claude(version, script=None):
        put("bin/claude", f"#!/bin/sh\n{script or f'echo {version}'}\n")
        put("bin/claude.cmd", f"@echo {version}\n")
        (root / "bin" / "claude").chmod(0o755)

    def no_claude():
        for name in ("claude", "claude.cmd"):
            (root / "bin" / name).unlink()

    def desktop(version):
        put("projects/p/s.jsonl", json.dumps(entry("2026-01-01T08:00:00.000Z", version)) + "\n" if version else "")

    def healthy():
        put("checks/models.txt", "new-1 min=2.1.9\nold-1 legacy\n")
        put("settings.portable.json", PORTABLE)
        put("settings.json", PORTABLE)
        put("hooks/secret-file-guard.py", DENIES)
        put("hooks/secret-mask.py", HIDES)
        put("hooks/pull-reminder.py", "")
        put("hooks/test_local_test_guard.py", "")
        desktop("2.1.9")
        fake_claude("2.1.9")

    healthy()
    expect_run("local, healthy", "--local", None)
    for name, edit, needle, note in (
        ("other effort", lambda: put("settings.json", changed(lambda s: s.update(modelSettings={}))), "[settings]", ""),
        ("no settings.json", lambda: (root / "settings.json").unlink(), "settings.json is missing", ""),
        ("broken settings.json", lambda: put("settings.json", "{"), "settings.json is not valid JSON", ""),
        ("guard not wired", lambda: put("settings.json", changed(lambda s: s["hooks"]["PreToolUse"].pop(0))), "[wiring]", ""),
        ("guard file missing", lambda: (root / "hooks" / "secret-file-guard.py").unlink(), "did not deny", ""),
        ("guard lets it pass", lambda: put("hooks/secret-file-guard.py", ""), "did not deny", ""),
        ("guard allows", lambda: put("hooks/secret-file-guard.py", DENIES.replace("deny", "allow")), "did not deny", ""),
        ("mask file missing", lambda: (root / "hooks" / "secret-mask.py").unlink(), MASK, ""),
        ("mask lets it pass", lambda: put("hooks/secret-mask.py", ""), MASK, ""),
        ("mask changes nothing", lambda: put("hooks/secret-mask.py", HIDES.replace("{'stdout': '[hidden: CHECK_TOKEN]'}", "call['tool_response']")), MASK[1], ""),
        ("mask stops no Write", lambda: put("hooks/secret-mask.py", HIDES.replace("'deny'", "'allow'")), MASK[0], ""),
        ("mask silent about a failed call", lambda: put("hooks/secret-mask.py", HIDES.replace("CHECK_TOKEN is in it", "")), MASK[2], ""),
        ("mask fails in the end", lambda: put("hooks/secret-mask.py", HIDES + "sys.exit(1)\n"), [f"{x} (exit code 1)" for x in ("in place of a secret", "in an output", "of a failed call")], ""),
        ("reminder file missing", lambda: (root / "hooks" / "pull-reminder.py").unlink(), "did not run", ""),
        ("reminder with news", lambda: put("hooks/pull-reminder.py", NEWS), None, ""),
        ("reminder that failed", lambda: put("hooks/pull-reminder.py", NEWS.replace("behind", "hooks/pull-reminder.py failed (x)")), "did not run", ""),
        ("reminder with another answer", lambda: put("hooks/pull-reminder.py", "print({})"), "did not run", ""),
        ("no min=", lambda: put("checks/models.txt", "old-1 legacy\n"), "no min= field", ""),
        ("old terminal", lambda: fake_claude("2.1.8"), "terminal claude is 2.1.8", ""),
        ("old desktop app", lambda: desktop("2.1.8"), "desktop app is 2.1.8", ""),
        ("no desktop session", lambda: desktop(None), None, "only the terminal"),
        ("no terminal claude", no_claude, None, "only the desktop app"),
        ("neither of them", lambda: (desktop(None), no_claude()), "neither a", "note"),
        ("test guard fails", lambda: put("hooks/test_local_test_guard.py", "raise SystemExit('broken')"), "[testguard]", ""),
        ("no test guard", lambda: (root / "hooks" / "test_local_test_guard.py").unlink(), None, ""),
    ):
        healthy()
        edit()
        expect_run(f"local, {name}", "--local", needle, note)
    put("hooks/secret-file-guard.py", "import time\ntime.sleep(3)\n")
    expect("local, guard hangs", run.trial_problems("s", changed(lambda s: hook(s).update(timeout=0.3))), "TimeoutExpired")
    healthy()
    for name, value, needle in (
        ("CLAUDE_CODE_EFFORT_LEVEL", "low", "CLAUDE_CODE_EFFORT_LEVEL is set in the environment"),
        ("CLAUDE_CODE_SUBAGENT_MODEL_FORCE", "1", "MODEL_FORCE is set in the environment"),
        ("CLAUDE_CODE_SUBAGENT_MODEL", "old-1", "'old-1' in the environment, but 'new-1' in settings.json"),
        ("CLAUDE_CODE_SUBAGENT_MODEL", "new-1", None),
        ("CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH", "3", "'3' in the environment, but '1' in settings.json"),
    ):
        os.environ[name] = value
        expect_run(f"local, {name}={value} in the environment", "--local", needle)
        del os.environ[name]
    if os.name == "posix":
        fake_claude("2.1.9", "echo 2.1.9; exit 1")
        expect_run("local, claude fails", "--local", "terminal claude version unknown")
        fake_claude("2.1.9", "/bin/sleep 3; echo 2.1.9")
        (root / "hooks" / "test_local_test_guard.py").unlink()  # it would get the short limit too
        run.LOCAL_TIMEOUT = 0.3
        expect_run("local, claude hangs", "--local", "terminal claude version unknown")
    (root / "settings.json").unlink()
    os.environ["CLAUDE_CONFIG_DIR"] = str(root / "hooks")
    expect_run("local, a clone in another folder", "--local", None, "not the Claude Code folder")
    os.environ["CLAUDE_CONFIG_DIR"] = str(root / "none")
    expect_run("local, no Claude Code folder", "--local", None, "not the Claude Code folder")
    os.environ["PATH"] = path_before

if BAD:
    print("test_run.py: FAILED", *BAD, sep="\n  ")
    sys.exit(1)
print("test_run.py: all cases pass")
