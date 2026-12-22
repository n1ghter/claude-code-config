#!/usr/bin/env python3
"""Cases for checks/run.py: every rule here must fail when it should. Run by run.py (selftest)."""
import copy
import io
import json
import os
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import run  # noqa: E402

BAD = []


def expect(name, problems, needle):
    """needle None = no problem expected; otherwise exactly one problem that contains it."""
    ok = not problems if needle is None else len(problems) == 1 and needle in problems[0]
    if not ok:
        BAD.append(f"{name}: expected {needle!r}, got {problems}")


def agent(model="new-1", effort="low", name="A"):
    lines = [f"name: {name}", "description: d", f"model: {model}"] + ([f"effort: {effort}"] if effort else [])
    return "---\n" + "\n".join(lines) + "\n---\nbody\n"


allowed, legacy, minimum = run.parse_models("# c\nnew-1 min=2.1.9\nnew-2 min=2.1.10  # c\nold-1 legacy\n")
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
    ("wrong effort", "agents/A.md", agent(effort="hihg"), "'hihg'"),
    ("no effort", "agents/A.md", agent(effort=""), "missing effort"),
    ("wrong name", "agents/A.md", agent(name="B"), "does not match"),
    ("archived legacy without effort", "agents/A.md.archived", agent("old-1", ""), None),
    ("archived legacy, wrong effort", "agents/A.md.archived", agent("old-1", "hihg"), "'hihg'"),
    ("archived current without effort", "agents/A.md.archived", agent(effort=""), "missing effort"),
):
    expect(name, run.agent_problems(path, text, allowed, legacy), needle)

PORTABLE = {
    "env": {"CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH": "1", "CLAUDE_CODE_SUBAGENT_MODEL": "new-1"},
    "model": "opus", "switchModelsOnFlag": False, "cleanupPeriodDays": 365,
    "modelSettings": {"new-1": {"effortLevel": "high"}},
    "hooks": {"PreToolUse": [{"matcher": "Bash|Read|Grep|PowerShell", "hooks": [
        {"type": "command", "command": "python3 secret-file-guard.py", "timeout": 10, "onFailure": "block"}]}]},
}


def changed(edit):
    s = copy.deepcopy(PORTABLE)
    edit(s)
    return s


def hook(s):
    return s["hooks"]["PreToolUse"][0]["hooks"][0]


for name, edit, needle in (
    ("same", lambda s: None, None),
    ("extra key", lambda s: s["env"].update(SECRET="x"), None),
    ("no level for the new model", lambda s: s.update(modelSettings={"old-1": {"effortLevel": "high"}}), "new-1.effortLevel is None"),
    ("effort medium", lambda s: s["modelSettings"]["new-1"].update(effortLevel="medium"), "'medium'"),
    ("old subagent model", lambda s: s["env"].update(CLAUDE_CODE_SUBAGENT_MODEL="old-1"), "SUBAGENT_MODEL is 'old-1'"),
    ("effort override", lambda s: s["env"].update(CLAUDE_CODE_EFFORT_LEVEL="low"), "EFFORT_LEVEL is 'low'"),
    ("flag missing", lambda s: s.pop("switchModelsOnFlag"), "switchModelsOnFlag is None"),
    ("plain value missing", lambda s: s.pop("cleanupPeriodDays"), "cleanupPeriodDays is None"),
    ("null block", lambda s: s.update(modelSettings=None), "new-1.effortLevel is None"),
):
    expect(f"settings, {name}", run.settings_problems(PORTABLE, changed(edit)), needle)

for name, edit, needle in (
    ("same", lambda s: None, None),
    ("other command", lambda s: hook(s).update(command='py -3 "x/secret-file-guard.py"'), None),
    ("fail-open", lambda s: hook(s).update(onFailure="continue"), "onFailure"),
    ("short timeout", lambda s: hook(s).update(timeout=5), "timeout"),
    ("no Grep", lambda s: s["hooks"]["PreToolUse"][0].update(matcher="Bash|Read|PowerShell"), "lacks Grep"),
    ("matches every tool", lambda s: s["hooks"]["PreToolUse"][0].update(matcher="*"), None),
    ("not wired", lambda s: s.pop("hooks"), "found 0"),
    ("hooks switched off", lambda s: s.update(disableAllHooks=True), "disableAllHooks"),
    ("in the background", lambda s: hook(s).update({"async": True}), "async"),
):
    expect(f"wiring, {name}", run.wiring_problems("s", changed(edit)), needle)

for version, needle in (("2.1.354 (Claude Code)", None), ("2.2.0", None), ("2.1.300", "is 2.1.300"), ("2.1.99", "is 2.1.99"),
                        ("", "unknown")):
    problem = run.version_problem("x", version, (2, 1, 354), "fix")
    expect(f"version {version!r}", [problem] if problem else [], needle)

with tempfile.TemporaryDirectory() as tmp:
    def write(name, mtime, *entries):
        p = Path(tmp) / "proj" / name
        p.parent.mkdir(exist_ok=True)
        p.write_text("cut\n" + "".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
        os.utime(p, (mtime, mtime))

    def entry(ts, version, entrypoint="claude-desktop"):
        return {"timestamp": ts, "version": version, "entrypoint": entrypoint}

    expect("desktop, none", [] if run.newest_desktop_version(Path(tmp)) is None else ["found one"], None)
    # The file touched last holds an old entry and a newer terminal one, which only quotes the name of the desktop app;
    # the newest desktop entry is in the other file.
    write("a.jsonl", 1767441600, entry("2026-01-01T08:00:00.000Z", "2.1.1"),
          {**entry("2026-01-03T08:00:00.000Z", "2.1.9", "cli"), "text": "claude-desktop"})
    write("b.jsonl", 1767355200, entry("2026-01-02T08:00:00.000Z", "2.1.2"))
    got = run.newest_desktop_version(Path(tmp))
    expect("desktop, by entry time", [] if got == ("2026-01-02T08:00:00.000Z", "2.1.2") else [str(got)], None)



# The checks themselves and main(), on a made-up machine: a check that does nothing must not pass unnoticed.
def outcome(mode):
    """(exit code, failures) of `run.py MODE` in this process."""
    run.FAILS.clear()
    sys.argv = ["run.py", mode]
    with redirect_stdout(io.TextIOWrapper(io.BytesIO())), redirect_stderr(io.TextIOWrapper(io.BytesIO())):
        code = run.main()
    return code, list(run.FAILS)


def expect_run(name, mode, needle):
    code, problems = outcome(mode)
    expect(name, problems, needle)
    if code != (0 if needle is None else 1):
        BAD.append(f"{name}: exit code {code}")


with tempfile.TemporaryDirectory() as tmp:
    root = run.ROOT = Path(tmp)
    for folder in ("agents", "bin", "checks", "hooks", "projects/p"):
        (root / folder).mkdir(parents=True)
    os.environ["PATH"] = str(root / "bin")
    os.environ.pop("CLAUDE_CODE_EFFORT_LEVEL", None)

    def put(path, text):
        (root / path).write_text(text if isinstance(text, str) else json.dumps(text), encoding="utf-8")

    def fake_claude(version, script=None):
        put("bin/claude", f"#!/bin/sh\n{script or f'echo {version}'}\n")
        put("bin/claude.cmd", f"@echo {version}\n")
        (root / "bin" / "claude").chmod(0o755)

    def healthy():
        put("checks/models.txt", "new-1 min=2.1.9\nold-1 legacy\n")
        put("settings.portable.json", PORTABLE)
        put("settings.json", PORTABLE)
        put("projects/p/s.jsonl", json.dumps(entry("2026-01-01T08:00:00.000Z", "2.1.9")) + "\n")
        put("hooks/test_local_test_guard.py", "")
        fake_claude("2.1.9")

    healthy()
    expect_run("local, healthy", "--local", None)
    for name, edit, needle in (
        ("other effort", lambda: put("settings.json", changed(lambda s: s.update(modelSettings={}))), "[settings]"),
        ("no settings.json", lambda: (root / "settings.json").unlink(), "settings.json is missing"),
        ("broken settings.json", lambda: put("settings.json", "{"), "settings.json is not valid JSON"),
        ("guard not wired", lambda: put("settings.json", changed(lambda s: s.pop("hooks"))), "[wiring]"),
        ("no min=", lambda: put("checks/models.txt", "old-1 legacy\n"), "no min= field"),
        ("old terminal", lambda: fake_claude("2.1.8"), "terminal claude is 2.1.8"),
        ("old desktop app", lambda: put("projects/p/s.jsonl", json.dumps(entry("2026-01-01T08:00:00.000Z", "2.1.8")) + "\n"),
         "desktop app is 2.1.8"),
        ("no desktop session", lambda: put("projects/p/s.jsonl", ""), "desktop app version unknown"),
        ("test guard fails", lambda: put("hooks/test_local_test_guard.py", "raise SystemExit('broken')"), "[testguard]"),
    ):
        healthy()
        edit()
        expect_run(f"local, {name}", "--local", needle)
    healthy()
    os.environ["CLAUDE_CODE_EFFORT_LEVEL"] = "low"
    expect_run("local, effort in the environment", "--local", "set in the environment")
    del os.environ["CLAUDE_CODE_EFFORT_LEVEL"]
    if os.name == "posix":
        fake_claude("2.1.9", "echo 2.1.9; exit 1")
        expect_run("local, claude fails", "--local", "terminal claude version unknown")
        fake_claude("2.1.9", "/bin/sleep 3; echo 2.1.9")
        run.LOCAL_TIMEOUT = 0.3
        expect_run("local, claude hangs", "--local", "terminal claude version unknown")

    # check_agents and check_guard_wiring read through git: answer from the folder instead.
    run.git = lambda *args: "agents/A.md\0"
    run.git_bytes = lambda _, spec: (root / spec[1:]).read_bytes()
    for staged in (False, True):
        for name, check, path, good, bad, needle in (
            ("agents", run.check_agents, "agents/A.md", agent(), agent("old-1"), "legacy model"),
            ("wiring", run.check_guard_wiring, "settings.portable.json", PORTABLE, changed(lambda s: s.pop("hooks")), "found 0"),
        ):
            for text, want in ((good, None), (bad, needle)):
                put(path, text)
                run.FAILS.clear()
                check(staged)
                expect(f"{name}, staged={staged}", list(run.FAILS), want)

CHECKS = ("identity", "scan", "agents", "toc", "allowlist", "guard", "guard_wiring", "selftest")
run.load_deny = lambda: []
for check in CHECKS:
    setattr(run, f"check_{check}", lambda *_, check=check: run.fail("stub", check))
for mode in ("--all", "--staged"):
    missing = set(CHECKS) - {problem.split()[-1] for problem in outcome(mode)[1]}
    expect(f"main {mode} runs every check", sorted(missing), None)

if BAD:
    print("test_run.py: FAILED", *BAD, sep="\n  ")
    sys.exit(1)
print("test_run.py: all cases pass")
