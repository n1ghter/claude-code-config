#!/usr/bin/env python3
"""SessionStart hook: tell Claude, and through Claude the user, that this folder is behind its repository on GitHub.

WHY: the same ~/.claude is a checkout on several computers. What is pushed on one of them reaches the others only with a pull, and nothing
shows that one is due: an old guard, or an agent pinned to an old model, looks like a current one.

What it does: `git fetch`, unless one worked within the last hour, then it counts the commits that the upstream branch has and this folder
lacks. It never pulls: a pull changes the rules and the hooks of every session that runs on this computer, so that stays the user's decision.
It speaks up when the folder is behind, when it could not reach the server for DAYS days, and when git cannot compare at all. Otherwise
silence would look like "up to date".

Wired with "async": true, so a slow network never delays a session. Claude Code gives the text of such a hook to Claude at its next turn and
does not show it to the user; that is why the text asks Claude to pass it on. It does not show a crash either, so a crash is told that way too.
In `claude -p` and the Agent SDK it does nothing: there the next answer goes to a program.

A folder that is no git checkout, or one without a remote, is left alone: there is nothing to compare it with.
Portable: git, and Python 3.9 or later with the standard library only. Tests: checks/test_pull_reminder.py.
"""
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOUR, DAY, DAYS = 3600, 86400, 7
TIMEOUT = 20  # seconds for one git command
# Nobody can answer a question here, and on Windows the credential manager would open a window.
NO_QUESTIONS = {"GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_ASKPASS": "false", "SSH_ASKPASS": "false", "SSH_ASKPASS_REQUIRE": "force"}
TELL = "Tell the user in one line at the start of your next answer. "
GIT = f'git -C "{ROOT.as_posix()}"'  # for the commands in the texts: works in bash, PowerShell and cmd


def git(*args):
    """(exit code, output), or the reason in place of the output if git refused. A command that hangs counts as failed."""
    env = {k: v for k, v in os.environ.items() if k != "GIT_DIR"}  # it would point git to another repository
    try:
        r = subprocess.run(["git", "-C", str(ROOT), *args], env={**env, **NO_QUESTIONS}, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return 1, f"no answer within {TIMEOUT} seconds"
    if r.returncode == 0:
        return 0, r.stdout.decode("utf-8", "replace").strip()
    lines = r.stderr.decode("utf-8", "replace").strip().splitlines() or ["nothing"]
    return r.returncode, next((x for x in lines if x.startswith("fatal")), lines[0])


def news():
    """What Claude should know, or None."""
    if os.environ.get("CLAUDE_CODE_ENTRYPOINT", "").startswith("sdk") or not (ROOT / ".git").exists():
        return None
    unknown = f"Nobody can tell whether {ROOT} is up to date. Git says: "
    code, remotes = git("remote")
    if code != 0:
        return f"{unknown}{remotes}. {TELL}"
    if not remotes:
        return None
    stamp = Path(git("rev-parse", "--absolute-git-dir")[1]) / "pull-reminder"  # its date is the last fetch that worked
    last = stamp.stat().st_mtime if stamp.exists() else 0
    now = time.time()  # after the date of the stamp: another session may set it at this moment
    if last > now + 60:  # the clock was wrong then
        last = 0
    if now - last >= HOUR and git("fetch", "--quiet")[0] == 0:
        stamp.touch()
        last = now
    code, counts = git("rev-list", "--left-right", "--count", "HEAD...@{upstream}")
    if code != 0:
        return f"{unknown}{counts}. {TELL}Usual fix: `{GIT} switch main`, or for a branch without an upstream branch `{GIT} branch --set-upstream-to=origin/main`."
    own, behind = counts.split()
    if behind != "0":
        how = f"then run `{GIT} pull --ff-only`." if own == "0" else (
            f"then decide with the user what happens to the {own} commit(s) that only this computer has: `git pull --ff-only` refuses because of them.")
        return (f"The shared Claude Code configuration in {ROOT} is {behind} commit(s) behind its repository. {TELL}"
                "Do not pull on your own: a pull changes the rules and hooks of every session that runs on this computer. If the user wants it: "
                f"read `{GIT} log --stat \"HEAD..@{{upstream}}\"` first (a change of checks/models.txt means: update Claude Code before the pull), {how}")
    if now - last >= DAYS * DAY:
        since = f"for {int((now - last) / DAY)} days" if last else "yet"
        return f"`git fetch` in {ROOT} has not worked {since}, so nobody can tell whether it is up to date. {TELL}`{GIT} fetch` shows the reason."
    return None


def main():
    try:
        text = news()
    except Exception as e:
        text = f"hooks/pull-reminder.py failed ({type(e).__name__}: {e}), so nothing tells whether {ROOT} is up to date. {TELL}"
    if text:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": text.strip()}}))


if __name__ == "__main__":
    main()
