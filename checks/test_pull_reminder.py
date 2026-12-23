#!/usr/bin/env python3
"""Tests for hooks/pull-reminder.py: a made-up server, a checkout of it with the hook inside, and a second computer that pushes."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOOK = Path(os.environ.get("REMINDER_PATH") or Path(__file__).resolve().parent.parent / "hooks" / "pull-reminder.py")
BAD, COUNT = [], 0


def main():
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder).resolve()
        for key in [k for k in os.environ if k.startswith("GIT_") or k == "CLAUDE_CODE_ENTRYPOINT"]:
            del os.environ[key]
        (tmp / "no-config").touch()
        os.environ.update(GIT_CONFIG_GLOBAL=str(tmp / "no-config"), GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="Me", GIT_COMMITTER_NAME="Me",
                          GIT_AUTHOR_EMAIL="1+me@users.noreply.github.com", GIT_COMMITTER_EMAIL="1+me@users.noreply.github.com")
        server, here, other = tmp / "server.git", tmp / "home" / "claude folder", tmp / "other"

        def git(where, *args):
            r = subprocess.run(["git", "-C", str(where), *args], capture_output=True)
            if r.returncode != 0:
                raise SystemExit(f"test_pull_reminder.py: git {' '.join(args)}: {r.stderr.decode('utf-8', 'replace')}")
            return r.stdout.decode("utf-8", "replace").strip()

        def push(n=1):
            for _ in range(n):
                git(other, "commit", "-q", "--allow-empty", "-m", "x")
            git(other, "push", "-q", "origin", "HEAD:main")

        def age(days):
            """The last fetch that worked was so many days ago; None: there was none."""
            if days is None:
                stamp.unlink()
            else:
                stamp.touch()
                os.utime(stamp, (time.time() - days * 86400,) * 2)

        def says(name, *needles, env=None, where=here):
            """The hook must print one line for Claude with all these texts, or nothing at all when there are none."""
            global COUNT
            COUNT += 1
            r = subprocess.run([sys.executable, str(where / "hooks" / "pull-reminder.py")], input=b"{}", capture_output=True, env={**os.environ, **(env or {})}, cwd=tmp)
            out, err = r.stdout.decode("utf-8"), r.stderr.decode("utf-8", "replace")
            try:
                special = json.loads(out)["hookSpecificOutput"] if out else {}
                text = special.get("additionalContext", "")
                good = r.returncode == 0 and not err and bool(out) == bool(needles) and all(n in text for n in needles)
                if out:
                    good = good and special["hookEventName"] == "SessionStart" and out.count("\n") == 1 and "Tell the user" in text
            except (ValueError, KeyError):
                good = False
            if not good:
                BAD.append(f"{name}: expected {needles or 'nothing'}, got {r.returncode} {out!r} {err!r}")
            return text if good else ""

        def printed(text, end):
            """Run the command from the hook's text that ends so, as a user would paste it. 0 if it works in every shell of this system."""
            for command in re.findall(r"`([^`]+)`", text):
                if command.endswith(end):
                    shells = [command, ["powershell", "-NoProfile", "-Command", command]] if os.name == "nt" else [command]
                    return max(subprocess.run(c, shell=isinstance(c, str), capture_output=True, cwd=tmp).returncode for c in shells)
            return f"no command {end}"

        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(server)], check=True)
        subprocess.run(["git", "clone", "-q", str(server), str(other)], check=True, capture_output=True)
        git(other, "checkout", "-q", "-b", "main")
        push()
        subprocess.run(["git", "clone", "-q", str(server), str(here)], check=True, capture_output=True)
        (here / "hooks").mkdir()
        shutil.copy(HOOK, here / "hooks" / "pull-reminder.py")
        stamp = here / ".git" / "pull-reminder"

        says("level")
        if not stamp.exists():
            BAD.append("a fetch that worked left no date")
        push(2)
        says("no second fetch within an hour")
        age(0.05)
        head = git(here, "rev-parse", "HEAD")
        text = says("behind", "2 commit(s) behind", str(here), "pull --ff-only", "Do not pull")
        if time.time() - stamp.stat().st_mtime > 60:
            BAD.append("the date of the last fetch did not move")
        says("still behind, without a new fetch", "2 commit(s) behind")
        says("a variable that points git elsewhere", "2 commit(s) behind", env={"GIT_DIR": str(tmp / "gone")})
        says("a program reads the answer", env={"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"})
        says("the desktop app", "2 commit(s) behind", env={"CLAUDE_CODE_ENTRYPOINT": "claude-desktop"})
        if git(here, "rev-parse", "HEAD") != head:
            BAD.append("the hook changed the checkout")
        for end in ('log --stat "HEAD..@{upstream}"', "pull --ff-only"):
            if printed(text, end) != 0:
                BAD.append(f"the printed command does not work: {end}, {printed(text, end)}")
        if git(here, "rev-parse", "HEAD") != git(other, "rev-parse", "HEAD"):
            BAD.append("the printed pull did not bring the commits")
        says("level after a pull")
        git(here, "commit", "-q", "--allow-empty", "-m", "mine")
        says("only ahead")
        age(-1)
        push()
        text = says("commits on both sides, and a date in the future", "1 commit(s) behind", "the 1 commit(s) that only this computer has")
        if "`git -C" in text.split("then decide")[-1]:
            BAD.append("a pull that git refuses is offered")
        git(here, "pull", "-q", "--rebase")

        # No question may reach the user: the server side of a local fetch is a command, and here it writes down what it was started with.
        seen = tmp / "seen"
        git(here, "config", "remote.origin.uploadpack", f"env > '{seen.as_posix()}'; git-upload-pack")
        age(1)
        says("level again")
        env = dict(line.split("=", 1) for line in seen.read_text(encoding="utf-8", errors="replace").splitlines() if "=" in line)
        for key, value in (("GIT_TERMINAL_PROMPT", "0"), ("GCM_INTERACTIVE", "never"), ("GIT_ASKPASS", "false"), ("SSH_ASKPASS", "false"), ("SSH_ASKPASS_REQUIRE", "force")):
            if env.get(key) != value:
                BAD.append(f"{key} is {env.get(key)!r} during the fetch")

        program = here / "hooks" / "pull-reminder.py"
        program.write_text(re.sub(r"(?m)^TIMEOUT = \d+", "TIMEOUT = 1", program.read_text(encoding="utf-8")), encoding="utf-8")
        git(here, "config", "remote.origin.uploadpack", "sleep 3; git-upload-pack")
        age(1)
        says("a server that does not answer")
        if time.time() - stamp.stat().st_mtime < 3600:
            BAD.append("a fetch that hung counts as one that worked")
        if os.name != "nt":
            slow = tmp / "slow" / "git"
            slow.parent.mkdir()
            slow.write_text("#!/bin/sh\nexec sleep 3\n", encoding="utf-8")
            slow.chmod(0o755)
            says("git itself does not answer", "Nobody can tell", "no answer within 1 seconds", env={"PATH": f"{slow.parent}{os.pathsep}{os.environ['PATH']}"})
        shutil.copy(HOOK, program)
        git(here, "config", "--unset", "remote.origin.uploadpack")

        server.rename(tmp / "moved.git")
        age(6.9)
        says("the server is away for a short time")
        age(7.1)
        text = says("the server is away for days", "not worked for 7 days", "fetch` shows the reason")
        if printed(text, "fetch") != 128:
            BAD.append(f"the printed fetch does not show the reason: {printed(text, 'fetch')}")
        age(-400)
        says("the server is away and the date is in the future", "not worked yet")
        age(None)
        says("no fetch ever worked", "not worked yet")
        if stamp.exists():
            BAD.append("a fetch that failed left a date")
        (tmp / "moved.git").rename(server)
        push()
        says("the first fetch", "1 commit(s) behind")
        server.rename(tmp / "moved.git")
        age(30)
        says("behind and the server away", "1 commit(s) behind")

        git(here, "checkout", "-q", "--detach")
        text = says("no branch", "Nobody can tell", "does not point to a branch", "switch main")
        if printed(text, "switch main") != 0:
            BAD.append("the printed switch does not work")
        git(here, "branch", "--unset-upstream")
        text = says("no upstream", "Nobody can tell", "no upstream configured", "--set-upstream-to=origin/main")
        if printed(text, "--set-upstream-to=origin/main") != 0:
            BAD.append("the printed --set-upstream-to does not work")
        says("the upstream is back", "1 commit(s) behind")
        text = says("git refuses the folder", "Nobody can tell", "dubious ownership", env={"GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"})
        if "Usual fix" in text:
            BAD.append("a fix that does not help is offered")
        config = here / ".git" / "config"
        old = config.read_text(encoding="utf-8")
        config.write_text(old + "\n[broken\n", encoding="utf-8")
        says("a damaged configuration of git", "Nobody can tell", "bad config")
        config.write_text(old, encoding="utf-8")
        says("no git", "failed (", env={"PATH": str(tmp / "empty")})
        git(here, "remote", "remove", "origin")
        says("no remote")
        plain = tmp / "plain"
        (plain / "hooks").mkdir(parents=True)
        shutil.copy(HOOK, plain / "hooks" / "pull-reminder.py")
        says("no checkout", where=plain, env={"PATH": str(tmp / "empty")})
    print(f"pull-reminder: {COUNT} cases, {len(BAD)} failed", *BAD, sep="\n  ")
    return 1 if BAD else 0


if __name__ == "__main__":
    sys.exit(main())
