#!/usr/bin/env python3
"""PreToolUse guard: never dump a secrets file or secret env var into the transcript.

WHY: an agent that explores a project runs `cat` on whatever looks relevant, a credentials file included, and the
values then sit in the session transcript and in everything built from it. A rule in the instructions ("never
print secrets") is only a request to the model. This hook is not.

Portable: Python 3 standard library only; paths with / or \\ both match, so it works on macOS, Linux and
Windows (Git Bash or PowerShell). Wire it for the tools Bash|Read|Grep|PowerShell. Harness:
checks/test_secret_guard.py.

Denied:
  * Read of credentials.json, settings.local.json, .env / .env.* (not .example/.dist/.sample/.template), .envrc
  * Grep with output_mode "content" on such a file (the default, file names only, is allowed)
  * Bash/PowerShell that dumps such a file: cat/head/tail/less/more/bat/nl/tac/strings/xxd/od/hexdump/sed
    (except sed -i)/awk/cut/sort/paste/base64/Get-Content/gc/type/Select-String, grep/rg without -q/-c/-l,
    jq with the identity filter, a secret key or a filter that returns whole objects — UNLESS the whole
    segment is a plain assignment `VAR=$(...)` (the approved pattern: `T=$(jq -r .services.example.token FILE)`)
  * env / printenv / set / export -p / declare -p on their own or at the start of a pipeline,
    `printenv <SECRET-ish name>`, `echo $<SECRET-ish name>`, PowerShell `Get-ChildItem env:` / `$env:<SECRET>`
It is a guard against the common accident, not a sandbox: a python one-liner can still print a file, and a
variable assigned from a secret can still be echoed under an innocent name, including a whole object
(`X=$(jq .services FILE)` is exempt like a single value, because the guard cannot tell a leaf from a branch).
Bypass for one command (deliberate, e.g. masked inspection): prefix the command with `SECRET_GUARD_OFF=1 `.
Wired with `onFailure: "block"` (settings.portable.json): a crash, a timeout, a missing interpreter or an
unparsable payload (exit 1) blocks the call instead of letting it through unchecked. The flip side: a guard
that crashes on every call blocks every Bash/Read/Grep call, so edit it through a copy (see README) and,
if it is already broken, start Claude Code once with --settings '{"disableAllHooks": true}' to repair it.
"""
import json
import re
import sys

SECRET_FILE = (r"(?:credentials\.json|settings\.local\.json|"
               r"(?<![\w.-])\.env(?:rc|\.(?!example\b|dist\b|sample\b|template\b)[\w-]+)?(?![\w.-]))")
DUMPERS = (r"(?i)(?<![\w-])(?:cat|head|tail|less|more|bat|nl|tac|strings|xxd|od|hexdump|awk|cut|sort|paste|base64"
           r"|get-content|gc|type|select-string|sls)(?![\w-])")
SECRET_WORD = r"(?:pat|token|password|passwd|secret|api[_-]?key|cookie|bearer|private[_-]?token)"
# A secret-ish variable name: the secret word must be a whole "_"-separated part, so PATH or PSModulePath are not.
SECRET_NAME = r"(?:[A-Za-z0-9]*_)*(?:TOKEN|PAT|SECRET|PASSWORD|PASSWD|PASS|API_KEY|APIKEY|COOKIE|CREDENTIALS?)(?:_[A-Za-z0-9]*)*(?![A-Za-z0-9])"
SECRET_VAR = r"(?i)\$\{?" + SECRET_NAME + r"\}?"
SECRET_ENV = r"(?i)\$env:" + SECRET_NAME
ENV_DUMP = (r"(?i)^\s*(?:command\s+|/usr/bin/)?(?:env(?:\s+-0)?|printenv|set|export\s+-p|declare\s+-x?p?|get-childitem\s+env:|gci\s+env:|dir\s+env:|ls\s+env:)\s*(?:\||$)"
            r"|\[(?:system\.)?environment\]::getenvironmentvariables\b")
ASSIGNMENT = r"^\s*(?:export\s+|local\s+|\$)?[A-Za-z_]\w*\s*=\s*\$\(\s*jq\s+(?:-\w+\s+)*['\"]?\.[A-Za-z_][\w.]*['\"]?\s+\S+\s*\)\s*;?\s*$"


def strip_heredocs(cmd: str) -> str:
    # A heredoc body is data written somewhere, not a command (a note may mention
    # "cat … credentials.json"). Only the body goes; the rest of the opener line stays.
    return re.sub(r"(<<-?\s*(['\"])(\w+)\2)([^\n]*)\n.*?\n\s*\3\s*(?=\n|$)", r"<<HEREDOC\4", cmd, flags=re.S)


def segment_reason(s: str):
    if re.match(ASSIGNMENT, s) and re.search(SECRET_FILE, s):
        return None  # VAR=$(read one value) — the approved pattern
    if not re.search(SECRET_FILE, s):
        if re.search(ENV_DUMP, s):
            return "prints the whole environment, which holds tokens and other secrets"
        if re.match(r"(?i)\s*\$env:" + SECRET_NAME + r"\s*(?:\||$)", s):
            return "prints a secret environment variable"
        if re.match(r"\s*printenv\s+\S*", s) and re.search(SECRET_VAR, "$" + s.split()[1] if len(s.split()) > 1 else ""):
            return "prints a secret environment variable"
        if re.match(r"\s*(?:echo|printf|write-output|write-host)\b", s, re.I) and (
                re.search(SECRET_VAR, s) or re.search(SECRET_ENV, s)):
            return "echoes a secret environment variable"
        return None
    if re.search(DUMPERS, s) or re.search(r"\bgit\s+show\s+\S*:\S*", s) or re.search(r"\bdd\s+if=", s):
        return "dumps a secrets file to stdout"
    if re.search(r"\bsed\b", s) and not re.search(r"\bsed\s+(?:-[a-zA-Z]*i|--in-place)", s):
        return "prints a secrets file with sed"
    if re.search(r"\b(?:grep|rg|egrep|fgrep)\b", s) and not re.search(r"\s-[a-zA-Z]*[qcl]", s):
        return "greps a secrets file and would print matching lines"
    if re.search(r"\bjq\b", s):
        if (re.search(r"""\bjq\s+(?:-\w+\s+)*['"]?\.(?:\[\])?['"]?(?:\s|$)""", s)
                or re.search(r"(?i)\b" + SECRET_WORD + r"\b", s)
                or not re.search(r"\bjq\s+(?:-\w+\s+)*['\"]?\[?\s*(?:keys|paths|length|type)", s)):
            return "prints a secrets file or a secret key with jq"
    return None


def command_reason(cmd: str):
    if re.match(r"\s*SECRET_GUARD_OFF=1\s", cmd):
        return None
    for seg in re.split(r"(?:&&|\|\||;|\n)", strip_heredocs(cmd)):
        reason = segment_reason(seg.strip())
        if reason:
            return reason
    return None


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        data = json.load(sys.stdin)
    except Exception as e:
        print(f"secret-file-guard: could not parse the hook payload ({type(e).__name__}); this call was NOT checked",
              file=sys.stderr)
        sys.exit(1)
    tool = data.get("tool_name")
    inp = data.get("tool_input") or {}
    reason = None
    if tool == "Read":
        if re.search("(?i)" + SECRET_FILE + r"$", inp.get("file_path") or ""):
            reason = "reads a secrets file into the transcript"
    elif tool == "Grep":
        target = (inp.get("path") or "") + " " + (inp.get("glob") or "")
        if re.search("(?i)" + SECRET_FILE, target) and inp.get("output_mode") == "content":
            reason = "greps a secrets file and would print matching lines"
    elif tool in ("Bash", "PowerShell"):
        reason = command_reason(inp.get("command") or "")
    if reason:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": (
                "secret-file-guard: this command " + reason + ". Read the one value you need into a "
                "variable inside the same command, e.g. T=$(jq -r .services.example.token FILE), and never "
                "print it; to inspect structure, print keys only (jq '[paths(scalars)|map(tostring)|join(\".\")]' FILE) or mask "
                "values by key name. Deliberate masked inspection: prefix SECRET_GUARD_OFF=1."),
        }}))


main()
