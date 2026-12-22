#!/usr/bin/env python3
"""Harness for hooks/secret-file-guard.py: feeds it real PreToolUse payloads and asserts on the decision.

Each case pins a behaviour a broken guard would get wrong: an empty or crashing guard denies nothing, so every
"deny" case fails against it; an over-eager guard trips the "allow" cases. GUARD_PATH overrides the guard file
(checks/run.py points it at the staged version).
"""
import json
import os
import subprocess
import sys
from pathlib import Path

GUARD = Path(os.environ.get("GUARD_PATH") or Path(__file__).resolve().parent.parent / "hooks" / "secret-file-guard.py")

CASES = [
    # (expect, tool, input)
    ("deny", "Read", {"file_path": "/x/project/config/credentials.json"}),
    ("deny", "Read", {"file_path": "C:\\Users\\me\\project\\.env"}),  # scan:ignore
    ("deny", "Read", {"file_path": "/x/.claude/settings.local.json"}),
    ("deny", "Read", {"file_path": "/x/project/.envrc"}),
    ("allow", "Read", {"file_path": "/x/project/.env.example"}),
    ("allow", "Read", {"file_path": "/x/project/README.md"}),
    ("deny", "Grep", {"pattern": "token", "path": "/x/.env", "output_mode": "content"}),
    ("allow", "Grep", {"pattern": "token", "path": "/x/.env"}),
    ("deny", "Bash", {"command": "cat .env | head -5"}),
    ("deny", "Bash", {"command": "jq . credentials.json"}),
    ("deny", "Bash", {"command": "jq '.services' credentials.json"}),
    ("deny", "Bash", {"command": "jq -r '.[]' credentials.json"}),
    ("deny", "Bash", {"command": "echo \"$(cat credentials.json)\""}),
    ("deny", "Bash", {"command": "sed -n p .env"}),
    ("deny", "Bash", {"command": "awk 1 settings.local.json"}),
    ("deny", "Bash", {"command": "base64 credentials.json"}),
    ("deny", "Bash", {"command": "grep token settings.local.json"}),
    ("deny", "Bash", {"command": "env"}),
    ("deny", "Bash", {"command": "env | sort"}),
    ("deny", "Bash", {"command": "printenv | head -50"}),
    ("deny", "Bash", {"command": "echo $GITHUB_TOKEN"}),
    ("deny", "Bash", {"command": "cat <<EOF && cat credentials.json\nx\nEOF"}),
    ("deny", "PowerShell", {"command": "Get-Content .env"}),
    ("deny", "PowerShell", {"command": "Get-ChildItem env:"}),
    ("allow", "Bash", {"command": "T=$(jq -r .services.example.token credentials.json) && curl -H \"x: $T\" https://example.invalid"}),
    ("allow", "Bash", {"command": "jq '[paths(scalars)|map(tostring)|join(\".\")]' credentials.json"}),
    ("allow", "Bash", {"command": "jq 'keys' credentials.json"}),
    ("allow", "Bash", {"command": "sed -i 's/a/b/' .env"}),
    ("allow", "Bash", {"command": "grep -q token settings.local.json"}),
    ("allow", "Bash", {"command": "env FOO=1 python3 app.py"}),
    ("allow", "Bash", {"command": "git status && ls -la"}),
    ("allow", "Bash", {"command": "SECRET_GUARD_OFF=1 jq '.a' credentials.json"}),
    ("allow", "Bash", {"command": "cat > notes.md <<'EOF'\nnever run cat credentials.json\nEOF"}),
    ("allow", "PowerShell", {"command": "Get-Content README.md"}),
    ("allow", "Bash", {"command": "echo $PATH"}),
    ("allow", "Bash", {"command": "export PATH=\"$HOME/bin:$PATH\" && echo $PATH | tr : '\\n'"}),
    ("allow", "Bash", {"command": "printenv PATH"}),
    ("deny", "Bash", {"command": "T=$(cat credentials.json); echo $T"}),
    ("deny", "Bash", {"command": "cat <<EOF\n$(cat .env)\nEOF"}),
    ("deny", "Bash", {"command": "echo $jira_token"}),
    ("deny", "Bash", {"command": "git show main:.env"}),
    ("deny", "Grep", {"pattern": "x", "glob": "**/credentials.json", "output_mode": "content"}),
    ("deny", "PowerShell", {"command": "$env:GITHUB_TOKEN"}),
    ("deny", "PowerShell", {"command": "[Environment]::GetEnvironmentVariables()"}),
    ("deny", "Read", {"file_path": "/a/.ENV"}),
    ("allow", "PowerShell", {"command": "$env:Path"}),
    ("allow", "PowerShell", {"command": "Write-Output $env:PSModulePath"}),
    ("deny", "PowerShell", {"command": "Write-Output $env:GITHUB_TOKEN"}),
]


def decide(tool, inp):
    r = subprocess.run([sys.executable, str(GUARD)], input=json.dumps({"tool_name": tool, "tool_input": inp}).encode(),
                       capture_output=True)
    out = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0:
        return f"error (exit {r.returncode}): {r.stderr.decode('utf-8', 'replace').strip()[:160]}"
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out.strip() else "allow"


def main():
    bad = [f"{exp:5} expected, got {got}: {tool} {json.dumps(inp)[:90]}"
           for exp, tool, inp in CASES if (got := decide(tool, inp)) != exp]
    r = subprocess.run([sys.executable, str(GUARD)], input=b"\xff\xfe not json", capture_output=True)
    if r.returncode == 0:
        bad.append("an unparsable payload passed silently (exit 0); it must be a loud hook error")
    if bad:
        print("secret-file-guard harness failed:", *bad, sep="\n  ")
        return 1
    print(f"secret-file-guard harness: {len(CASES) + 1} cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
