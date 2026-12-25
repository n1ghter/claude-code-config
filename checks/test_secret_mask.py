#!/usr/bin/env python3
"""Tests for hooks/secret-mask.py, in a home folder made for the test. Every value is invented and put together at run time, so that no
scanner takes this file for a leak. Most cases call the hook as a module, because a new Python for each takes long on Windows; whole_program
runs it as Claude Code does. MASK_PATH=<copy> tests another copy; secret-file-guard.py must lie next to it."""
import base64
import fnmatch
import html
import importlib.util
import json
import os
import random
import re
import shlex
import subprocess
import sys
import tempfile
import time
import traceback
from pathlib import Path
from urllib.parse import quote, quote_plus

HOOK = Path(os.environ.get("MASK_PATH") or Path(__file__).resolve().parent.parent / "hooks" / "secret-mask.py")
FAILS, COUNT = [], 0


def value(n):
    """The invented secret number n: 24 characters, letters and digits."""
    return f"v{n:02d}Zq" + "x7Kp" * 4 + f"e{n:02d}"


def check(name, ok, detail=""):
    global COUNT
    COUNT += 1
    if not ok:
        FAILS.append(f"{name}: {detail}"[:400])


class Home:
    def __init__(self, folder):
        self.home = Path(folder) / "home"
        self.work = self.home / "code" / "app"
        self.work.mkdir(parents=True)
        self.env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG")}
        self.env.update(HOME=str(self.home), USERPROFILE=str(self.home))
        os.environ.clear()
        os.environ.update(self.env)
        spec = importlib.util.spec_from_file_location("secret_mask", HOOK)
        self.hook = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.hook)
        guard = self.hook.load_guard()
        self.hook.load_guard = lambda: guard

    def put(self, path, text):
        path = self.home / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def program(self, data):
        """(exit code, output, errors) of the hook as a program."""
        r = subprocess.run([sys.executable, str(HOOK)], input=data, capture_output=True, env=self.env, cwd=self.home, timeout=60)
        return r.returncode, r.stdout.decode("utf-8"), r.stderr.decode("utf-8", "replace")

    def answer(self, payload, **env):
        """What the hook prints for this payload, as an object, or None when it prints nothing."""
        os.environ.update(env)
        try:
            return json.loads(json.dumps(self.hook.answer(json.loads(json.dumps({"cwd": str(self.work), **payload})))))
        finally:
            for name in env:
                del os.environ[name]

    def after(self, out, tool="Bash", call=None, event="PostToolUse", **env):
        key = "error" if event == "PostToolUseFailure" else "tool_response"
        return self.answer({"hook_event_name": event, "tool_name": tool, "tool_input": call or {"command": "x"}, key: out}, **env)

    def shown(self, text, **kw):
        """What Claude sees of a text that Bash printed."""
        answer = self.after({"stdout": text, "stderr": "", "interrupted": False, "isImage": False}, **kw)
        return answer["hookSpecificOutput"]["updatedToolOutput"]["stdout"] if answer else text


def sources(h):
    """Every place whose secrets the hook must know, every format, and the name it must show."""
    check("nothing known, no list of files", h.shown("x") == "x")
    v = iter(range(1, 90))
    places = []

    def source(path, text, name):
        secret = value(next(v))
        h.put(path, (h.home / path).read_text(encoding="utf-8") + text.replace("VALUE", secret) if (h.home / path).exists() else text.replace("VALUE", secret))
        places.append((path, secret, name))

    source(".npmrc", "registry=https://npm.example.com:8080/\n//npm.example.com:8080/:_authToken=VALUE\n", "_authToken")
    source(".npmrc", "_auth=VALUE\n", "_auth")
    source(".netrc", "machine git.example.com login me password VALUE\n", "password")
    source(".pgpass", "db.example.com:5432:app:me:VALUE\n", "password")
    source(".zshrc", "alias l=ls\nexport MY_API_TOKEN='VALUE'  # for the api\n", "MY_API_TOKEN")
    source(".zshrc", "alias q='curl -H \"X-Api-Key: VALUE\" https://a.example.com'\n", "X-Api-Key")
    source(".git-credentials", "https://me:VALUE@git.example.com\n", None)  # scan:ignore
    source(".vault-token", "VALUE\n", "token")
    source(".docker/config.json", '{"auths": {"r.example.com": {"auth": "VALUE"}}, "credsStore": "osxkeychain"}', "auth")
    source(".config/gh/hosts.yml", "github.com:\n    user: me\n    oauth_token: VALUE\n", "oauth_token")
    source(".config/glab-cli/config.yml", "hosts:\n    git.example.com:\n        token: !!null VALUE\n", "token")
    source("Library/Application Support/glab-cli/config.yml", "hosts:\n    git.example.com:\n        token: VALUE\n", "token")
    source("AppData/Roaming/glab-cli/config.yml", "hosts:\n    git.example.com:\n        token: VALUE\n", "token")
    source("AppData/Roaming/GitHub CLI/hosts.yml", "github.com:\r\n    oauth_token: VALUE\r\n", "oauth_token")
    source(".aws/credentials", "[default]\naws_access_key_id = me\naws_secret_access_key = VALUE\n", "aws_secret_access_key")
    source(".aws/sso/cache/a1.json", '{"accessToken": "VALUE", "expiresAt": "2026-12-23T01:02:03Z"}', "accessToken")
    source(".kube/config", "users:\n- name: a\n  user:\n    token: VALUE\n", "token")
    source(".kube/config", "    client-key-data: VALUE\n", "client-key-data")
    source(".m2/settings.xml", "<settings><servers><server>\n<id>nexus</id>\n<password>VALUE</password>\n</server></servers></settings>\n", "password")
    source(".gradle/gradle.properties", "org.gradle.daemon=true\nnexusPassword=VALUE\n", "nexusPassword")
    source(".cargo/credentials", '[registry]\ntoken = "VALUE"\n', "token")
    source(".gem/credentials", "---\n:rubygems_api_key: VALUE\n", "rubygems_api_key")
    source(".cache/huggingface/token", "VALUE", "token")
    source(".config/rclone/rclone.conf", "[d]\ntype = drive\npass = VALUE\n", "pass")
    source(".config/rclone/rclone.conf", 'token = {"access_token":"VALUE","expiry":"2026-12-23T01:02:03Z"}\n', "access_token")
    source(".claude/settings.json", '{"env": {"SOME_API_KEY": "VALUE"}}', "SOME_API_KEY")
    source(".claude.json", '{"mcpServers": {"a": {"env": {"JIRA_TOKEN": "VALUE", "JIRA_URL": "https://jira.example.com"}}}}', "JIRA_TOKEN")
    source("Library/Application Support/Claude/claude_desktop_config.json", '{"mcpServers": {"a": {"args": ["-y", "server", "--token", "VALUE", "--port", "8080"]}}}', "--token")
    source("AppData/Roaming/Claude/claude_desktop_config.json", '{"mcpServers": {"a": {"headers": {"Authorization": "Bearer VALUE"}}}}', "Authorization")
    source("code/.mcp.json", '{"mcpServers": {"a": {"args": ["--header", "Authorization: Bearer VALUE"], "env": {"B_TOKEN": "${B_TOKEN}"}}}}', "Authorization")
    source("code/app/.mcp.json", '{"mcpServers": {"a": {"url": "https://a.example.com/sse?api_key=VALUE&b=1"}}}', "api_key")
    source(".some-tool/auth.json", '{"tokens": {"refresh_token": "VALUE"}, "port": 8080, "on": true, "none": null, ".": "a1b2c3d4e5"}', "refresh_token")
    source(".config/other/credentials.yml", "- name: x\n  clientSecret: \"VALUE\"\n", "clientSecret")
    source(".config/other/credentials.yml", "- {user: me, password: VALUE}\n", "password")
    source(".config/other/credentials.yml", "# password: VALUE\n", "password")
    source("code/app/.env", "# comment\nDB_HOST=db.example.com\nEMPTY_TOKEN=\nDB_PASS=VALUE\n", "DB_PASS")
    source("code/app/.env", "# OLD_TOKEN=VALUE\n", "OLD_TOKEN")
    source("code/app/.env", "JAVA_OPTS=-Xmx1g -Dapp.password=VALUE -Dx=1\n", "password")
    source("code/app/.env", 'CLOUD_CREDENTIALS={"type": "x", "api_key": "VALUE"}\n', "CLOUD_CREDENTIALS.api_key")
    source("code/app/.env", "CONNECTION=Server=db;User Id=me;Password=VALUE;\n", "Password")
    source("code/app/.env", "OPTIONS=--header 'Authorization: Basic VALUE' --retry 3\n", "Authorization")
    source("code/app/.env", "MORE_OPTIONS=--header 'Authorization: token VALUE' --retry 3\n", "Authorization")
    for n, word in enumerate(("Bearer", "Basic", "token", "ApiKey")):
        source("code/app/.env", f"X{n}_AUTHORIZATION={word} VALUE\n", f"X{n}_AUTHORIZATION")
    source("code/app/.env", 'API_TOKENS=["VALUE", "x"]\n', "API_TOKENS")
    source("code/app/.env", 'QUOTED_TOKEN="VALUE" # not "that one"\n', "QUOTED_TOKEN")
    source("code/app/wp-config.php", "<?php\ndefine('DB_PASSWORD', 'VALUE');\n", "DB_PASSWORD")
    source("code/.env.local", "export SMTP_PASSWORD=\"VALUE\"\r\n", "SMTP_PASSWORD")
    source("code/app/.claude/settings.local.json", '{\n  // with a comment\n  "env": {"SENTRY_AUTH_TOKEN": "VALUE"},\n}', "SENTRY_AUTH_TOKEN")
    source("projects/one/deep/credentials.json", '{"services": {"jira": {"url": "https://j.example.com", "password": "VALUE"}}}', "jira.password")
    source("projects/two/app settings.conf", "app.password=VALUE\n", "app.password")
    source("projects/three/config.inc", "<?php return ['db' => ['password' => 'VALUE']];\n", "password")
    source("projects/three/config.inc", '<?php return ["db" => ["password" => "VALUE"]];\n', "password")
    source(".another-tool/credentials.json", '{"api": {"key": "VALUE"}}', "api.key")
    source(".fifth-tool/secrets.yml", "servers:\n- token: VALUE\n", "token")
    source(".sixth-tool/secrets.json", '{"servers": [{"token": "VALUE"}]}', "servers.token")
    source(".seventh-tool/credentials.json", '"https://me:VALUE@x.example.com/"', "credentials.json")  # scan:ignore
    source(".third-tool/secrets.yml", "x:\n  api-key: VALUE\n", "api-key")
    source(".third-tool/secrets.yml", "authenticationToken: VALUE\n", "authenticationToken")
    source(".fourth-tool/secrets.yml", "dbPass: VALUE\n", "dbPass")
    source(".fourth-tool/secrets.yml", "userPwd: VALUE\n", "userPwd")
    for n, (text, name) in enumerate((
        ('{"credentials":{"github":"VALUE",}}', "credentials.github"), ('{\n  // it\'s a comment, /* and more\n  "env":{"API_TOKEN":"VALUE"} /* } */\n}', "env.API_TOKEN"), ('{"a":"b"}\n{"credentials":{"github":"VALUE"}}\n', "credentials.github"),
        ('// { first\n{"url":"https://a.example.com/*","tokens":{"github":"VALUE"},\n}', "tokens.github"), ('[{"tokens":{"github":"VALUE"}},\n]', "tokens.github"), ('{"token":"VALUE", broken', "token"),
        ('{"say":"a\\n//b","tokens":{"github":"VALUE",}}', "tokens.github"), ('{"tokens":{"github":"VALUE"}} /* the end', "tokens.github"),
    )):
        source(f".tool-{n}/secrets.json", text, name)
    for n, (text, name) in enumerate((
        ("credentials:\n  # a comment:\n# another\n\n  github: VALUE\n", "credentials.github"), ("tokens:\n  - VALUE\n", "tokens"), ("tokens:\n- VALUE\n", "tokens"), ("a:\n  tokens:  # some\n    ci:\n      - 'VALUE'\n", "tokens.ci"),
        ("'passwords':\n    - x: a\n      y: VALUE\n", "passwords.y"),
    )):
        source(f".tool-{n}/credentials.yml", text, name)
    source(".tool-6/secrets.toml", "[a]\nx = 1\n[[passwords]]  # some\ngithub = \"VALUE\"\n", "passwords.github")
    source("code/app/.env", "SET_OPTIONS=--set '{\"token\":\"VALUE\"}'\n", "token")
    for pattern in h.hook.LOGIN_FILES:
        check(f"a sample of {pattern}", pattern == ".ssh/*" or any(fnmatch.fnmatch(path, pattern) for path, *_ in places))  # private_keys has one of .ssh
    h.put(".config/dot-claude/secret-files.txt", "# my projects\n\n  ~/projects/*/deep/credentials.json\n" + str(h.home / "projects/two/app settings.conf")
          + "\n$HOME/projects/three/config.inc\n~/gone/x.env\n")
    for path, secret, name in places:
        got = h.shown(f"a {secret} b")
        check(f"known from {path}, {name}", secret not in got, got)
        check(f"the rest stays, {path}, {name}", got.startswith("a ") and got.endswith(" b"), got)
        check(f"name shown for {path}", name is None or f"{name}]" in got, got)
    npm = places[0][1]
    outside = h.answer({"hook_event_name": "PostToolUse", "tool_response": npm, "cwd": str(h.home.parent)})
    check("the home folder counts from any folder", outside["hookSpecificOutput"]["updatedToolOutput"].endswith("_authToken]"), outside)
    everything = "\n".join(s for _, s, _ in places)
    check("all at once", not any(s in h.shown(everything) for _, s, _ in places))
    h.put(".m2/settings.xml", f"<server><password>{value(84)}&amp;x</password></server>\n")
    for text in (f"{value(84)}&amp;x", f"{value(84)}&x"):
        check("a value in XML", h.shown(f"<{text}>") == "<[hidden: password]>", h.shown(text))
    for line in ('- password: "VALUE"', 'export password="VALUE"', 'password="VALUE"  # x', "password='VALUE'"):
        for text in (f"three words {value(84)}", f"with #{value(84)}", f"with a # {value(84)}"):
            h.put(".config/other/secrets.yml", line.replace("VALUE", text) + "\n")
            check(f"a value with spaces in {line}", h.shown(f"<{text}>") == "<[hidden: password]>", h.shown(f"<{text}>"))
    h.put(".config/other/secrets.yml", f"password: 'it''s {value(84)}'\n")
    check("a doubled quote in YAML", h.shown(f"<it's {value(84)}>") == "<[hidden: password]>", h.shown(f"<it's {value(84)}>"))
    line = "NODE_OPTIONS=--max-old-space-size=4096 --auth-token=https://a.example.com/token1"
    h.put(".config/other/secrets.yml", f"{line}\nCONNECTION=Server=db1;Uid=me;Pwd=winter2023\n")
    check("an ordinary line", h.shown(line) == line, h.shown(line))
    check("a short name in a connection", h.shown("Uid=me;Pwd=winter2023") == "Uid=me;Pwd=[hidden: Pwd]", h.shown("Uid=me;Pwd=winter2023"))
    plain = value(84)[::-1]
    h.put(".config/other/secrets.yml", f"tokens:\n  a: x\nregion: {plain}\nlist:\n  - {plain}\n")
    check("a line after the block of a secret name", h.shown(plain) == plain, h.shown(plain))
    h.put(".config/other/secrets.yml", f"[passwords]\na = 1\n[servers]\nid = {plain}\n")
    check("a line after the section of a secret name", h.shown(plain) == plain, h.shown(plain))
    big = json.dumps({"history": "h" * 4_100_000, "mcpServers": {"a": {"env": {"JIRA_TOKEN": value(89)}}}})
    old = (h.home / ".claude.json").read_text(encoding="utf-8")
    h.put(".claude.json", big)
    check("a big .claude.json", h.shown(value(89)) == "[hidden: env.JIRA_TOKEN]", h.shown(value(89)))
    h.put(".claude.json", old)
    return places


def environment(h):
    s = value(90)
    for name in ("GITHUB_TOKEN", "DB_PASS", "MY_API_KEY", "SERVICE_PAT", "ANTHROPIC_CUSTOM_HEADERS", "WIKI_CUSTOM_USER_AGENT"):
        check(f"variable {name}", h.shown(f"= {s}", **{name: s}) == f"= [hidden: {name}]", h.shown(s, **{name: s}))
    for name in ("GREETING", "TOKEN_COUNT", "PRIMARY_KEY", "PWD"):
        check(f"harmless variable {name}", h.shown(s, **{name: s}) == s)
    for name in ("DATABASE_URL", "SERVICE_ADDRESS"):
        check(f"the password in the URL of {name}", h.shown(f"x {s}", **{name: f"postgres://me:{s}@db/x"}) == f"x [hidden: {name}]")
    check("a password written for a URL", h.shown("x a/b+c7d8", SERVICE_ADDRESS="postgres://me:a%2Fb%2Bc7d8@db/x") == "x [hidden: SERVICE_ADDRESS]")  # scan:ignore
    for odd in ("kT@mQ2zLp4x9", "kT/mQ2zLp4x9", "kT#mQ2zLp4x9", "8080a/mQ2zLp4x9"):  # they stand there raw, and most programs take them
        url = f"postgres://me:{odd}@db.example.com/x?a=b@c"
        check(f"a raw sign in the URL, {odd}", h.shown(f"<{odd}> {url}", DATABASE_URL=url) == f"<[hidden: DATABASE_URL]> {url.replace(odd, '[hidden: DATABASE_URL]')}", h.shown(f"<{odd}> {url}", DATABASE_URL=url))
    for url, text in (("https://db1.example.com:8080/a1b2c3d4@x", "8080/a1b2c3d4"), ("docker://node:20.11.1-alpine3.19" + "@sha256:0a1b2c3d", "20.11.1-alpine3.19")):
        check(f"no password in {url[:12]}", h.shown(text, SERVICE_ADDRESS=url) == text, h.shown(text, SERVICE_ADDRESS=url))
    hook = f"https://chat.example.com/api/webhooks/123456789/{s}?wait=true"
    check("the secret in a webhook", h.shown(f"POST {hook}", CHAT_WEBHOOK_URL=hook) == f"POST {hook.replace(s, '[hidden: CHAT_WEBHOOK_URL]')}", h.shown(hook, CHAT_WEBHOOK_URL=hook))
    check("the same in another variable", h.shown(hook, CHAT_PAGE=hook) == hook)
    check("a reference in a webhook", h.shown("${CHAT_TOKEN_2026_PROD}", CHAT_WEBHOOK_URL="https://chat.example.com/${CHAT_TOKEN_2026_PROD}") == "${CHAT_TOKEN_2026_PROD}")
    for word in ("Bearer", "Basic", "token", "ApiKey"):
        check(f"{word} before the value", h.shown(f"<{s}>", X_AUTHORIZATION=f"{word} {s}") == "<[hidden: X_AUTHORIZATION]>", h.shown(s, X_AUTHORIZATION=f"{word} {s}"))
    check("a key in place of the user", h.shown(s, REPORT_DSN=f"https://{s}@report.example.com/12") == "[hidden: REPORT_DSN]", h.shown(s, REPORT_DSN=f"https://{s}@report.example.com/12"))
    for text in (f"--retry 3 --password={s}", f"--retry 3 --password: {s}"):
        check("an option inside a variable", h.shown(s, TOOL_OPTIONS=text) == "[hidden: --password]", h.shown(s, TOOL_OPTIONS=text))
    check("a database without a password", h.shown("db-01.eu-west-1.example.com main_db_2", DATABASE_URL="jdbc:mysql://db-01.eu-west-1.example.com:3306/main_db_2") == "db-01.eu-west-1.example.com main_db_2")


def names(h):
    """The name decides how much the value must look like a secret."""
    long, uuid = value(88), "550e8400-e29b-41d4-a716-446655440000"
    for name, text, hidden in (
        ("DB_PASS", "summer2024", True), ("PASSWORD_PROD", "summer2024", True), ("JWT_SECRET", "dev-secret-1", True), ("pass", "summer2024", True), ("PASSWORD_ALGO", "argon2id", False),
        ("PASSWORD_HASH_ALGO", "argon2id", False), ("PASSWORD_DRIVER", "bcrypt-12", False), ("MAIL_PASSWORD_USER", "mailer-01", False), ("MY_API_KEY", "a1b2c3d4", True),
        ("SSH_KEY", "id_ed25519", False), ("SESSION_COOKIE", "app_session_v2", False), ("SERVICE_API_KEY", "internal-service-key-1", True), ("API_TOKEN_2", "a1b2c3d4", True),
        *((f"PASSWORD_{x}", "some-value-01", False) for x in ("HASHER", "ENCODER", "VALIDATOR", "VALIDATORS", "POLICY", "RULE", "RULES", "BROKER", "PROVIDER", "CLASS")),
        ("TOKEN_ENCODING", "cl100k_base", False), ("JWT_AUDIENCE", "orders-api-v2", False), ("TOKEN_TENANT", "my-company-production-123456", False), ("TOKEN_PROD", long, True),
        ("TOKEN_PROD", uuid, True), ("SECRET_KEY_BASE", "0a1b2c3d" * 8, True), ("TOKEN_PROD", "a1b2c3d4", False), ("TOKEN_NOTE", "renew it, then tell the team!", False), ("API_KEY_OWNER", "Test.User123456", False),
        ("TOKEN_LIMITS", "1000,2000,3000,4000", False), ("TOKEN_DEPLOY_KEY", "a1b2c3d4", True), ("DB_PASS", "x7 Qx2! mPx", True),
        *((name, text, True) for name in ("SMTP_PASSWORD", "API_TOKEN") for text in ("qhzvkwjxpdtrbnmf", "qhzv kwjx pdtr bnmf", "qhzv-kwjx-pdtr-bnmf", "QHZVKWJXPDTRBNMF", "qhzvkwjxpdtr", "JqshNLWbvnkrHC")),  # an app password
        *((name, text, False) for name in ("SMTP_PASSWORD", "API_TOKEN") for text in ("internationalization", "correcthorsebatterystaple", "my-company-production", "UNDER CONSTRUCTION", "MyAppUserName", "Ask The Admins", "abababababababab", "x" * 32)),
        ("tokens", long, True), ("tokens", "internal-service-key-1", False),
    ):
        h.put("code/names/.env", f"{name}={text}\n")
        folder = {"hook_event_name": "PostToolUse", "tool_response": f"x {text} y", "cwd": str(h.home / "code/names")}
        answer = h.answer(folder)
        check(f"{name}={text}", bool(answer) == hidden and (not hidden or answer["hookSpecificOutput"]["updatedToolOutput"] == f"x [hidden: {name}] y"), answer)
    (h.home / "code/names/.env").unlink()
    h.put("code/names/credentials.json", json.dumps({"credentials": {"username": "n1ghter1", "region": "eu-west-1", "github": long}, "passwords": {"admin": "summer2024"}, "by": {long[::-1]: {"secret": "-".join(("winter", "2025"))}}}))
    text = f"--region eu-west-1 by n1ghter1 {long} summer2024 winter-2025"
    got = h.answer({"hook_event_name": "PostToolUse", "tool_response": text, "cwd": str(h.home / "code/names")})["hookSpecificOutput"]["updatedToolOutput"]
    check("names above a value", got == "--region eu-west-1 by n1ghter1 [hidden: credentials.github] [hidden: passwords.admin] [hidden: ....secret]", got)
    odd, text = "k7#Qx2!mPz9w", "--user password summer2024"
    h.put("code/names/credentials.json", json.dumps({"no": {"api_key": odd}, "args": text.split()}))  # no: Norway, not "no API key"
    got = h.answer({"hook_event_name": "PostToolUse", "tool_response": f"{odd} {text}", "cwd": str(h.home / "code/names")})["hookSpecificOutput"]["updatedToolOutput"]
    check("a secret name below a harmless word, and a word in a list", got == f"[hidden: no.api_key] {text}", got)
    (h.home / "code/names/credentials.json").unlink()


def crowded_folder(h):
    s, other = value(94), value(95)
    h.put("crowd/.env", f"DB_PASS={s}\n")
    h.put("crowd/some.env", f"DB_PASS={other}\n")
    crowd = str(h.home / "crowd")
    both = {"hook_event_name": "PostToolUse", "tool_response": f"{s} {other}", "cwd": crowd}
    check("a small folder", h.answer(both)["hookSpecificOutput"]["updatedToolOutput"] == "[hidden: DB_PASS] [hidden: DB_PASS]")
    for n in range(2000):
        (h.home / "crowd" / f"f{n}").touch()
    check("a folder with thousands of files", h.answer(both)["hookSpecificOutput"]["updatedToolOutput"] == f"[hidden: DB_PASS] {other}")
    crowd = (h.home / "crowd").as_posix()
    for command in (f"python3 run.py {crowd}/some.env", f"cd {crowd} && python3 run.py some.env"):
        got = h.answer({**both, "cwd": str(h.home), "tool_input": {"command": command}})["hookSpecificOutput"]["updatedToolOutput"]
        check("a file that the call names among thousands", got == "[hidden: DB_PASS] [hidden: DB_PASS]", (command, got))


def named_in_the_call(h):
    s, other = value(91), value(92)
    h.put("far/prod.env", f"API_SECRET={s}\n")
    h.put("my far/deep/prod.env", f"API_SECRET={s}\n")
    far, spaced = (h.home / "far").as_posix(), (h.home / "my far").as_posix()
    h.put("far/a=b/prod.env", f"API_SECRET={s}\n")
    h.put("code/app/sub/prod.env", f"API_SECRET={s}\n")
    check("not known before", h.shown(s) == s)
    for name, command in (
        ("an option", f"python3 run.py --env={far}/prod.env"), ("cd", f"cd '{far}' && python3 run.py prod.env"), ("pushd", f"pushd {far}; python3 run.py prod.env"),
        ("git -C", f"git -C {far} show :prod.env"), ("$HOME", "python3 run.py --env $HOME/far/prod.env"), ("${HOME} in quotes", 'python3 run.py --env="${HOME}/far/prod.env"'), ("~", "python3 run.py ~/far/prod.env"),
        ("a space in quotes", f"python3 run.py '{spaced}/deep/prod.env'"), ("cd twice", f"cd '{spaced}' && cd deep && python3 run.py prod.env"), ("a glob", "python3 run.py ~/f*/*.env"),
        ("cd after another one in brackets", f"(cd '{spaced}' && ls); cd sub && python3 run.py prod.env"), ("= in the name of a folder", f"python3 run.py {far}/a=b/prod.env"),
        ("a quote without its end", f"python3 run.py {far}/prod.env <<E\nit's\nE"), ("a container", f"docker run -v {far}/prod.env:/app/x image"),
        ("a path as this system writes it", f"python3 run.py --env {h.home / 'far' / 'prod.env'}"), ("$env: of PowerShell", "python3 run.py $env:HOME/far/prod.env"),
        ("${env:} of PowerShell", 'python3 run.py --env "${Env:HOME}/far/prod.env"'), ("~ after =", "python3 run.py --env=~/far/prod.env"), ("cd ~", "cd ~/far && python3 run.py prod.env"),
        *((name, command.replace("FAR", far)) for name, command in (
            ("{a,b}", "run FAR/{prod,stage}.env"), ("a variable", "D=FAR; run $D/prod.env"), ("a loop", "for e in prod stage; do run FAR/$e.env; done"), ("a loop with ${}", "for e in prod; do run FAR/${e}.env; done"), ("cd --", "cd -- FAR && run prod.env"),
            ("cd to a variable", "D=FAR && cd $D && run prod.env"), ("cd in a line of its own", "cd FAR\nrun prod.env"), ("@", "curl -d @FAR/prod.env x"), ("@ and a variable", "curl -d @$HOME/far/prod.env x"), ("Set-Location", "Set-Location FAR; run prod.env"),
            ("Push-Location", "Push-Location 'FAR'; run prod.env"), ("a folder and a name", "run (Join-Path FAR prod.env)"), ("find", "find FAR -name '*.env' | xargs run"), ("--cwd", "yarn --cwd FAR run x"), ("make -C", "make -CFAR run"),
            ("a program in the folder", "FAR/run.sh --all"), ("grep -r", "grep -rn API FAR"), ("file://", "run file://FAR/prod.env"), ("an address with %20", f"run file://{spaced.replace(' ', '%20')}/deep/prod.env"), ("bash -c", "bash -c 'cd FAR && run prod.env'"),
        )),
        *([("a space after a backslash", f"python3 run.py {spaced}/deep/prod.env".replace("my far", "my\\ far"))] if os.name != "nt" else []),
    ):
        check(f"file named in the command, {name}", s not in h.shown(s, call={"command": command}), command)
    check("many folders", s in h.shown(s, call={"command": "cd a; " * 300 + "cat prod.env"}))
    home = os.environ.pop("HOME")
    for name, command in (("$HOME", "python3 run.py $HOME/far/prod.env"), ("${HOME}", 'cd "${HOME}/far"; python3 run.py prod.env')):
        check(f"{name} in PowerShell, which does not put it in the environment", s not in h.shown(s, call={"command": command}), command)
    os.environ["HOME"] = home
    for text in ("~nobody/x", "a~/x", "$HOMES/x", "${\ud800}/x", "$/x"):
        check("no variable and no home folder of this user", h.hook.expand(text) == text, ascii(h.hook.expand(text)))
    for word, want in (("https://example.com/a/.env", ""), ("//example.com/share/.env", ""), ("\\\\server\\share\\.env", ""), ("file:///a/.env", "/a/.env"), ("-C/a/b", "/a/b"), ("..", ".."), ("./*", ""), ("/", ""), ("a/{b,c}/$d.env", "a/*/*.env"), ("a%20b/.env", "a b/.env")):
        check(f"as a path: {word}", h.hook.as_path(word) == want, h.hook.as_path(word))  # Windows would ask the network for a host
    for text, want in ((r"type D:\x\.env", "type D:/x/.env"), (r"type 'C:\my files\b\.env'", "type 'C:/my files/b/.env'"), ("run '/c/x y/.env' --env=/d/.env", "run 'c:/x y/.env' --env=d:/.env"),
                       ("run -v /c/x/.env:/app/.env", "run -v c:/x/.env:/app/.env"), ("run a/b/c ./b/c ../b/c", "run a/b/c ./b/c ../b/c")):
        check(f"a path of Windows, {text}", h.hook.windows_paths(text) == want, h.hook.windows_paths(text))
    check("Read", s not in json.dumps(h.after({"type": "text", "file": {"content": s}}, tool="Read", call={"file_path": f"{far}/prod.env"})["hookSpecificOutput"]["updatedToolOutput"]))
    for tool, call in (("Grep", {"pattern": "x", "path": f"{far}/prod.env"}), ("Grep", {"pattern": "x", "path": far, "glob": "prod.env"}), ("Grep", {"pattern": "x", "path": "../..", "glob": "far/*.env"}), ("mcp__a__read", {"paths": [f"{far}/prod.env"]}),
                       ("mcp__a__read", {"uri": f"file://{far}/prod.env"}), ("mcp__a__run", {"cmd": f"cat {far}/prod.env"}), ("mcp__a__run", {"command": ["cat", f"{far}/prod.env"]}), ("mcp__a__run", {"command": None, "options": {"in": far}})):
        check(f"{tool} {call}", s not in h.shown(s, tool=tool, call=call), h.shown(s, tool=tool, call=call))
    line = 'locales/en/auth.json:1:{"password": "At least 8 characters!"}'
    h.put("code/app/locales/en/auth.json", line.split(":1:")[1])
    check("a translation that the output names", h.shown(line) == line, h.shown(line))
    h.put("code/app/backup/.aws/credentials", f"[default]\naws_secret_access_key = {value(98)}\n")
    line = f"backup/.aws/credentials:2:aws_secret_access_key = {value(98)}"
    check("a login file that the output names", h.shown(line) == line.replace(value(98), "[hidden: default.aws_secret_access_key]"), h.shown(line))
    for text in (f"sub/prod.env:3:API_SECRET={s}", f"../../far/prod.env-1-API_SECRET={s}\n../../far/prod.env:2:x", f"==> {far}/prod.env <==\nAPI_SECRET={s}", f"+++ b/sub/prod.env\n+API_SECRET={s}", f"{h.home / 'far' / 'prod.env'}:3:API_SECRET={s}"):
        check(f"a file named in the output, {text[:12]}", s not in h.shown(text), h.shown(text))
    check("a file named in the middle of a line", s in h.shown(f"see sub/prod.env: {s}"))
    for field in ("content", "old_string", "new_string", "new_source", "edits"):  # looking up every path in a new file would take a second
        check(f"a file named in the text that a call writes, {field}", s in h.shown(s, tool="Write", call={"file_path": f"{h.work}/x.sh", field: f"cat {far}/prod.env"}))
    h.put("far/notes.txt", f"API_SECRET={other}\n")
    check("another file in the command", h.shown(other, call={"command": f"cat {far}/notes.txt"}) == other)
    h.put("far/[id]/.env", f"API_SECRET={other}\n")
    check("brackets in the name of a folder", other not in h.shown(other, call={"command": f"python3 run.py '{far}/[id]/.env'"}))


def shapes(h):
    """The changed output has the shape that came in; only texts change."""
    s = value(80)
    h.put("code/app/.env", f"DB_PASS={s}\n")
    m = "[hidden: DB_PASS]"
    for name, out, want in (
        ("Bash", {"stdout": f"a={s}\nb", "stderr": f"!{s}", "interrupted": False, "isImage": False, "n": 3, "x": None}, {"stdout": f"a={m}\nb", "stderr": f"!{m}", "interrupted": False, "isImage": False, "n": 3, "x": None}),
        ("Read", {"type": "text", "file": {"filePath": "/a", "content": s, "numLines": 1}}, {"type": "text", "file": {"filePath": "/a", "content": m, "numLines": 1}}),
        ("mcp__a__b", [{"type": "text", "text": f"1 {s}"}, {"type": "image", "data": "AAAA"}], [{"type": "text", "text": f"1 {m}"}, {"type": "image", "data": "AAAA"}]),
        ("mcp__a__c", f'{{"k": "{s}"}}', f'{{"k": "{m}"}}'),
        ("Edit", {"originalFile": s, "structuredPatch": [{"lines": [f" {s}", "+x"], "oldStart": 1}]}, {"originalFile": m, "structuredPatch": [{"lines": [f" {m}", "+x"], "oldStart": 1}]}),
    ):
        answer = h.after(out, tool=name)["hookSpecificOutput"]
        check(f"shape of {name}", answer["updatedToolOutput"] == want, answer)
        check(f"event of {name}", answer["hookEventName"] == "PostToolUse" and "DB_PASS: hidden in this output" in answer["additionalContext"] and answer["additionalContext"].count("DB_PASS") == 1, answer)
    keys = h.after({"structuredContent": {s: 1}}, tool="mcp__a__d")["hookSpecificOutput"]["updatedToolOutput"]
    check("a value as the name of a field", keys == {"structuredContent": {m: 1}}, keys)
    h.put("code/app/.env", f"DB_PASS={s}\nOTHER_DB_PASS={value(81)}\nx: 'https://me:{value(82)}@localhost/x?DB_PASS=winter2026'\n")
    keys = h.after({"structuredContent": {s: 1, m: 2, "k": 3}}, tool="mcp__a__d")["hookSpecificOutput"]["updatedToolOutput"]["structuredContent"]
    check("two fields with the same name", list(keys.values()) == [1, 2, 3] and list(keys)[0] == m, keys)
    check("a value in the name of another one", h.shown("winter2026") == "[hidden: DB_PASS]", h.shown("winter2026"))
    h.put("code/app/.env", f"DB_PASS={s}\n")
    for out in ("", "nothing here", None, 5, [], {"stdout": "ok"}, {"stdout": "[hidden: DB_PASS]"}):
        check("nothing to hide, no answer", h.after(out) is None, out)


def written_forms(h):
    secret = 'p"q\\w/é+7Zk=='
    h.put("code/app/.env", f"DB_PASS={value(80)}\n")
    h.put("code/app/secrets.json", json.dumps({"password": secret}, ensure_ascii=False))
    for name, text in (("plain", secret), ("JSON", json.dumps(secret)[1:-1]), ("JSON with letters", json.dumps(secret, ensure_ascii=False)[1:-1]), ("URL", quote(secret, safe="")),
                       ("bytes in Python", repr(secret.encode())[2:-1]), ("ASCII in Python", ascii(secret)[1:-1])):
        check(f"written as {name}", h.shown(f"<{text}>") == "<[hidden: password]>", h.shown(f"<{text}>"))
    secret = "aB3/dE5&gH7<jK9!(x)"
    h.put("code/app/secrets.json", json.dumps({"password": secret}))
    for name, text in (("hand", secret), ("PHP", json.dumps(secret).replace("/", "\\/")[1:-1]), ("Go", json.dumps(secret)[1:-1].replace("&", "\\u0026").replace("<", "\\u003c")),
                       ("encodeURIComponent", "aB3%2FdE5%26gH7%3CjK9!(x)"), ("a URL in small letters", quote(secret, safe="").replace("%2F", "%2f").replace("%3C", "%3c"))):
        check(f"written by {name}", h.shown(f"[{text}]") == "[[hidden: password]]", h.shown(f"[{text}]"))
    (h.home / "code/app/secrets.json").unlink()
    h.put("code/app/.env", 'DB_PASS="ab12\\"' + value(87) + '"\n')
    for name, text in (("as in the file", 'ab12\\"' + value(87)), ("as the program reads it", 'ab12"' + value(87))):
        check(f"an escaped quote, {name}", h.shown(f"<{text}>") == "<[hidden: DB_PASS]>", h.shown(f"<{text}>"))
    h.put("code/app/.env", "define('DB_PASS', 'ab12\\'" + value(87) + "');\n")
    check("an escaped quote in PHP", h.shown(f"<ab12'{value(87)}>") == "<[hidden: DB_PASS]>", h.shown(f"<ab12'{value(87)}>"))
    odd = 'qX"7\\kP2' + value(85)
    h.put("code/app/.env", "")
    h.put("code/app/secrets.json", json.dumps({"password": odd}))
    check("a double quote and a backslash", h.shown(odd) == "[hidden: password]", h.shown(odd))
    check("a double quote and a backslash, written by Python", h.shown(repr(odd)) == "'[hidden: password]'", h.shown(repr(odd)))
    odd = "qX'7\\kP\"2" + value(83)
    before = (h.home / "code/app/.env").read_text(encoding="utf-8")
    h.put("code/app/.env", "")
    h.put("code/app/secrets.json", json.dumps({"password": odd}))
    for name, text in (("hand", odd), ("JSON in JSON", json.dumps(json.dumps(odd))), ("Python", repr(odd)), ("PHP", "'" + odd.replace("\\", "\\\\").replace("'", "\\'") + "'"), ("a shell", shlex.quote(odd)),
                       ("a shell in the other way", "'" + odd.replace("'", "'\\''") + "'")):
        got = h.shown(f"<{text}>")
        check(f"quotes in a value, written by {name}", bool(re.fullmatch(r"""<[\\"']*\[hidden: password\][\\"']*>""", got)), got)
    (h.home / "code/app/secrets.json").unlink()
    h.put("code/app/.env", "DB_PASS='" + value(82) + " kP2\\'\n")
    check("a backslash before the last quote", h.shown(f"<{value(82)} kP2\\>") == "<[hidden: DB_PASS]>", h.shown(f"<{value(82)} kP2\\>"))
    h.put("code/app/.env", before)
    odd = "kT9$mQ2z/Lp+4x&'7"
    h.put("code/app/.env", f'DB_PASS="{odd}"\n')
    for name, text in (
        ("Docker Compose", odd.replace("$", "$$")), ("export -p", odd.replace("$", "\\$")), ("printf %q", re.sub(r"([$&'])", r"\\\1", odd)), ("YAML", odd.replace("'", "''")), ("HTML", odd.replace("&", "&amp;").replace("'", "&#39;")),
        ("HTML with numbers", odd.replace("&", "&#38;").replace("'", "&#x27;")), ("Python for a URL", quote(odd)), ("a form", quote(quote(odd, safe=""), safe="")), (".NET", odd.replace("+", "\\u002B").replace("'", "\\u0027")),
        ("JSON in JSON of .NET", odd.replace("+", "\\\\u002B").replace("'", "\\\\u0027")), ("JavaScript", odd.replace("'", "\\x27")), ("a shell", odd.replace("'", "'\"'\"'")),
    ):
        check(f"written by {name}", h.shown(f"<{text}>") == "<[hidden: DB_PASS]>", (text, h.shown(f"<{text}>")))
    h.put("code/app/.env", "DB_PASS=kT9$$mQ2zLp4x\n")
    check("$$ in the file", h.shown("<kT9$mQ2zLp4x>") == "<[hidden: DB_PASS]>", h.shown("<kT9$mQ2zLp4x>"))
    h.put("code/app/.env", "")
    lines = f"ab {value(81)}\ncd {value(82)}\n\nef gh"
    h.put("code/app/secrets.json", json.dumps({"password": lines}))
    check("every line keeps its number", h.shown(f"1\n{lines}\n6") == "1\n[hidden: password]\n\n\n\n6", h.shown(f"1\n{lines}\n6"))
    odd = "a7 " + "\"#é'$/" * 40 + value(83)  # too many signs for a pattern
    h.put("code/app/secrets.json", json.dumps({"password": odd}))
    for name, text in (("hand", odd), ("JSON", json.dumps(odd)[1:-1]), ("JSON with letters", json.dumps(odd, ensure_ascii=False)[1:-1]), ("URL", quote(odd, safe=""))):
        check(f"a value with many signs, written by {name}", h.shown(f"<{text}>") == "<[hidden: password]>", h.shown(f"<{text}>"))
    (h.home / "code/app/secrets.json").unlink()
    long = value(80) + "AndMore9"
    h.put("code/app/.env", f"DB_PASS={value(80)}\nLONG_TOKEN={long}\n")
    check("a value inside a longer one", h.shown(f"{long} {value(80)}") == "[hidden: LONG_TOKEN] [hidden: DB_PASS]", h.shown(f"{long} {value(80)}"))


def spellings(h):
    """Any value, written by any of these programs, is found by its pattern."""
    chance, missed = random.Random(5), {}
    for _ in range(300):
        secret = "Zq7" + "".join(chance.choice("aB3$\\\"'&%+/ ;<#~\n\t\u00e9\u20ac\U0001F600") for _ in range(12)) + "x9"
        in_json, units = json.dumps(secret)[1:-1], secret.encode("utf-16-be")
        dotnet = "".join(f"\\u{units[i]:02X}{units[i + 1]:02X}" if units[i] or not chr(units[i + 1]).isalnum() else chr(units[i + 1]) for i in range(0, len(units), 2))
        ways = {"nothing": secret, "JSON": in_json, "JSON with letters": json.dumps(secret, ensure_ascii=False)[1:-1], "JSON in JSON": json.dumps(in_json)[1:-1],
                "JSON in JSON in JSON": json.dumps(json.dumps(in_json)[1:-1])[1:-1], "PHP as JSON": in_json.replace("/", "\\/"), ".NET as JSON": dotnet,
                "a URL": quote(secret), "a URL in a URL": quote(quote(secret, safe=""), safe=""), "a form": quote_plus(secret), "HTML": html.escape(secret),
                "HTML with numbers": "".join(c if c.isalnum() and c.isascii() else f"&#{ord(c)};" for c in secret), "Docker Compose": secret.replace("$", "$$"),
                "YAML": secret.replace("'", "''"), "Python": repr(secret)[1:-1], "PHP": secret.replace("\\", "\\\\").replace("'", "\\'"),
                "double quotes in a shell": re.sub(r'([$`"\\])', r"\\\1", secret)}
        if "''" not in secret:  # the only one that spelled() leaves out
            ways["single quotes in a shell"] = secret.replace("'", "'\"'\"'")
        if "\n" not in secret:
            ways["printf %q"] = re.sub(r"([^A-Za-z0-9_./:=@%+,-])", r"\\\1", secret)
        for name, text in ways.items():
            got = h.hook.Mask({secret: "N"}).text(f"<{text}>")
            missed.setdefault(name, []).extend([] if got.replace("\n", "") == "<[hidden: N]>" else [ascii(secret)])
    for name, values in missed.items():
        check(f"300 odd values, written by {name}", not values, values[:3])
    check("19 programs", len(missed) == 19, len(missed))


def ordinary_text(h):
    """A secret that looks like ordinary text is left alone: hiding it would damage harmless output."""
    ordinary = ("postgres", "secret", "MyDatabase", "PostgreSQL", "MyAppUserName", "{{ vault.token1 }}", "Bearer $(cat k1)", "########", "a1b2c3d", "password", "my_database", "localhost:8080", "a1b2c3", "/run/app/token1", "/token12", "~/keys/one1", "./keys/one1", "../k1/one", ".ssh/deploy1",
                "C:\\Use" "rs\\me\\key1", "D:/keys/one1", "certs/app2.p12", *(f"app-server2.{x}" for x in "pem key p12 pfx jks crt cer pub json yml yaml toml".split()), "$OTHER_TOKEN1", "$other_token1", "$HOME/k1/x", "<your-token-1>", "{{token1}}", "${TOKEN1}", "Bearer ${TOKEN1}", "$(cat k1)", "%TOKEN1%",
                "***a1b2c3", "https://example.com/a1", "jdbc:x://db1/a1", "2026-12-23T01:02:03.456Z", "2026-12-23", "1766448000", "192.168.10.20", "changeme", "wJalrXUtnFEMI/K7MDENG/EXAMPLEKEY", "%s%s%s%s1", "%(token1)s", "kqzvxwjfhpb", "EUR,USD,GBP,JPY,CHF")
    for kind in ("TOKEN", "PASSWORD"):
        h.put("code/app/.env", "".join(f"T{n}_{kind}={w}\n" for n, w in enumerate(ordinary)))
        for word in ordinary:
            check(f"ordinary {word}", h.shown(f"x {word} y") == f"x {word} y", h.shown(f"x {word} y"))
    special = ["Tr0ub4dor", "a1b2c3d4", "abcdefgh!", "12345678901234567890123", "AbCdEfGhIjKlMnOpQr", "CorrectHorseBatteryStaple", "correct horse 7 battery", "yCSTxCQn", "mGfDABFk", "7Kp$(x9Zq", "7Kp${x9Zq", "a1{{b7c9", "aB3.dE5.gH7x", "kqzvxwjfhpbg"] + [f"{c}kT9#mQ2!zLp4" for c in "~./$<{%*!#[(@&"]
    special += ["/" + value(86), "$" + value(86), "./" [0] + value(86), "/x7Kq/" + value(86), "abc${"[:3] + value(86), "%s"[0] + value(86)]
    for kind, words in (("TOKEN", special), ("PASSWORD", [*special, "pass-word-77", "app_session_v2"])):
        h.put("code/app/.env", "".join(f"S{n}_{kind}='{w}'\n" for n, w in enumerate(words)))
        for word in words:
            check(f"secret {word}", word not in h.shown(f"x {word} y"), h.shown(f"x {word} y"))
    h.put("code/app/.env", "# Api token: Ask The Admin Team\n# password: one that nobody knows\n; Api token: Ask The Second Team\n// token: Ask The Third Team\n")
    for text in ("Ask The Admin Team", "Ask The Second Team", "Ask The Third Team", "one that nobody knows"):
        check("a comment is no value", h.shown(text) == text)
    h.put(".zshrc", "export A_TOKEN=$(security find-generic-password -s a -w)\nexport B_TOKEN=\"$(kubectl get secret b)\"\nC_TOKEN=`gopass show c`\n$D_TOKEN = (Get-Secret d)\nE_TOKEN=${E_TOKEN:-ask the team}\n")
    for text in ("ID=$(security find-identity -v)", 'POD="$(kubectl get pod -o name)"', "x=`gopass ls`", "(Get-Secret other)", "${E_TOKEN:-x}"):
        check(f"a command that asks for a secret, {text}", h.shown(text) == text, h.shown(text))
    s = value(93)
    h.put("code/app/.env.example", f"DB_PASS={s}\n")
    h.put("code/app/my.sample.env", f"DB_PASS={value(94)}\n")
    check("a template is no source", h.shown(f"{s} {value(94)}") == f"{s} {value(94)}")
    h.put("code/app/big.env", f"DB_PASS={s}\n" + "# x\n" * 1_100_000)
    check("a file of megabytes is no configuration", h.shown(s) == s)
    (h.home / "code/app/big.env").unlink()


def templates(h):
    """What stands in the template next to a secrets file is in the repository for everyone."""
    same, own, text = value(96), value(97), "DB_PASS={}\nAPI_TOKEN={}\nDATABASE_URL=postgres://me:{}@db/x\n"
    for name, template in ((".env", ".env.example"), (".env", ".env.dist"), (".env.stage", ".env.sample"), ("credentials.env", "credentials.example.env"), ("prod.env", "prod.env.template")):
        h.put(f"code/lib/{name}", text.format(same, own, "same7password"))
        folder = {"hook_event_name": "PostToolUse", "tool_response": f"{same} {own} same7password", "cwd": str(h.home / "code/lib")}
        check(f"{name} without a template", h.answer(folder)["hookSpecificOutput"]["updatedToolOutput"] == "[hidden: DB_PASS] [hidden: API_TOKEN] [hidden: DATABASE_URL]", h.answer(folder))
        path = h.put(f"code/lib/{template}", text.format(same, "your-token", "same7password"))
        check(f"{name} next to {template}", h.answer(folder)["hookSpecificOutput"]["updatedToolOutput"] == f"{same} [hidden: API_TOKEN] same7password", h.answer(folder))
        path.replace(path.with_name("other.example"))
        check(f"{name} next to the template of another file", same not in json.dumps(h.answer(folder)), h.answer(folder))
        (h.home / "code/lib" / name).unlink()


def forms_of_tokens(h):
    mix = "a1B2c3D4e5F6g7H8i9J0" * 3
    samples = {
        "GitHub token": [f"gh{x}_" + mix[:36] for x in "opsur"] + ["github_pat_" + mix[:40]],
        "GitLab token": [f"gl{x}-" + mix[:20] for x in "pat oas dt rt rtr cbt ptt ft imt agent soat ffct".split()],
        "Anthropic or OpenAI key": [f"sk-{x}-" + mix[:40] for x in ("ant-api03", "proj", "svcacct", "admin")] + ["sk-" + mix[:48]], "Slack token": [f"xox{x}-" + "123456789012-" + mix[:24] for x in "abeprs"],
        "Slack webhook": ["https://hooks.slack.com/services/" + "T01/B02/" + mix[:24]], "AWS access key": [x + "ABCDEFGH12345678" for x in ("AKIA", "ASIA")], "Google API key": ["AIza" + mix[:35]],
        "npm token": ["npm_" + mix[:36]], "Hugging Face token": ["hf_" + mix[:34]], "Stripe key": ["sk_live_" + mix[:24], "rk_test_" + mix[:24]],
        "Atlassian token": ["ATATT" + mix[:40]], "Sentry token": [f"sntry{x}_" + mix[:40] for x in "su"], "SonarQube token": [f"sq{x}_" + "0a1b2c3d4e" * 4 for x in "apu"], "Context7 key": ["ctx7sk-" + mix[:30]],
        "password in a URL": ["https://me:" + mix[:12] + "@example.com/x"],
    }
    for name, texts in samples.items():
        for text in texts:
            got = h.shown(f"see {text} here")
            check(f"form of a {name}", f"[hidden: {name}]" in got and mix[:12] not in got and "ABCDEFGH" not in got and "0a1b2c3d" not in got, got)
    token = samples["GitHub token"][0]
    for name, before, after in (("alone", "", ""), ("in colour", "\x1b[32m", "\x1b[0m"), ("after \\n in JSON", "x:\\n", "\\n"), ("after a sign in a URL", "?t%3D", "&x"), ("after _", "x_", ""), ("in quotes", "'", "'"), ("after a quote in JSON of .NET", "\\u0022", "\\u0022"), ("after = in JSON", "t\\u003d", ""),
                                ("in a URL with small letters", "?t%3d", ""), ("after = in JavaScript", "t\\x3d", ""), ("in a mail", "t=3D", ""), ("in the colours of grep", "\x1b[01;31m\x1b[K", "\x1b[m\x1b[K")):
        check(f"token {name}", h.shown(before + token + after) == f"{before}[hidden: GitHub token]{after}", h.shown(before + token + after))
    check("a raw @ in a URL", h.shown("see postgres://me:kT@mQ2zLp4x9@db/x") == "see postgres://[hidden: password in a URL]@db/x", h.shown("see postgres://me:kT@mQ2zLp4x9@db/x"))  # scan:ignore
    for text in ("uses: docker://node:20.11.1-alpine3.19@sha" + "256:0a1b2c3d", "x" + token, "ghp_" + "x" * 36, "AKIA" + "IOSFODNN7EXAMPLE", "sk-learn-based-classifier-for-the-web", "https://user:password@example.com", "https://example.com:8080/a@b", "git@github.com:a/b1", "http://[user[:password]@]host[:port]/x", "http://[::1]:8080#a1@b",  # scan:ignore
                 "Running on runner-glrt-" + "t1a2b3c4d-project-55-concurrent-0", "git checkout sk-admin-" + "panel-v2-settings-page", "/tasks/task-" + "0a1b2c3d" * 4, "nomasks" + "k-" + mix[:40],
                 "http://localhost:3000?user=" + "anna@example.org", "http://app.local:8080#part-2" + "@v3"):
        check(f"no token: {text[:20]}", h.shown(text) == text, h.shown(text))
    block = base64.b64encode(bytes(range(256)) * 8).decode()
    block = block[:1200] + "/AI" + "za" + mix[:35] + block[1200:]  # as it can happen in a screenshot
    for text in (block, "data:image/png;base64," + block, block + "==\n"):
        out = {"type": "image", "file": {"base64": text, "type": "image/png"}}
        check("a picture stays whole", h.after(out, tool="Read") is None, h.after(out, tool="Read"))
    check("a text with the same", block not in h.shown(f"see {block}") and "[hidden: Google API key]" in h.shown(f"see {block}"))
    check("a known value that is one block", h.shown(block, CLOUD_CREDENTIALS=block) == "[hidden: CLOUD_CREDENTIALS]", h.shown(block, CLOUD_CREDENTIALS=block))
    run_py = Path(__file__).with_name("run.py")
    if run_py.is_file():  # the scan of the repository knows the same forms
        labels = set(re.findall(r'^    \(r"[^\n]*", "([^"]+)"\),$', run_py.read_text(encoding="utf-8").split("TOKENS = [")[1].split("\n]")[0], re.M))
        words = " ".join(samples) + " private key"
        lacking = [x for x in labels - {"JWT"} if x.split()[0] not in words]
        check("a form that only checks/run.py knows", len(labels) > 12 and not lacking, lacking or labels)


def private_keys(h):
    body = [base64.b64encode(bytes((n * 7 + i * 13) % 256 for i in range(48))).decode() for n in range(6)] + ["QmFzZTY0a1=="]
    begin, end = "-----BEGIN " + "OPENSSH PRIVATE KEY-----", "-----END " + "OPENSSH PRIVATE KEY-----"
    lines = [begin, *body, end]
    whole, mask = "\n".join(lines), "[hidden: private key]"
    certificate = "\n".join(["-----BEGIN CERTIFICATE-----", *(x[::-1] for x in body[:5]), "-----END CERTIFICATE-----"])

    def masked(before="", numbers=None, body=body, begin=begin, end=end, end_of_line="\n"):
        """The key with the first line of its body as the mask and the others empty, so that every line keeps its number."""
        out = [begin, mask, *[""] * (len(body) - 1), end]
        return end_of_line.join(f"{before.replace('N', str(n))}{x}" for n, x in enumerate(out, 1))

    for name, text, want in (
        ("whole", f"x\n{whole}\ny", f"x\n{masked()}\ny"), ("start only", "\n".join([begin, *body[:3]]), f"{begin}\n{mask}\n\n"),
        ("end only", "\n".join([*body[4:], end]), f"{mask}\n\n\n{end}"), ("last line only", "\n".join([body[-1], end]), "\n".join([body[-1], end])),
        ("in JSON", json.dumps({"k": whole}), json.dumps({"k": masked()})), ("in JSON in JSON", json.dumps(json.dumps({"k": whole})), json.dumps(json.dumps({"k": masked()}))),
        ("two", whole + "\n" + whole, masked() + "\n" + masked()), ("Windows line ends", whole.replace("\n", "\r\n"), masked(end_of_line="\r\n")), ("in one line", " ".join(lines), masked(end_of_line=" ")),
        ("cat -n", "\n".join(f"{n:6}\t{x}" for n, x in enumerate(lines, 1)), "\n".join(f"{n:6}\t{x}" for n, x in enumerate(masked().split("\n"), 1))),
        ("grep -n", "\n".join(f"{n}:{x}" for n, x in enumerate(lines, 1)), masked("N:")), ("grep -n in some files", "\n".join(f"a/my-key.pem:{n}:{x}" for n, x in enumerate(lines, 1)), masked("a/my-key.pem:N:")),
        ("removed in a diff", "\n".join("-" + x for x in lines), masked("-")), ("added in a diff", "\n".join("+" + x for x in lines), f"+{masked()}".replace(end, f"+{end}")), ("indented", "\n".join("    " + x for x in lines), masked("    ")),
        ("in a log with dates", "\n".join("2026-12-23T01:02:03Z app | " + x for x in lines), masked("2026-12-23T01:02:03Z app | ")),
        ("with a password", "\n".join([begin, "Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,0A1B2C3D4E5F6071", "", *body, end]), masked().replace(mask, f"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D4E5F6071\n\n{mask}")),
        ("PGP", whole.replace("OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK").replace(f"\n{body[0]}", f"\n\n{body[0]}"), masked().replace("OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK").replace(f"\n{mask}", f"\n\n{mask}")),
        ("the marks in a list of files", f"a.php:5:{begin}\ntests/Fixtures/DataSet2/SomeOther/FileWithKeys.ts:7:{begin}\nx", f"a.php:5:{begin}\ntests/Fixtures/DataSet2/SomeOther/FileWithKeys.ts:7:{begin}\nx"),
        ("only mentioned", f"grep '{begin}' and more words", f"grep '{begin}' and more words"), ("text before the end mark", f"some words {end}", f"some words {end}"),
        ("text after the start mark", f"{begin}\nsome words", f"{begin}\nsome words"), *((f"a checksum after the start mark, {x}", f"{begin}\n{x * 16}\n", f"{begin}\n{x * 16}\n") for x in ("0a1b", "0A1B", "aAbB")),
        ("lines of blanks", "\n  \n".join(lines), masked(end_of_line="\n  \n")), ("the end, with lines of blanks", "\n  \n".join([*body[4:], end]), f"{mask}\n  \n\n  \n\n  \n{end}"),
        ("two lines of words before the end mark", "\n".join([*body[:3], "two words", "two more", end]), "\n".join([*body[:3], "two words", "two more", end])),
        ("other text after its first lines", "\n".join([begin, *body[:3], "some other words", "x"]), f"{begin}\n{mask}\n\n\nsome other words\nx"), ("words before the last lines", "\n".join(["two words", *body[4:], end]), f"two words\n{mask}\n\n\n{end}"),
        ("a long line that is no key", f"{begin}\nhttps://example.com/a/very/long/path/that/is/no/key/at/all", f"{begin}\nhttps://example.com/a/very/long/path/that/is/no/key/at/all"),
        ("a checksum before it", "\n".join(["0a1b" * 16, whole]), "\n".join(["0a1b" * 16, masked()])), ("a checksum after it", "\n".join([whole, "0a1b" * 16]), "\n".join([masked(), "0a1b" * 16])),
        ("between certificates", f"{certificate}\n{whole}\n{certificate}\n", f"{certificate}\n{masked()}\n{certificate}\n"),
        ("the end of cat -n", "\n".join(f"{n:6}\t{x}" for n, x in enumerate(lines[5:], 6)), f"     6\t{mask}\n     7\t\n     8\t\n     9\t{end}"),
        ("cat -n with the last line as number 10", "\n".join(f"{n:6}\t{x}" for n, x in enumerate(lines, 3)), "\n".join(f"{n:6}\t{x}" for n, x in enumerate(masked().split("\n"), 3))),
        ("a table with the last line as number 10", "\n".join(f"app | {n:3} | {x}" for n, x in enumerate(lines, 3)), "\n".join(f"app | {n:3} | {x}" for n, x in enumerate(masked().split("\n"), 3))),
        ("the end mark is lacking", "\n".join([begin, *body, "0a1b" * 16]), "\n".join([masked().rsplit("\n", 1)[0], "0a1b" * 16])),
        ("a public key", "-----BEGIN PUBLIC KEY-----\n" + body[0], "-----BEGIN PUBLIC KEY-----\n" + body[0]),
    ):
        got = h.shown(text)
        check(f"private key, {name}", got == want, got)
        check(f"private key, {name}, lines", got.count("\n") == text.count("\n"))
    h.put(".ssh/deploy", whole + "\n")
    h.put(".ssh/deploy.pub", "ssh-ed25519 " + body[5] + " me\n")
    h.put("code/app/.env", "")
    check("one line of a key that this machine has", h.shown(f"x {body[2]} y") == "x [hidden: private_key] y", h.shown(body[2]))
    (h.home / ".ssh/deploy").unlink()
    check("the key is gone", h.shown(body[2]) == body[2])
    h.put("code/app/.env", f'APP_KEY="{whole}"\n')
    check("the same from a value of several lines", h.shown(f"x {body[2]} y") == "x [hidden: private_key] y", h.shown(body[2]))
    check("its first lines", h.shown(f'APP_KEY="{begin}\n{body[0]}\n{body[1]}') == f'APP_KEY="{begin}\n{mask}\n', h.shown(f'APP_KEY="{begin}\n{body[0]}\n{body[1]}'))
    h.put("code/app/.env", "")
    check("a public key next to it", h.shown(body[5]) == body[5], h.shown(body[5]))


def failed_calls(h):
    """Claude Code does not let a hook change the output of a failed call, so it must at least say what got out."""
    s = value(80)
    h.put("code/app/.env", f"DB_PASS={s}\n")
    answer = h.after(f"Exit code 3\n{s}", event="PostToolUseFailure")
    special = answer["hookSpecificOutput"]
    check("failed call: told to the user", "DB_PASS" in answer["systemMessage"] and "Bash" in answer["systemMessage"], answer)
    check("failed call: told to Claude", special["hookEventName"] == "PostToolUseFailure" and "DB_PASS" in special["additionalContext"], answer)
    check("failed call: no value and no change", s not in json.dumps(answer) and "updatedToolOutput" not in special, answer)
    check("failed call without a secret", h.after("Exit code 1\nno such file", event="PostToolUseFailure") is None)
    check("no message to the user when it was hidden", "systemMessage" not in h.after({"stdout": s}))


def writing_a_mask(h):
    s = value(80)
    path = h.put("code/app/conf.txt", f"a=1\npassword={s}\n")
    def write(text, target=path):
        answer = h.answer({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": str(target), "content": text}})
        return answer and answer["hookSpecificOutput"]
    denied = write("a=2\npassword=[hidden: DB_PASS]\n")
    check("a mask in place of the value", denied and denied["permissionDecision"] == "deny" and "DB_PASS" in denied["permissionDecisionReason"] and s not in json.dumps(denied), denied)
    check("the value stays", write(f"a=2\npassword={s}\n") is None)
    denied = write("a=2\nkey=[hidden: private key]\n")
    check("a value that this hook does not know now", denied and "private key" in denied["permissionDecisionReason"], denied)
    check("the word that stands for any name", write("a=2\nsee [hidden: NAME]\n") is None)
    check("a file that has this mask", write("a=2\n[hidden: DB_PASS]\n", h.put("code/app/doc.txt", "a=1\n[hidden: DB_PASS]\n")) is None)
    check("a new file", write("password=[hidden: DB_PASS]\n", h.home / "code/app/new.txt") is None)
    check("a folder, and no path", write("[hidden: DB_PASS]", h.work) is None and write("[hidden: DB_PASS]", "") is None)


def stored_output(h):
    s = value(80)
    stored = h.put(".claude/projects/p/tool-results/b1.txt", f"line\n{s}\nend\n")
    other = h.put("code/app/out.txt", s)
    clean = h.put(".claude/projects/p/tool-results/b2.txt", "clean\n")
    os.utime(clean, (1, 1))
    for path in (stored, other, clean):
        h.after({"stdout": "line", "stderr": "", "persistedOutputPath": str(path)})
    check("the stored copy of a long output", stored.read_text(encoding="utf-8") == "line\n[hidden: DB_PASS]\nend\n", stored.read_text(encoding="utf-8"))
    check("any other file is left alone", other.read_text(encoding="utf-8") == s)
    foreign = h.put("code/tool-results/b3.txt", s)
    h.after({"stdout": "line", "persistedOutputPath": str(foreign)}, tool="mcp__a__b")
    check("a file that an MCP server names is left alone", foreign.read_text(encoding="utf-8") == s)
    check("a stored copy without a secret is not written", clean.stat().st_mtime == 1)
    stored.write_text(s, encoding="utf-8")
    stored.chmod(0o444)
    if not os.access(stored, os.W_OK):  # root may write everywhere
        special = h.after({"stdout": s, "persistedOutputPath": str(stored)})["hookSpecificOutput"]
        check("a stored copy that cannot be changed", special["updatedToolOutput"]["stdout"] == "[hidden: DB_PASS]" and "could not be cleaned (PermissionError)" in special["additionalContext"], special)
    stored.chmod(0o644)
    limit, h.hook.MAX_SIZE = h.hook.MAX_SIZE, 100
    stored.write_text("x" * 1001, encoding="utf-8")
    special = h.after({"stdout": "x", "persistedOutputPath": str(stored)})["hookSpecificOutput"]
    check("a stored copy that is too big", "could not be cleaned (too big)" in special["additionalContext"] and "hidden" not in special["additionalContext"] and "updatedToolOutput" not in special, special)
    h.hook.MAX_SIZE = limit
    check("a stored copy that is gone", h.after({"stdout": "x", "persistedOutputPath": str(h.home / "tool-results/gone.txt")}) is None)


def bypass_and_errors(h):
    s = value(80)
    check("bypass", h.shown(s, call={"command": "SECRET_GUARD_OFF=1 cat .env"}) == s)
    check("bypass only at the start", s not in h.shown(s, call={"command": "echo SECRET_GUARD_OFF=1 ; cat .env"}))
    h.put("code/app/.env", "\xff\0DB_PASS\n====\nDB_PASS=" + s + "\nA_TOKEN=" + "[" * 100_000 + "]" * 100_000 + "\n: :\n" + '{"a":' * 2_000 + '""' + "}" * 2_000 + "\n")
    h.put(".some-tool/auth.json", "{broken")
    (h.home / ".other").mkdir()
    (h.home / ".other" / ".env").mkdir()
    if hasattr(os, "mkfifo"):
        os.mkfifo(h.home / ".other" / "credentials.json")  # reading it would wait forever
    h.put("code/app/token.json", '{"token": "ab12cd34\\ud800ef"}')
    h.put("code/app/auth.json", "[" * 100_000 + "]" * 100_000)
    check("a damaged source does not stop the rest", s not in h.shown(s, OTHER_TOKEN="abc\udcffdefgh1"))
    for name in ("token", "auth"):
        (h.home / f"code/app/{name}.json").unlink()
    listed, old = h.home / ".config/dot-claude/secret-files.txt", (h.home / ".config/dot-claude/secret-files.txt").read_bytes()
    h.put("far/other.conf", f"API_SECRET={value(85)}\n")
    for coding, start in (("utf-16", b""), ("utf-16-be", b"\xfe\xff"), ("utf-8-sig", b""), ("cp1252", b"")):
        listed.write_bytes(start + "~/B\u00fccher/x.env\n~/far/other.conf\n".encode(coding))
        check(f"the list in {coding}", h.shown(value(85)) == "[hidden: API_SECRET]", h.shown(value(85)))
    listed.write_bytes("~/f*r/other.conf\n".encode("utf-16-le"))
    check("the list in UTF-16 without a mark", h.shown(value(85)) == "[hidden: API_SECRET]", h.shown(value(85)))
    listed.chmod(0)
    if not os.access(listed, os.R_OK):  # root may read everything, and Windows has no such mode
        special = h.after({"stdout": value(85)})["hookSpecificOutput"]
        check("a list that cannot be read is told", "secret-files.txt cannot be read" in special["additionalContext"] and "updatedToolOutput" not in special, special)
    listed.chmod(0o600)
    listed.write_bytes(old)
    for coding in ("utf-16", "utf-16-le", "utf-16-be"):
        (h.home / "code/app/.env").write_bytes(f"DB_PASS={s}\n".encode(coding))
        check(f"a source in {coding}", h.shown(s) == "[hidden: DB_PASS]", h.shown(s))
    h.put("code/app/.env", f"DB_PASS={s}\n")
    for text in ("cat \ud83d/*.env", "cat a\0b/*.env", "cat a\0b/.env", "cat " + "a" * 5000 + "/*.env", "cat '", "cat [/.env"):
        check("an odd name in the command", h.shown(s, call={"command": text}) == "[hidden: DB_PASS]", ascii(text[:20]))


def whole_program(h):
    s = value(80)
    h.put("code/app/.env", f"DB_PASS={s}\n")
    for event, key in (("PostToolUse", "tool_response"), ("PostToolUseFailure", "error")):
        for text in (f"é {s} \u2028", "nothing"):
            data = {"hook_event_name": event, "tool_name": "Bash", "tool_input": {}, "cwd": str(h.work), key: text}
            rc, out, err = h.program(json.dumps(data, ensure_ascii=False).encode("utf-8"))
            check(f"program, {event}", (rc, json.loads(out or "null"), err) == (0, h.answer(data), ""), (rc, out, err))
    for data in (b"", b"{", b"[]", b'{"hook_event_name": "PostToolUse", "tool_response": "' + s.encode()):
        rc, out, err = h.program(data)
        check("a payload it cannot read is reported", rc == 1 and not out and "NOT checked" in err and s not in err, (rc, out, err))
    check("an empty payload", h.program(b"{}") == (0, "", ""))


def speed(h):
    blob = base64.b64encode(bytes(range(256)) * 12000).decode()
    for name, text in (("a screenshot", blob), ("a key mark before it", "-----BEGIN " + "PRIVATE KEY-----\n" + blob), ("a key mark after it", blob + "\n-----END PRIVATE KEY-----"), ("links", "https://a.example/b?c=d " * 150000),
                       ("backslashes after a key mark", "-----BEGIN " + "PRIVATE KEY-----" + "\\" * 200_000), ("the start of a token again and again", "sk-" "ant-" * 40_000 + "sk-" "proj-" * 40_000),
                       ("numbers before a key", "-----BEGIN " + "PRIVATE KEY-----\n" + "1 " * 30 + blob[:64] + "\n" + "1" * 60 + "!x")):
        start = time.process_time()
        h.shown(text)
        check(f"speed with {name}", time.process_time() - start < 8, f"{time.process_time() - start:.1f} s")
    many = "".join(f"A{n}_TOKEN={value(n % 90)}{n}\n" for n in range(60))
    odd = "x7" + "\\$'\"" * 4 + "&\\" * 12 + "z"
    h.put("code/app/.env", many + f"ODD_TOKEN={odd}\n")
    rows = {"structuredContent": [{"id": f"n{n}", "name": "some name", "state": "open"} for n in range(60_000)] + [{"token": value(7) + "7"}]}
    for tool, out, call in (("a big answer of an MCP server", rows, {}), ("a value of signs, nearly there", {"stdout": odd[:-1] * 400 + "z"}, {}), ("its spelling, nearly there", {"stdout": odd[:-1].replace("\\", "\\" * 4) * 400 + "z"}, {}),
                            ("a command like a book", {"stdout": "x"}, {"command": "cd /; " + " ".join(f"w{n}/x{n}" for n in range(30_000))}), ("a command with many patterns", {"stdout": "x"}, {"command": " ".join(f"'*/*/*/*/{n}*.env'" for n in range(200))})):
        start = time.process_time()  # not the clock: a busy machine is not a slow hook
        answer = h.after(out, tool="mcp__a__b", call=call)
        took = time.process_time() - start
        check(f"speed with {tool}", took < 8, f"{took:.1f} s")
        check(f"what it finds in {tool}", bool(answer) == (not call), str(answer)[:80])
    for name, line in (("backslashes", 'A="' + "\\" * 60_000), ("spaces", "A=x" + " " * 60_000 + "y"), ("@", "https://" + "a@" * 40_000 + " b"), ("one long word", "a" * 200_000), ("letters and =", "a=" * 60_000), ("small letters", "A_TOKEN=" + "ab-" * 60_000 + "1"),
                       ("signs in a long value", "A_TOKEN=x1" + "$(a" * 200_000), ("the start of comments", '{"a":"' + "/*" * 60_000), ("commas and blanks", "{" + ", " * 60_000), ("quotes and backslashes", '{"' + '\\"' * 60_000),
                       ("{{", "A_TOKEN=" + "{{" * 60_000), ("key marks", ("-----BEGIN " + "PRIVATE KEY-----") * 30_000),
                       ("short lines", "A=b\n" * 240_000), ("more short lines than it reads", "A=b\n" * 4_000_000)):
        h.put("code/app/.env", line + "\n")
        start = time.process_time()
        h.shown("x")
        check(f"speed with a source full of {name}", time.process_time() - start < 5, f"{time.process_time() - start:.1f} s")


def main():
    sys.dont_write_bytecode = True  # no __pycache__ next to the hook
    with tempfile.TemporaryDirectory() as folder:
        h = Home(folder)
        for part in (sources, environment, names, crowded_folder, named_in_the_call, shapes, written_forms, spellings, ordinary_text, templates, forms_of_tokens, private_keys, failed_calls, writing_a_mask, stored_output, bypass_and_errors, whole_program, speed):
            try:
                part(h)
            except Exception:  # what the other parts found has to be told too
                FAILS.append(f"{part.__name__} broke off: {traceback.format_exc()[-1500:]}")
    print(f"secret-mask: {COUNT} checks, {len(FAILS)} failed", *FAILS, sep="\n  ")
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
