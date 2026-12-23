#!/usr/bin/env python3
"""PostToolUse hook: hide the secrets of this machine in what a tool returned, before Claude and the transcript get it.

WHY: secret-file-guard.py decides before a command runs, from lists of commands, files and variables. Such lists are never complete:
every review of it found one more way to print a secret. This second layer does not judge the command. It knows the values and replaces
them by [hidden: NAME] in the output of every tool.

What it hides:
- the value of every environment variable whose name looks secret (secret_var of the guard: GITHUB_TOKEN, DB_PASS, API_KEY, ...);
- the values under such names in the login files of common tools in the home folder (.npmrc, .netrc, .docker/config.json, gh, glab, aws,
  ...), in the MCP configuration of Claude, and in every file that the guard covers (.env, credentials.json, ...) when it lies in the
  working folder, in a folder that the call names, or above one of them, or when the output names it (`grep -rn` prints a/b/.env:3:...);
- the same for the files listed in ~/.config/dot-claude/secret-files.txt, one path per line, * and ~ allowed. List there the secrets files
  of your projects that lie deeper; the list stays on the machine;
- tokens with a known form (ghp_..., glpat-..., sk-ant-..., AKIA...), a password inside a URL, and private keys, wherever they come from.
A value counts in any spelling: with backslashes, as %2F, \\u0026 or &amp;, with $$ for $. Left alone is what could be ordinary text
(worth_hiding, is_secret): short values, words, numbers, paths, placeholders. Hiding the password "postgres" would damage every second
output. So is a value that also stands in the template next to its file (.env.example, .env.dist): it is in the repository for everyone, and
its tests use it.

What it cannot do:
- change the output of a call that failed. Claude Code ignores a change there, so the hook only tells Claude and the user which value
  got out (PostToolUseFailure). Esc during a call cancels its hooks as well. And no such hook sees lines that arrive later: Monitor, the
  notice of a background task;
- see what reaches Claude without a tool call: a file that you attach with @, text that you paste. Nor does it read pictures;
- find a value it does not know (pairs() names the formats it reads), a part of one (`cut -c1-20`), or one that was encoded (base64) or
  split over several lines;
- undo the call. What a command wrote to a file or sent to a server is there. Telemetry (OpenTelemetry) gets the unchanged output.

It also refuses a call of the tool Write (PreToolUse) that puts [hidden: NAME] into a file which does not have it: the mask stands for a value
that would be lost. It does not see a command that writes such a text. A long output is stored in a file of its own next to the transcript; it
is changed there too, except that of an MCP server.

If the hook crashes it exits 1: Claude Code shows that and hands over the unchanged output. This layer must not stop the work; the guard,
which runs first, blocks when it fails.
Turned off for a Bash command that starts with `SECRET_GUARD_OFF=1 ` (see the guard): the user asked to see the value.

Portable: Python 3.9 or later, standard library only. It loads the names from secret-file-guard.py next to it. Tests:
checks/test_secret_mask.py.
"""
import glob
import importlib.util
import itertools
import json
import os
import re
import shlex
import sys
import time
from pathlib import Path

HOME = Path.home()
LIST = HOME / ".config/dot-claude/secret-files.txt"
# Login files of common tools in the home folder; the guard's SECRET_NAME decides about everything else there.
LOGIN_FILES = (".docker/config.json", ".aws/credentials", ".aws/*/cache/*", ".kube/config", ".m2/settings.xml", ".gradle/gradle.properties", ".cargo/credentials*",
               ".gem/credentials", ".ssh/*", ".config/gh/hosts.yml", ".config/glab-cli/config.yml", "Library/Application Support/glab-cli/config.yml",
               ".claude/settings.json", ".cache/huggingface/token", "Library/Application Support/Claude/claude_desktop_config.json",
               "AppData/Roaming/Claude/claude_desktop_config.json", "AppData/Roaming/GitHub CLI/hosts.yml", "AppData/Roaming/glab-cli/config.yml")
MAX_SIZE = 40_000_000  # bytes of a file: ~/.claude.json grows, and JSON is read fast
MAX_TEXT = 1_000_000  # characters in any other format: a bigger file is no configuration, and many short lines take long
MANY = 2000  # files in a folder
WRITTEN = ("content", "old_string", "new_string", "new_source", "edits")  # what Write, Edit and the like put into a file: it names no file whose text comes back
# A path at the start of a line of an output: a/b/.env:3:..., ==> a/b/.env <==, +++ b/a/b/.env
PRINTED = re.compile(r"(?m)^(?:==> |[+-]{3} [ab]/)?((?:[A-Za-z]:)?[^\s:'\"]{1,400})")

# The same kinds of token as in checks/run.py, except a JWT: test data is full of them and most live for minutes. The first text is what every
# such token contains: a search for it costs nothing, a pattern over a screenshot of a megabyte takes long.
# Before a token stands no letter or digit, except the end of a colour code (ESC[32m), of \n or \u0022 in JSON, of %3D in a URL, or of =3D in a mail.
BEFORE_A_TOKEN = re.compile(r"(?:^|[^A-Za-z0-9]|\\[nrt]|\\u[0-9A-Fa-f]{4}|(?:%|=|\\x)[0-9A-Fa-f]{2}|\[[\d;]{,12}[mK])$")
TOKENS = (
    ("gho_ ghp_ ghs_ ghu_ ghr_ github_pat_", r"(?:gh[opsur]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})", "GitHub token"),
    ("glpat- gloas- gldt- glrt- glrtr- glcbt- glptt- glft- glimt- glagent- glsoat- glffct-",
     r"(?<!runner-)gl(?:pat|oas|dt|rt|rtr|cbt|ptt|ft|imt|agent|soat|ffct)-[A-Za-z0-9_.-]{20,}", "GitLab token"),  # runner-glrt-... is a host name
    ("sk-", r"sk-(?:(?:ant|proj|svcacct|admin)-(?=[\w-]{,200}[A-Z])[\w-]{20,}|[A-Za-z0-9]{32,})", "Anthropic or OpenAI key"),  # sk-admin-page is a word
    ("xox", r"xox[abeprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    ("hooks.slack.com/", r"(?<=hooks\.slack\.com/services/)\w+/\w+/\w+", "Slack webhook"),
    ("AKIA ASIA", r"(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key"),
    ("AIza", r"AIza[A-Za-z0-9_-]{35}", "Google API key"),
    ("npm_", r"npm_[A-Za-z0-9]{36}", "npm token"),
    ("hf_", r"hf_[A-Za-z0-9]{30,}", "Hugging Face token"),
    ("k_live_ k_test_", r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}", "Stripe key"),
    ("ATATT", r"ATATT[A-Za-z0-9_=-]{20,}", "Atlassian token"),
    ("sntry", r"sntry[su]_[A-Za-z0-9+/=_-]{30,}", "Sentry token"),
    ("sqa_ sqp_ squ_", r"sq[apu]_[a-f0-9]{40}", "SonarQube token"),
    ("ctx7sk-", r"ctx7sk-[A-Za-z0-9-]{20,}", "Context7 key"),
    ("://", r"(?<=://)[^\s/?#:@'\"`$<>{}\[]*:[^\s/?#'\"`$<>{}]+(?=@(?!sha\d))", "password in a URL"),  # docker://node:20 has a tag there, before @sha256:...; a manual writes the user in brackets
)
# What is no secret although its name says so: a path, a reference to a variable, a placeholder, a format, a URL, a short number, an
# address, host:port, a date. A password may start with any of these characters, so the whole shape has to fit.
HARMLESS = re.compile(r"""
    (?: ~ | \.\.? | \.[a-z][\w-]* | [A-Za-z]: | /[A-Za-z]?[a-z._-]*\d{,2} ) [\\/]  |  /[a-z._-]+\d{,2}$     # ~/x  ./x  .ssh/x  C:\x  /run/x  /token1
    | [\w.-]+ (?:[\\/][\w.-]+)+ \.[a-z][a-z0-9]{1,4}$  |  [\w-]+ \.(?:pem|key|p12|pfx|jks|crt|cer|pub|json|ya?ml|toml)$         # certs/a1.p12  a1.pem
    | \$(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)(?:/|$)  |  .*(?:\$\{\w[^{}]*\}|\$\(\w[^()]*\)|\{\{[^{}]*\}\})  |  <[^<>]*>$  |  %[sd(]  |  %\w+%$  |  \*{3}
    | (?:\$?\(|`)[A-Za-z_-]+$  |  \$\{\w+[^{}]*$                                                # $(security  (Get-Secret  ${X:-the  cut off at a blank
    | (?:[a-z]+:)?[a-z][\w+.-]*://  |  [\d.:-]{,19}$  |  [\w.-]+:\d{2,5}$  |  \d{4}-\d\d-\d\d[T ][\d:.+Z-]*$
    """, re.X)
# Words and names: MyDatabase, id_ed25519, eu-west-1, Test.User1, my-company-production-123456. A capital letter begins a word, or it stands in an
# abbreviation; two thirds of all random texts of 8 letters are different, and nearly all longer ones with digits.
WORD = r"[a-z]*(?:My|[A-Z]{1,4}[a-z]{2,})*[A-Z]*\d{,6}"
WORDS = re.compile(rf"{WORD}(?:[ ._\\/:@-]{WORD})*")
# The 100 most frequent pairs of letters in English words. Of the pairs in a word, a name or a phrase with 12 or more letters at least 35 % are among
# them, with 1 to 2 exceptions in 100; of those in a random text of 16 letters only in 3 of 100.
PAIRS = set("er ti in on te al at an ic en is re ra ri le st ro ne es li ar nt or un io it la co ca ia ni to ed tr ss us ta ly de ma ng ch el lo ou "
            "na ac si ph ol di me no he om et th ll se mi pe ve ce op os id il hi ho pr ea nd ul as ab nc ha ot ur ec po bl mo pa em oc og ge ns am ct "
            "ci sh ap su pi sc da hy ep".split())
# Settings of a password that are none: PASSWORD_ALGO=argon2id.
ABOUT_PASSWORDS = re.compile(r".*_(ALGO\w*|HASHER|ENCOD\w+|DRIVER|VALIDATORS?|POLICY|RULES?|BROKER|PROVIDER|USER\w*|CLASS)")
PASSWORD, SURE, INSIDE = "password", "sure", "inside"
PLAIN = "[A-Za-z0-9_.-]+"  # characters that hardly any program writes in another way
ENTITY = {'"': "quot", "'": "apos", "&": "amp", "<": "lt", ">": "gt"}
LETTER = {"\n": "n", "\r": "r", "\t": "t"}
BACKSLASHES = r"\\{1,8}"  # JSON inside JSON inside JSON has 7
KEY_MARK = r"(-----(?:BEGIN|END) [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)"
KEY_SIZE = 40_000  # characters; a key of 16384 bits has 13,000
LINE_END = r"((?:\\{1,8}[nr]|[\r\n])+)"  # in JSON it is the two characters \n, in JSON inside JSON \\n
# user, password, path. The password may hold a raw @, and a raw / unless it could be a port: example.com:8080/a@b
URL = re.compile(r"(?:[a-z]+:)?[A-Za-z][\w+.-]*://(?:([^\s/:@]*)(?::((?!\d+[/?#])\S+?))?@(?!sha\d)(?=[^\s/@]*(?:[/?#]|$)))?[^/?#]*(.*)", re.S)
LINE = re.compile(r"""\s*(?:export\s+|-\s+)?(?:([^\s=]+)\s*=\s*|["']?([^\s:"']+)["']?\s*:\s+)(.*)""")
INNER = re.compile(r"""(?<![\w.-])([\w.-]+)(?:["']\s*:|["']?\s*(?:=|:\s))\s*["']?(?i:(?:bearer|basic|token)\s+)?([^\s;,&{}"']+)""")  # Server=x;Password=y  ?token=y  "token":"y"
# What an editor allows in JSON: comments, and a comma at the end. Every alternative also ends where the text ends, or an odd file takes minutes.
JSON_EXTRAS = re.compile(r"""("(?:[^"\\\n]|\\.)*"?)|//[^\n]*|/\*.*?(?:\*/|\Z)|,(?=\s*[}\]])""", re.S)
OPENS = re.compile(r"""\s*(?:-\s+)?["']?([\w.-]+)["']?:\s*(?:\#.*)?""")  # tokens:  a block of YAML
SECTION = re.compile(r"\[+\s*([\w. -]+?)\s*\]+\s*(?:[#;].*)?")  # [tokens]  in TOML and INI
QUOTED = r"""'(?:\\.|''|[^'\\])*'|"(?:\\.|[^"\\])*\""""
LOGIN = re.compile(r"""\bpassword\s+(\S+)|^[^\s:#]+:[\d*]+:[^\s:]+:[^\s:]+:(\S+)$""")  # .netrc, .pgpass
NOTE = ("secret-mask: {names}: hidden in this output. The file or the result itself is unchanged. Use such a value through its variable or its "
        "file without printing it, and leave the hidden text out of an edit. If the value itself has to be on the screen, ask the user.")
LEAKED = ("secret-mask: the output of this failed call holds the value of {names}, and a hook cannot remove it. Do not repeat the value "
          "anywhere. Tell the user that it is in the transcript now and should be renewed.")
LOST = ("secret-mask: this text has the mask [hidden: {name}], and {path} does not: there the mask stands for a real value, which would be lost. Change "
        "the other lines with Edit and leave this one as it is. If the file should really hold these words, add them with Edit.")
UNREAD = f"secret-mask: {LIST} cannot be read, so the files in it are not protected. Tell the user."
LEFT = "secret-mask: the stored copy of this output, {path}, could not be cleaned ({why}). It may hold secrets: do not print it, and tell the user."


def load_guard():
    spec = importlib.util.spec_from_file_location("secret_file_guard", Path(__file__).with_name("secret-file-guard.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- the values this machine knows ----

def decode(raw):
    """UTF-8, or UTF-16 as Windows PowerShell writes it, with or without its mark. A damaged file must not stop the rest."""
    kind = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le" if raw[1:2] == b"\0" else "utf-16-be" if raw[:1] == b"\0" else "utf-8-sig"
    return raw.decode(kind, "replace")


def worth_hiding(value):
    """False for what may be ordinary text: hiding it everywhere would damage harmless output."""
    if len(value) < 8 or "EXAMPLE" in value or HARMLESS.match(value):
        return False
    letters, digits, others = (re.search(p, value) for p in ("[A-Za-z]", r"\d", r"[^\w\s.,:/-]"))
    if digits or letters and others or random_letters(value):
        return True
    return value.lower() != value != value.upper() and (len(value) >= 16 or not WORDS.fullmatch(value))


def random_letters(value):
    """12 or more letters that are no words: the app passwords of Google, Microsoft and Apple (abcd efgh ijkl mnop) have neither digits nor capitals."""
    if not re.fullmatch("[A-Za-z _.-]+", value) or len(re.sub("[ _.-]", "", value)) < 12 or len(set(value)) < 7:
        return False
    pairs = [word[n:n + 2] for word in re.split("[ _.-]", value.lower()) for n in range(len(word) - 1)]
    return sum(pair in PAIRS for pair in pairs) < 0.35 * len(pairs)


def looks_random(value):
    return len(value) >= 16 and bool(re.search("[A-Za-z]", value) and re.search(r"\d", value)) and not WORDS.fullmatch(value) and worth_hiding(value)


def random_run(text):
    """Whether a run of 40 or more characters is a part of a key: a path has them too."""
    return all(re.search(c, text) for c in ("[A-Z]", "[a-z]", r"\d")) and not WORDS.fullmatch(text)


def level(guard, name):
    """What a name says about its value:
    PASSWORD  DB_PASS, jira.password: a person may have chosen it, so it can be a word with a number;
    SURE      authToken, api.key, //host/:_authToken: it ends in a secret word;
    INSIDE    TOKEN_PROD, JWT_AUDIENCE, credentials.region: the word stands before another one or only in the name above it."""
    words = [w for w in re.split(r"[./:]+", name) if w.strip("_-")][-2:]
    if not guard.LOOKS_SECRET.search("_".join(words)):  # wider than all the rest, and quick on a short name
        return None
    words = [re.sub(r"(?<=[a-z0-9])(?=[A-Z])|-", "_", w).upper().strip("_") for w in words]
    for word in (words[-1], "_".join(words)):
        found = guard.SECRET_VAR.fullmatch(word)
        if guard.secret_var(word) or re.fullmatch(r"(.*_)?(PASS|PWD|KEY_DATA)", word):
            if re.search("PASS|PWD", word):
                return None if ABOUT_PASSWORDS.fullmatch(word) else PASSWORD
            tail = found.group(found.re.groups) if found and not guard.SECRET_VAR_UPPER.fullmatch(word) else None  # its last group
            return INSIDE if tail and not re.fullmatch(r"_\d+", tail) else PASSWORD if "SECRET" in word else SURE
    return INSIDE if "TOKENS" in words else None  # mostly a number of tokens, but here is a text


def is_secret(guard, name, value):
    if not worth_hiding(value):  # first, because it is quicker
        return False
    kind = level(guard, name)
    if kind == SURE:
        return len(value) >= 16 or not WORDS.fullmatch(value) or random_letters(value)
    return kind == PASSWORD or kind == INSIDE and looks_random(value)


def from_url(text):
    return text if "%" not in text else re.sub(rb"%([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]), text.encode("utf-8", "surrogatepass")).decode("utf-8", "replace")


def sign(char, size, before=BACKSLASHES):
    """A pattern for a run of one character that programs write in several ways: with backslashes before it (JSON, PHP, a shell), twice ($$ of Docker
    Compose, '' of YAML), as %2F, \\u002f, \\x2f, &#47; or &amp;. before: the backslashes that belong to it."""
    code, utf8, utf16 = ord(char), char.encode("utf-8", "surrogatepass"), char.encode("utf-16-be", "surrogatepass")
    ways = ["".join(f"%(?:25){{,2}}{b:02x}" for b in utf8), "".join(rf"{BACKSLASHES if n else before}x{b:02x}" for n, b in enumerate(utf8)), f"{before}x{code:02x}",
            "".join(f"{BACKSLASHES if n else before}u{utf16[n]:02x}{utf16[n + 1]:02x}" for n in range(0, len(utf16), 2)), rf"&\#(?:0*{code}|x0*{code:x});"]
    ways += [f"&{ENTITY[char]};"] if char in ENTITY else [before + LETTER[char]] if char in LETTER else [r"\+"] if char == " " else []
    coded = f"(?i:{'|'.join(ways)})"
    if char == "\\":
        return f"{coded}{{{size}}}"
    twice = {"'": r"'\\''|'\"'\"'|''|", '"': '""|', "$": r"\$\$|", "%": "%%|"}.get(char, "") if size == 1 else ""
    some = r"\\{,8}" if before else ""
    return f"(?:{coded}|{twice}{some}{re.escape(char)}){{{size},{size if size == 1 else 2 * size}}}"


def spelled(value):
    """A pattern for a value in any spelling, in which only a letter, a digit, _ . and - stand for themselves. For an odd value, whose pattern would take
    seconds or minutes, only a list of the usual spellings."""
    parts = re.findall(rf"({PLAIN})|((.)\3*)", value, re.S)
    if len(value) > 2000 or len(parts) > 120 or sum(char in "'\"" for _, _, char in parts) > 16:
        in_url = "".join(c if re.match(PLAIN, c) else "".join(f"%{b:02X}" for b in c.encode("utf-8", "surrogatepass")) for c in value)
        return [json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1], in_url]
    out = ""
    for n, (plain, run, char) in enumerate(parts):
        after, after_run, after_char = parts[n + 1] if n + 1 < len(parts) else ("", "", "")
        if plain or char != "\\":
            out += re.escape(plain) or ("" if n and parts[n - 1][2] == "\\" else sign(char, len(run)))
        else:  # a run of raw backslashes takes those of the next sign too: with two patterns that both can take them the time would multiply
            coded, raw = sign(char, len(run)), rf"\\{{{len(run)},{16 * len(run)}}}"
            rest = sign(after_char, len(after_run) - 1) if len(after_run) > 1 else ""
            out += f"(?:{coded}{sign(after_char, 1)}|{raw}{sign(after_char, 1, '')}){rest}" if after_char else f"(?:{coded}|{raw})"
    return re.compile(out)


def leaves(node, name=""):
    """(name, text) of every text in a JSON document; the name holds the keys on the way to it, in ["--token", "x"] the option before it."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from leaves(value, f"{name}.{key}" if name else key)
    elif isinstance(node, list):
        for before, value in zip([None, *node], node):
            yield from leaves(value, before if isinstance(before, str) and before.startswith("-") else name)
    elif isinstance(node, str):
        yield name, node


def unquoted(text):
    """A value as the file has it, and as a program reads it: \\" and \\' in most languages, '' in YAML, $$ in Docker Compose."""
    inner = text[1:-1] if len(text) > 1 and text[0] in "'\"" and text[0] == text[-1] else text
    return dict.fromkeys((inner, re.sub(r"\\(.)", r"\1", inner), inner.replace("''", "'"), inner.replace("$$", "$")))


def pairs(text):
    """(name, value) from a configuration file: JSON, lines NAME=value or name: value with the name of their block, XML <name>value</name>, PHP
    define('NAME', 'value') and 'name' => 'value', .netrc, .pgpass, a private key, or one bare token. Anything else in a line with name=value in it
    counts too."""
    try:
        yield from leaves(json.loads(text))
        return
    except (ValueError, RecursionError):
        if len(text) > MAX_TEXT:
            return
    if re.match(r"\s*(?:[{\[]|/[/*])", text):
        try:
            yield from leaves(json.loads(JSON_EXTRAS.sub(lambda m: m[1] or "", text)))
            return
        except (ValueError, RecursionError):
            pass
    if re.fullmatch(r"\s*[^\s=:]{8,4096}=*\s*", text):
        yield "token", text.strip()
    parts = re.split(KEY_MARK, text)
    yield from (("private_key", mark + key) for mark, key in zip(parts[1::2], parts[2::2]) if "BEGIN" in mark)
    if "</" in text:
        import html  # takes longer to load than most files to read
        yield from ((name, v) for name, value in re.findall(r"<([\w.:-]+)>([^<>]+)</", text) for v in dict.fromkeys((value, html.unescape(value))))
    yield from ((name, v) for name, value in re.findall(rf"""['"]([\w.-]+)['"]\s*(?:,|=>)\s*({QUOTED})""", text) for v in unquoted(value))
    blocks = []  # (indent, name) of the blocks that this line is in
    for line in text.splitlines():  # comments too: a secret that is switched off is still one
        body = line.lstrip()
        if body[:1] == "{":  # one document per line
            try:
                yield from leaves(json.loads(body))
                continue
            except (ValueError, RecursionError):
                pass
        if body and body[0] not in "#;":
            indent = len(line) - len(body) + (body[:2] == "- ")  # `- x` may stand below the first letter of its block
            while blocks and blocks[-1][0] >= indent:
                blocks.pop()
        m, inside = LINE.match(line), blocks[-1][1] + "." if blocks else ""
        value = re.sub(r"^!!?\w+\s+", "", (m.group(3) if m else body[2:] if inside and body[:2] == "- " else "").strip())  # a YAML tag; glab writes `token: !!null glpat-...`
        if value:
            quoted = re.match(QUOTED, value)
            yield from (((inside + (m and (m.group(1) or m.group(2)) or "")).strip("."), v) for v in unquoted(quoted.group() if quoted else re.split(r"\s#", value)[0].rstrip(" \t,;")))
        if OPENS.fullmatch(line):
            blocks.append((indent, inside + OPENS.fullmatch(line).group(1)))
        elif SECTION.fullmatch(body):
            blocks = [(-1, SECTION.fullmatch(body).group(1))]
        yield from INNER.findall(line)
        yield from (("password", "".join(word)) for word in LOGIN.findall(line))
        if re.match(r"https?://[^\s@]+@\S+$", line):  # .git-credentials
            yield "password", line


def secrets_in(guard, items):
    """(value, name) for the pairs (name, value) that hold a secret: a value under a secret name, a password in a URL, the lines of a private
    key, and the same inside a value that is JSON or has options of its own."""
    for name, value in items:
        if "PRIVATE KEY" in value:
            yield from ((line, name) for line in re.split(LINE_END, value) if re.fullmatch(r"[A-Za-z0-9+/]{40,}=*", line))
            continue
        if value[:1] in ("{", "["):
            try:
                yield from secrets_in(guard, leaves(json.loads(value), name))
                continue
            except (ValueError, RecursionError):
                pass
        url = "://" in value and URL.match(value)
        if url:
            user, password, path = (from_url(x or "") for x in url.groups())
            if worth_hiding(password):
                yield password, name
            elif level(guard, name):  # a webhook: the secret is a part of the path
                yield from ((part, name) for part in (user, *re.split("[/?&=#;]", path)) if looks_random(part))
        else:
            word = re.sub(r"(?i)^(?:bearer|basic|token|apikey)\s+(?=\S+$)", "", value)
            if is_secret(guard, name, word):
                yield word, name
                continue
        if "=" in value or ":" in value:
            yield from ((v, n) for n, v in INNER.findall(value) if is_secret(guard, n, v))


def covered_in(guard, folder):
    """The secrets files directly in a folder. This runs after every call: in a folder with thousands of files only the usual names count,
    and SECRET_NAME, the quick test, comes first."""
    try:
        names = [e.name for e in itertools.islice(os.scandir(folder), MANY)]
    except OSError:
        return
    yield from (folder / n for n in (names if len(names) < MANY else guard.GLOB_NAMES) if guard.SECRET_NAME.fullmatch(n) and guard.covered(n))


def windows_paths(command):
    """C:\\Users and Git Bash's /c/Users as C:/Users: shlex would take a backslash away."""
    return re.sub(r"(?<![\w./])(?<!\b[A-Za-z]:)/([A-Za-z])(?=/)", r"\1:", command.replace("\\", "/"))


def expand(text):
    """~, $NAME and ${NAME}, also as PowerShell writes them: $env:NAME, and a $HOME that is not in the environment. The home folder of another
    user stays as it is: os.path.expanduser would ask the system for every word that begins with ~."""
    text = re.sub(r"^~(?=[\\/]|$)|\$(?:HOME\b|\{HOME\})", lambda m: str(HOME), re.sub(r"(?i)\$(\{?)env:", r"$\1", text))
    try:
        return os.path.expandvars(text)
    except ValueError:  # half of a character in a name
        return text


def strings(node):
    """Every text in an object, the names of its fields too."""
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from strings(value)
    elif isinstance(node, list):
        for x in node:
            yield from strings(x)


def matches(path):
    """The files and folders that a path stands for; with *, ? or [ in more than two of its folders none, because that would walk the whole disk."""
    try:
        if os.path.exists(path) or not re.search(r"[*?\[]", path):  # a folder can be called [id]
            return [path]
        return list(itertools.islice(glob.iglob(path), MANY)) if len(re.findall(r"[*?\[][^\\/]*(?=[\\/])", path)) <= 2 else []
    except (OSError, ValueError):
        return []


def words_in(call):
    """What can be a path in a tool call: every text in it, and its words, as a shell splits them and as they stand between other signs. Of a very
    long text, such as the task of a subagent, only the start."""
    for text in strings({name: value for name, value in call.items() if name not in WRITTEN}):
        command = text is call.get("command")
        text = text[:200_000 if command else 20_000]
        text = windows_paths(text) if os.name == "nt" else text
        yield text
        if command:
            shell = shlex.shlex(text, posix=True, punctuation_chars=True)
            shell.whitespace_split, shell.commenters = True, ""
            try:
                yield from shell
            except ValueError:  # a quote without its end, as in the text of a heredoc
                pass
        yield from re.split(r"[\s'\"`;|&()<>=,]+", text)


def as_path(word):
    """A word as a path, or as a pattern for one: * for {a,b} and for a variable that only the command knows. No host: Windows would ask the network
    for //example.com/x."""
    word = re.sub("^(?:file://|-[A-Za-z])(?=[/~$])", "", word)  # make -C/x
    if "://" in word or word[:2] in ("//", "\\\\") or len(word) > 4096:
        return ""
    word = re.sub(r"\$\{?\w+\}?", "*", expand(re.sub(r"\{[^{}]*,[^{}]*\}", "*", from_url(word))))
    return word if re.search(r"\w|\.\.", word) else ""


def mentioned(guard, call, seen, folder):
    """(folders, files): the folder of the session, those that a call names, and those of the secrets files that its output names. Every secrets
    file in them counts, so the hook need not understand the command: cd, a variable, {a,b}.env, an option of some program."""
    names = dict.fromkeys(as_path(part) for word in words_in(call) for part in (word, *re.split("[=:@]", word)))  # --env=a/b  HEAD:a/b  -d @a/b
    printed = (x.replace("\\", "/") for x in dict.fromkeys(PRINTED.findall(seen)))
    printed = [x for x in printed if (guard.SECRET_NAME.fullmatch(x.rpartition("/")[2]) or guard.SECRET_PATH.search(x)) and guard.covered(x)]
    folders, files = {folder: None}, {}
    end = time.monotonic() + 2  # a command can be a book, and a folder slow
    for name in filter(None, names):  # a folder counts from every one that was named before it: cd a && cd b
        for place in [folder] if os.path.isabs(name) else list(folders)[:40]:
            for path in dict.fromkeys((name, re.sub(r"[\\/][^\\/]*$", "", name))):
                folders.update((Path(p), None) for p in matches(str(place / path)) if os.path.isdir(p))
        if time.monotonic() > end or len(folders) > 100:
            break
    end = time.monotonic() + 2
    for name in (*(x for x in names if x and guard.covered(x)), *printed[:200]):
        for place in [folder] if os.path.isabs(name) else list(folders)[:40]:
            files.update((Path(p), None) for p in matches(str(place / name)))
        if time.monotonic() > end:
            break
    return folders, files


def sources(guard, call, seen, folder):
    """Every file whose secrets this machine must not show, each once."""
    listed = decode(LIST.read_bytes()).splitlines() if os.access(LIST, os.R_OK) else []
    named, files = mentioned(guard, call, seen, folder)
    places = dict.fromkeys(p for place in named for p in (place, *place.parents))
    home = glob.escape(str(HOME))
    logins = [Path(p) for name in LOGIN_FILES for p in glob.glob(f"{home}/{name}")]
    folders = [HOME, *map(Path, glob.glob(f"{home}/.*/") + glob.glob(f"{home}/.config/*/"))]
    folders += [p for place in places for p in (place, place / ".claude")]
    return dict.fromkeys([*(f for f in logins if f.parent.name != ".ssh" or guard.covered(f.as_posix())), *(place / ".mcp.json" for place in places),
                          *(f for place in dict.fromkeys(folders) for f in covered_in(guard, place)),
                          *(Path(p) for w in listed if w.strip() for p in matches(expand(w.strip()))), *files])


def in_file(guard, path):
    try:
        if path.is_file() and path.stat().st_size <= MAX_SIZE:
            return [(v, n or path.name) for v, n in secrets_in(guard, pairs(decode(path.read_bytes())))]
    except OSError:
        pass
    return []


def templates(path):
    """.env.example for .env, and credentials.example.json for credentials.json."""
    return {path.with_name(n) for end in (".example", ".sample", ".dist", ".template") for n in (path.name + end, path.stem + end, path.stem + end + path.suffix)}


def known(guard, call, seen, folder):
    """{value: name} for every secret value, the longest first, because one can hold another."""
    found, public = list(secrets_in(guard, ((n, v) for n, v in os.environ.items() if n != "PWD"))), {}  # PWD: the folder
    for path in sources(guard, call, seen, folder):
        here = in_file(guard, path)
        found += here
        for template in templates(path) - public.keys() if here else ():  # .env, .env.test and .env.stage share one
            public[template] = {v for v, _ in in_file(guard, template)}
    public = set().union(*public.values())
    values = {}
    for value, name in found:
        if value not in public:
            values.setdefault(value, name)
    return dict(sorted(values.items(), key=lambda item: -len(item[0])))


# ---- hiding ----

def picture(text):
    """Whether the whole text is one block of base64. One in some thousand screenshots has the form of a token by chance, and a mask in it would
    break the picture."""
    end = re.match(r"(?:data:[\w/+.-]+;base64,)?[A-Za-z0-9+/]*", text).end()
    return end > 1000 and not text[end:].strip("=\r\n")


class Mask:
    def __init__(self, values):
        self.known = self.values = values
        self.runs = {value: sorted(re.findall(PLAIN, value), key=len, reverse=True) for value in values}  # what stands in every spelling of it
        self.kinds, self.names, self.spelled, self.marks = TOKENS, [], {}, {}

    def only(self, text):
        """Forget what this text cannot hold. The answer of an MCP server can have some hundred thousand short texts, and each would go through all."""
        self.values = {value: name for value, name in self.values.items() if self.may_hold(text, value)}
        self.kinds = [kind for kind in TOKENS if any(s in text for s in kind[0].split())]
        return self

    def may_hold(self, text, value):
        """Whether all letters and digits of the value are in the text. Quick, and nearly always the last word."""
        return len(value) <= len(text) and all(run in text for run in self.runs[value])

    def hide(self, text, value, name):
        """The text without the value in any spelling. Every line keeps its number."""
        if value in text:
            text = text.replace(value, self.named(name) + "\n" * value.count("\n"))
        if self.runs[value] == [value]:
            return text
        if value not in self.spelled:
            self.spelled[value] = spelled(value)
        if isinstance(self.spelled[value], list):
            for form in self.spelled[value]:
                text = text.replace(form, self.named(name)) if form in text else text
            return text
        return self.spelled[value].sub(lambda m: self.named(name) + "\n" * m.group().count("\n"), text)

    def text(self, text):
        """The text with a mask in place of every secret; self.names collects what was found."""
        if "PRIVATE KEY" in text:  # first: a known value could cover the mark that shows where the key is
            parts = re.split(KEY_MARK, text)
            for n in range(0, len(parts), 2):
                if n and "BEGIN" in parts[n - 1]:
                    parts[n] = self.key(parts[n][:KEY_SIZE]) + parts[n][KEY_SIZE:]
                elif n + 1 < len(parts) and "END" in parts[n + 1]:
                    parts[n] = parts[n][:-KEY_SIZE] + self.key(parts[n][-KEY_SIZE:], from_end=True)
            text = "".join(parts)
        for value, name in self.values.items():
            if self.may_hold(text, value):
                text = self.hide(text, value, name)
        for starts, form, name in () if picture(text) else self.kinds:
            if any(s in text for s in starts.split()):
                text = re.sub(form, lambda m: self.token(m, name), text)
        return text

    def token(self, m, name):
        free = BEFORE_A_TOKEN.search(m.string[max(0, m.start() - 16):m.start()])
        return self.mark(name) if free and worth_hiding(m.group().split(":", 1)[-1]) else m.group()

    def key(self, text, from_end=False):
        """Hide the lines of a private key at the start or the end of a text. Each has 40 characters or more, except the last one. Anything may
        stand before them in the line: a number, a file name, the date of a log. Before the first one there may be others (Proc-Type: ...)."""
        lines = re.split(LINE_END, text)
        if len(lines) == 1:
            lines = re.split(r"(\s+)", text)
        body, short, others = [], None, 0
        for n in (range(len(lines) - 1, -1, -2) if from_end else range(0, len(lines), 2)):
            runs = [m.span() for m in re.finditer(r"[A-Za-z0-9+/]{40,}=*", lines[n]) if random_run(m.group())]
            if runs:
                body.append((n, *runs[-1]))
            elif lines[n].strip() and body:
                short = n if short is None else short
                break
            elif lines[n].strip() and n != len(lines) - 1:  # that one is what stands before the end mark in its own line
                others += 1
                short = n if from_end else None
                if others > (1 if from_end else 12):
                    break
        if not body:
            return text
        if short is not None:  # the last line of the key begins like the one next to it: "  27<tab>", "key.pem:27:"
            n, start, _ = max(body)
            before = "".join(r"\d+" if x.isdigit() else r"\s+" if x.isspace() else re.escape(x) for x in re.findall(r"\d+|\s+|[^\d\s]+", lines[n][:start].lstrip()))
            m = re.fullmatch(r"\s*" + before + r"([A-Za-z0-9+/]+=*)[^\w+/=]*", lines[short])
            if m:
                body.append((short, *m.span(1)))
        first = min(body)
        for n, start, end in body:
            lines[n] = lines[n][:start] + (self.mark("private key") if n == first[0] else "") + lines[n][end:]
        return "".join(lines)

    def named(self, name):
        """The mask for a known value. Its name is made from what stands in a file, so it can hold another value: that of an address with a password."""
        if name not in self.marks:
            clean = name
            for value in self.known:
                clean = clean.replace(value, "_")
            clean = ".".join(re.split(r"[?&@\s]", clean)[-1].split(".")[-2:])
            clean = re.sub(r"[A-Za-z0-9]{16,}", lambda m: "..." if looks_random(m.group()) else m.group(), clean)  # a key as a name
            self.marks[name] = re.sub(r"[^\w./-]", "_", clean)[-60:]
        return self.mark(self.marks[name])

    def mark(self, name):
        if name not in self.names:
            self.names.append(name)
        return f"[hidden: {name}]"

    def walk(self, node):
        """The same structure: Claude Code drops a changed output of another shape."""
        if isinstance(node, str):
            return self.text(node)
        if isinstance(node, list):
            return [self.walk(x) for x in node]
        if not isinstance(node, dict):
            return node
        out = {}
        for key, value in node.items():
            key = self.text(key)
            while key in out:  # two secrets as names of fields
                key += "'"
            out[key] = self.walk(value)
        return out


def stored_copy(mask, path):
    """Claude Code keeps a long output in a file of its own next to the transcript. Returns what to tell if that file stays as it is."""
    path = Path(path)
    if "tool-results" not in path.parts or not path.is_file():
        return ""
    try:
        if path.stat().st_size > MAX_SIZE:
            return LEFT.format(path=path, why="too big")
        old = path.read_bytes()
        new = mask.text(old.decode("utf-8", "surrogateescape")).encode("utf-8", "surrogateescape")
        if new != old:
            path.write_bytes(new)
    except OSError as e:
        return LEFT.format(path=path, why=type(e).__name__)
    return ""


def lost_value(call):
    """The answer to a Write that would replace a value in a file by its mask. It need not know the value, only that the file has no such mask."""
    path, masks = Path(call.get("file_path") or ""), set(re.findall(r"\[hidden: ([\w./ -]{1,80})\]", str(call.get("content") or ""))) - {"NAME"}
    if masks and path.is_file():
        old = decode(path.read_bytes())
        for name in sorted(masks):
            if f"[hidden: {name}]" not in old:
                return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": LOST.format(name=name, path=path)}}
    return None


def answer(data):
    """What to print for this event, or None."""
    event, call = data.get("hook_event_name"), data.get("tool_input") or {}
    if event == "PreToolUse":
        return lost_value(call)
    if re.match(r"\s*SECRET_GUARD_OFF=1\s", str(call.get("command") or "")):
        return None
    failed = event == "PostToolUseFailure"
    old = data.get("error" if failed else "tool_response")
    seen, left = "\n".join(strings(old)), "" if os.access(LIST, os.R_OK) or not LIST.exists() else UNREAD
    if not seen.strip():
        return None
    mask = Mask(known(load_guard(), call, seen, Path(data.get("cwd") or os.getcwd())))
    if isinstance(old, dict) and old.get("persistedOutputPath") and not str(data.get("tool_name")).startswith("mcp__"):  # an MCP server writes what it likes
        left += stored_copy(mask, old["persistedOutputPath"])  # before only(): the file holds more than this output
    new = mask.only(seen).walk(old)
    names = ", ".join(mask.names)
    if failed and names:
        text = f"secret-mask: a failed {data.get('tool_name')} call printed the value of {names}. It is in the transcript now; renew it."
        return {"systemMessage": text, "hookSpecificOutput": {"hookEventName": event, "additionalContext": LEAKED.format(names=names)}}
    special = {"updatedToolOutput": new} if names else {}
    if names or left:
        special["additionalContext"] = " ".join(x for x in (names and NOTE.format(names=names), left) if x)
    return {"hookSpecificOutput": {"hookEventName": event, **special}} if special else None


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        result = answer(json.load(sys.stdin))
    except Exception as e:
        # Only the kind of the error: its text can hold a value.
        print(f"secret-mask: failed ({type(e).__name__}); this output was NOT checked for secrets", file=sys.stderr)
        sys.exit(1)
    if result:
        print(json.dumps(result))


if __name__ == "__main__":
    main()
