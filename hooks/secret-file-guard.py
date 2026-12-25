#!/usr/bin/env python3
"""PreToolUse guard: do not print a secrets file or a secret variable into the transcript.

WHY: an agent that explores a project runs `cat` on whatever looks relevant, a credentials file included, and the
values then sit in the session transcript and in everything built from it. A rule in the instructions ("never
print secrets") is only a request to the model. This hook is not.

How it decides: it splits the command line as a shell does (quotes, pipes, loops, $(...), heredocs) and
follows what flows from command to command: the content of a covered file, the value of a secret variable, or
only the name of a covered file, which `xargs cat`, a loop or `cat $(find ...)` can open. It denies the call
when content or a value reaches the screen. A file name in a search pattern or in a commit message is not a
read; output that goes to a variable, a file or a command that does not print its input is not on the screen.
The first version matched regexes against the raw text: it blocked `grep '\\.env' notes.md | head` and let
`for f in .env; do cat "$f"; done` through.

Covered files (SECRET_NAME, SECRET_PATH): .env and its variants (.env.local, prod.env, .envrc; not
.env.example and other templates), credentials.json, settings.local.json, secrets.yaml, *.pem, *.key,
*.tfvars, *.tfstate, private SSH keys, the login files of common tools (.netrc, .npmrc, .aws/credentials, ...),
the MCP configuration files that hold tokens inline (.claude.json, claude_desktop_config.json; not .mcp.json,
which is made to be shared and names variables instead), and shell profiles (.zshrc): people export tokens there.
Covered variables (SECRET_VAR): names such as GITHUB_TOKEN, DB_PASS, API_KEY, DATABASE_URL, and in the same
command every variable that was filled from a covered file. Also a listing of the whole environment, and
commands that print a stored token or a resolved configuration (TOKEN_COMMAND, Judge.configuration).
Allowed on a covered file: names without values (`cut -s -d= -f1 .env`, `grep DB_ .env | sed 's/=.*//'`,
`jq keys`), one setting whose name does not look secret (`grep '^DB_HOST=' .env`, `jq -r .url`), counting,
and reading a value into a variable. `sed 's/=.*//' .env` alone is not enough: a private key in the file has
lines without a `=`.

It guards against the common accident and is not a sandbox. It knows commands, files and variables from lists,
and such lists are never complete. Known limits: a command that reads a whole folder with such a file in it
(`grep -r x .`, `git diff`, `ls | xargs cat`), a copy of a covered file under another name, a script or code that
opens a file itself, `set -x`, error messages (jq and `export` show a value they cannot use), a command name in a
variable, a tool that is not listed here (`vim -c`, `curl file://`), a token inside a URL (`git remote -v`), cookies
of a login, a shell history, and a line it cannot split, which falls back to a coarse check. The PowerShell part is written from the
documentation and was never run on Windows. Add a real accident to checks/test_secret_guard.py first, then here.

Bypass, only when the user asked to see a value: start that command with `SECRET_GUARD_OFF=1 ` (bash and zsh).
It covers one pipeline. The deny message does not name it on purpose: a blocked agent should ask, not switch
the check off.

Portable: Python 3.9 or later, standard library only; paths with / or \\ both match, so it works on macOS,
Linux and Windows (Git Bash or PowerShell). Wire it for the tools Bash|Read|Grep|PowerShell. A hook for Bash also
gets the commands of the Monitor tool (Claude Code 2.1.314 or later), so Monitor needs no entry of its own. Wired with
`onFailure: "block"` (settings.portable.json, needs Claude Code 2.1.295 or later), a crash, a timeout, a
missing interpreter or an unparsable payload (exit 1) blocks the call instead of letting it through
unchecked. The flip side: a guard that crashes on every call blocks every Bash/Read/Grep call, so edit it
through a copy (see README) and, if it is already broken, start Claude Code once with
--settings '{"disableAllHooks": true}' to repair it.
"""
import copy
import fnmatch
import json
import re
import sys

# ---- what is secret ----

SECRET_NAME = re.compile(
    r"[\w.-]*(credentials|creds)\.(json([.~_-].*)?|ya?ml|toml)|settings\.local\.json|[\w.-]*\.env(rc|[._~-].*)?"
    r"|([\w.-]+[._-])?secrets?([._-](prod|dev|stag|test|local|qa|live)\w*)?\.(ya?ml|json|toml)|\.secrets|client_secrets?[\w.-]*\.json"
    r"|[\w-]*(service-?account|firebase-adminsdk)[\w-]*\.json|(token|auth|local\.settings)\.json|id_(rsa|dsa|ecdsa|ed25519)(?!.*\.pub$).*"
    r"|.+\.(pem|key|p8|ppk|tfvars(\.json)?|tfstate(\.backup)?)|[._]netrc|\.(npmrc|pypirc|pgpass|pg_service\.conf|my(login)?\.cnf|sentryclirc"
    r"|git-credentials|vault-token|s3cfg|boto|dev\.vars)|rclone\.conf|wp-config\.php|([\w.-]*[._-])?kubeconfig([._-].*)?"
    r"|\.(zshrc|zshenv|zprofile|zlogin|bashrc|bash_profile|profile)|\.claude\.json|(claude_desktop|mcp)_config\.json", re.I)
SECRET_PATH = re.compile(
    r"(^|/)(\.(aws|cargo|gem)/credentials[^/]*|\.docker/config\.json[^/]*|\.kube/config[^/]*|gh/hosts\.yml|glab-cli/config\.yml|run/secrets/[^/]+"
    r"|proc/[^/]+/environ|(\.claude|(?-i:Claude))/[^/]*\*[^/]*\.json|\.ssh/(?!config|known_hosts|authorized_keys|allowed_signers|[^/]*\.pub$)[^/]+"
    r"|\.aws/(\*|sso/cache/[^/]+)|\.m2/settings\.xml|\.gradle/gradle\.properties|gcloud/legacy_credentials/.+|huggingface/token)$", re.I)
# Lines NAME=value: a filter can cut the values off.
PAIRS_NAME = re.compile(r"[\w.-]*\.env(rc|[._~*?-].*)?|\.dev\.vars|environ|(\.(?:zshrc|zshenv|zprofile|zlogin|bashrc|bash_profile|profile))", re.I)
NOT_SECRET = re.compile(
    r"(^|[._-])(example|sample|dist|template|tmpl|schema)([._-]|$)|\.env\.defaults?$|\.(mdx?|py|rb|go|rs|java|nix|html|vue|[cm]?[jt]sx?)$"
    r"|(^|[._-])(public([._-]?key)?|pubkey|pub)\.(pem|key)$|(^|[._-])(ca|cacerts?|crt|csr|certs?|certificates?|chain|fullchain|bundle|dhparams?)\.pem$"
    r"|(^|[._-])(check|detect|scan|find|sealed|external|encrypted|enc)[._-]secrets?\b|^http-client\.env\.json$", re.I)
NOT_SECRET_PATH = re.compile(r"(^|/)((locales?|lang|i18n|translations?|messages|fixtures?|openapi)/.*(auth|token)\.json"
                             r"|templates/[^/]*secrets?\.ya?ml|\.github/workflows/[^/]+)$", re.I)
# A glob such as settings*.json or .e* counts when it can match one of these.
GLOB_NAMES = (".env .env.local credentials.json settings.local.json secrets.yaml secrets.json id_rsa id_ed25519 .netrc .npmrc .zshrc .bashrc"
              " claude_desktop_config.json").split()
# `claude*` matches that last one, but not in a folder of a project: a relative path without a variable (x), whose last folder is not the app's.
IN_PROJECT = re.compile(r"(\./)?(?!(.*/)?x/)([ .-]*\w[\w .-]*/)+(?<!claude/)claude\*", re.I)

SECRET_VAR = re.compile(
    r"(\w*_)?(\w*(TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE)|SECRETS|PASSWORDS|COOKIE|CREDENTIALS?|CREDS|JWT|DSN|(API|ACCESS|AUTH)_?(KEY|TOKEN)S"
    r"|(API|ACCESS|PRIVATE|SSH|SIGNING|ENCRYPTION|MASTER|AUTH)_?KEY|(DB|DATABASE|MYSQL|POSTGRES|PG|REDIS|SMTP|MAIL|FTP|SSH|ADMIN|ROOT)_?PASS)\d*(_\w*)?", re.I)
SECRET_VAR_UPPER = re.compile(r"([A-Z0-9_]+_)?(PAT|AUTH|AUTH_HEADER|AUTHORIZATION|CONNECTION_STRING|CUSTOM_(HEADERS?|USER_AGENT))|[A-Z0-9_]+_(PASS|PWD|KEY|WEBHOOK)"
                              r"|([A-Z0-9_]+_)?(DATABASE|DB|REDIS|MONGO\w*|POSTGRES\w*|MYSQL|AMQP|RABBITMQ|BROKER|WEBHOOK)_UR[IL]")
ABOUT_A_SECRET = re.compile(
    r".*_(COUNT|TOTAL|SUM|MAX|MIN|USED|USAGE|LIMIT|BUDGET|COST|RATIO|FILE|PATH|DIR|NAME|LEN|LENGTH|SIZE|DOMAIN|UR[IL]|HOST|ENDPOINT|TTL"
    r"|TYPE|STATUS|VERSION|ENV|EXPIR\w*|HELPER|REGEX|PATTERN|ON|OFF|ENABLED|DISABLED|REQUIRED|ARN|HEADER|JAR|SOURCE|SCOPES?|ISSUER)"
    r"|(HAS|USE|IS|NO|SKIP|NEEDS?)_\w+|(NEXT|MAX|MIN|NUM|PAGE|EOS|BOS|PAD)_TOKEN|(\w+_)?TOKEN_ID", re.I)
HARMLESS_KEY = re.compile(r"([A-Z0-9_]+_)?(CACHE|PRIMARY|FOREIGN|SORT|PARTITION|HASH|IDEMPOTENCY|PUBLIC|PUBLISHABLE|ANON|ISSUE|JIRA|PROJECT|TASK|TICKET"
                          r"|OBJECT|GROUP|MAP|INDEX|LOOKUP|CONFIG|REGISTRY|HOT|SHORTCUT)_KEY|(HAS|USE|IS|NO|SKIP|NEEDS?)_\w+")
# Wider: a setting whose value may be shown must not even look secret.
LOOKS_SECRET = re.compile(
    r"(?i)TOKEN|SECRET|PASS|PWD|PAT$|KEY|CRED|COOKIE|AUTH|BEARER|DSN|JWT|CERT|SALT|SIGN|SESSION|WEBHOOK|PROXY|LICEN[CS]E|CONNECTION_?STR|CUSTOM_(HEADER|USER_AGENT)"
    r"|(DATABASE|DB|REDIS|MONGO\w*|POSTGRES\w*|PG|MYSQL|AMQP|RABBIT\w*|BROKER|ELASTIC\w*|CACHE|QUEUE|SMTP|MAIL\w*|REPO\w*|GIT)_?UR[IL]$")


class Reason(str):
    """Why an output is secret, with what is known about it.

    pairs: lines NAME=value, from a .env file or from env, so a filter can cut the values off. done: "grep" when only lines with a certain
    word are left, "cut" when everything after the first `=` is gone. Only both together are safe: a value of several lines, such as a
    private key, has lines without a `=`. mixed: most of it is harmless (docker inspect, php -i, a shell profile), so picking a harmless
    word or field is fine. inherited: from the stdin of the loop or the brackets around a command, which may read a file of its own instead."""

    pairs = mixed = inherited = False
    done = frozenset()

    def but(self, **marks):
        new = Reason(self)
        new.__dict__.update(self.__dict__, **marks)
        return new

    def after(self, step):
        """The same after a grep or a cut; None when nothing secret can be left."""
        done = self.done | {step} if self.pairs else self.done
        return None if len(done) == 2 else self.but(done=done)


FILE, GREP_FILE = Reason("prints a file that often holds secrets"), Reason("prints matching lines of a file that often holds secrets")
VAR = Reason("prints a secret variable")
ENV = Reason("prints the whole environment, which holds tokens and other secrets").but(pairs=True)
STORED = Reason("prints a stored token, or a configuration with its passwords filled in")
GREP_ENV = Reason("prints matching lines of the environment, which holds tokens and other secrets")
HEADERS = Reason("prints the request headers, with a secret in them")


def braces(text):
    """The words that a brace list a{b,c} stands for."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", text)
    if not m or text.count("{") > 5:
        return re.split(r"[{},]", text) if m else [text]
    return [w for part in m.group(1).split(",") for w in braces(text[:m.start()] + part + text[m.end():])]


def covered(word):
    """True when a word of a command names a secrets file; a glob or a brace list counts when it can match one."""
    for path in braces(re.sub(r"\$\{[^}]*\}|\$\w+|\$\(\d*\)", "x", word).replace("\\", "/")):
        name = re.sub(r"\[(.)\]", r"\1", re.split(r"[/:=]", path)[-1].rstrip("."))
        bare, filled = (re.sub(r"\[[^]]*\]|[*?]+", x, name) for x in ("", "x"))
        if path.startswith((":!", ":^", ":(exclude")) or NOT_SECRET.search(bare) or NOT_SECRET_PATH.search(path):  # the first: a git pathspec
            continue
        if SECRET_PATH.search(path) or SECRET_NAME.fullmatch(bare) or SECRET_NAME.fullmatch(filled):
            return True
        if (re.match(r"(\.\w|\w{3})[^*?[]*[*?[]|\*.*(cred|secret)", name) and not IN_PROJECT.fullmatch(path)
                and any(fnmatch.fnmatchcase(n, name.lower()) for n in GLOB_NAMES)):
            return True
    return False


def secret_file(word):
    """The reason when a command opens this word as a file."""
    name = re.split(r"[/\\:=]", word)[-1]
    pairs = PAIRS_NAME.fullmatch(name)
    return FILE.but(pairs=bool(pairs), mixed=bool(pairs and pairs.group(2))) if covered(word) else None


def secret_var(name):
    return len(name) < 100 and bool(SECRET_VAR.fullmatch(name) and not ABOUT_A_SECRET.fullmatch(name)
                                    or SECRET_VAR_UPPER.fullmatch(name) and not HARMLESS_KEY.fullmatch(name))


# ---- splitting a command line ----

KEYWORD = re.compile(r"if|then|elif|else|do|while|until|!|\{|coproc|function|[\w.-]+\(\)")
COMPOUND = {"for": "done", "while": "done", "until": "done", "select": "done", "if": "fi", "case": "esac", "{": "}"}


class Word:
    """One word: its text without quotes, the variables in it as (name, text, how), and its $(...) and <(...) parts by their mark in the text.

    how: True = shows the value, False = only its length or whether it is set, "!" = shows the variable that this one names."""

    def __init__(self, text="", like=None):
        self.text, self.quoted, self.block = text, False, None  # block: a { ... } of PowerShell
        self.vars, self.subs = (like.vars, like.subs) if like else ([], {})


class Stage:
    """One command: its words, or the pipelines inside a ( ... ), { ... }, loop, if or case; what it reads; where its output goes."""

    def __init__(self):
        self.words, self.stdin, self.here, self.group = [], [], [], None
        self.subshell, self.piped = False, False  # the group is a ( ... ); another command reads the output
        self.fd = {"1": "out", "2": "screen"}  # out: to the next command or into $(...); screen: past them; file: not on the screen


class Parser:
    PLAIN = re.compile(r"[^\s\\`'\"$#<>&|;(){}@,]+")
    BRACED = re.compile(r"\$\{([#!]|\([\w@:]*\))?(?:(?:script|global|local):)?((?:env:)?[A-Za-z_]\w*|[0-9@*])(:?\+|\[[@*]\]\}|[@*]\})?", re.I)
    SIMPLE = re.compile(r"\$(?:(?:script|global|local):)?((?:env:)?[A-Za-z_]\w*|[0-9@*])", re.I)
    REDIRECT = re.compile(r"&>>?|>>|>\||>&|>|<<<|<<-?|<&|<>|<")
    HEREDOC = re.compile(r"[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|(\\?)([^\s;&|<>()'\"`]+))")
    HERE_STRING = re.compile(r"@(['\"])[ \t]*\r?\n(.*?)\r?\n\1@", re.S)  # PowerShell
    ARITHMETIC = re.compile(r"\$?\(\((?:[^()\n]|\([^()\n]*\))*\)\)")

    def __init__(self, text, powershell=False):
        self.s, self.i, self.ps, self.escape = text, 0, powershell, "`" if powershell else "\\"
        self.heredocs, self.marks = [], 0

    def sub(self, word, pipelines, kind="$"):
        self.marks += 1
        word.subs[f"{kind}({self.marks})"] = [pipelines]
        word.text += f"{kind}({self.marks})"

    def parse(self, close="", first=None):
        """The pipelines up to `close`, a bracket or the keyword that ends a loop: a list of lists of stages."""
        s, pipelines, stages, stage, word, target = self.s, [], [], Stage(), None, ""
        piped = closed = False
        if first:
            stage.words.append(first)

        def at_start():
            return all(KEYWORD.fullmatch(w.text) or w.text == "time" for w in stage.words) and stage.group is None

        def end_word():
            nonlocal word, target, piped, closed
            done, to, word, target, piped = word, target, None, "", False
            if done is None:
                return
            if to in ("<", "<<<"):
                (stage.stdin if to == "<" else stage.here).append(done)
            elif to:
                fd = {"/dev/stdout": "1", "/dev/fd/1": "1", "/dev/stderr": "2", "/dev/fd/2": "2"}.get(done.text)
                where = stage.fd[fd] if fd else "screen" if done.text == "/dev/tty" or done.text.startswith("<(") else "file"
                stage.fd.update(dict.fromkeys(to, where))
            elif stage.words and stage.words[-1].text == "function" and at_start():
                stage.words.append(Word(done.text.replace("()", "") + "()"))
            elif done.text == "do" and len(stage.words) == 2 and stage.words[0].text == "for" and not self.ps:  # for f do ...; done
                end_pipeline()
                stage.words.append(done)
            elif self.ps or done.quoted or not at_start():
                stage.words.append(done)
            elif done.text == close:
                closed = True
            elif done.text in COMPOUND:
                stage.group = self.parse(COMPOUND[done.text], done)
            else:
                stage.words.append(done)

        def end_stage(pipe=False):
            nonlocal stage, piped
            end_word()
            if stage.words or stage.stdin or stage.here or stage.group is not None:
                stages.append(stage)
            stage.piped = piped = pipe
            stage = Stage()

        def end_pipeline():
            nonlocal stages
            end_stage()
            if stages:
                pipelines.append(stages)
            stages = []

        while self.i < len(s) and not closed:
            c, two = s[self.i], s[self.i:self.i + 2]
            if word is not None and (c.isspace() or c in ";&|)" or c in "<>" and not word.text.isdigit() or self.ps and (
                    c == "}" or c == "{" and word.text != "@" or c == "," and word.text.count("[") == word.text.count("]"))):
                end_word()  # this can open or close a loop, so look at the same character again
            elif c == "\n":
                self.i += 1
                bodies, self.heredocs = self.heredocs, []
                for reader, *heredoc in bodies:
                    reader.here.append(self.heredoc(*heredoc))
                named = stage.group is None and stage.words and re.fullmatch(r"[\w.-]+\(\)", stage.words[-1].text)
                if not piped and not named:  # after `|` or `name()` at the end of a line the pipeline goes on
                    end_pipeline()
            elif c.isspace() or c == "," and self.ps and word is None:  # a, b: two arguments
                self.i += 1
            elif c == close and (c == ")" or self.ps):
                self.i += 1
                closed = True
            elif c == "#" and word is None:
                end = s.find("\n", self.i)
                self.i = len(s) if end < 0 else end
            elif c == self.escape:
                if s[self.i + 1:self.i + 2] in ("\n", "\r"):
                    self.i += 3 if s.startswith("\r\n", self.i + 1) else 2
                    continue
                word = word or Word()
                word.text += s[self.i + 1:self.i + 2]
                self.i += 2
            elif c in "'\"`$" or self.ps and self.HERE_STRING.match(s, self.i):
                word = word or Word()
                self.quoted(word)
            elif two == "<#" and self.ps:  # a comment <# ... #>
                end = s.find("#>", self.i)
                self.i = len(s) if end < 0 else end + 2
            elif two in ("<(", ">(") and not self.ps:
                word = Word()
                self.i += 2
                self.sub(word, self.parse(")"), "<")
            elif c in "<>" or two == "&>":
                fd, word = word.text if word else "", None
                op = self.REDIRECT.match(s, self.i).group()
                self.i += len(op)
                same = re.compile(r"\d|-").match(s, self.i) if op in (">&", "<&") else None
                if same:
                    self.i = same.end()
                    if op == ">&":
                        stage.fd[fd or "1"] = stage.fd.get(same.group(), "file")
                elif op in ("<<", "<<-"):
                    m = self.HEREDOC.match(s, self.i)
                    if m:
                        self.i = m.end()
                        self.heredocs.append((stage, m.group(1) or m.group(2) or m.group(4), not m.group(4) or bool(m.group(3)), op == "<<-"))
                elif op[0] == "<":
                    target = "<<<" if op == "<<<" else "<"
                else:
                    target = "12" if op in ("&>", "&>>", ">&") else fd or "1"
            elif c in ";&|":
                self.i += 2 if two in ("&&", "||", ";;", "|&") else 1
                if two == "|&":
                    stage.fd["2"] = stage.fd["1"]
                if two == "|&" or c == "|" and two != "||":
                    end_stage(pipe=True)
                else:
                    end_pipeline()
            elif c == "(":
                m = self.ARITHMETIC.match(s, self.i)
                if m and not self.ps:
                    self.i = m.end()
                    continue
                self.i += 1
                inner, piped = self.parse(")"), False
                if self.ps:
                    word = word or Word()
                    self.sub(word, inner)
                elif word is None and stage.words and not inner:  # f () { ...; }
                    stage.words[-1].text = stage.words[-1].text.replace("()", "") + "()"
                elif word is None and at_start():
                    stage.group, stage.subshell = inner, True
                elif word is not None and word.text.endswith("="):  # F=(a b)
                    for w in (w for p in inner for st in p for w in st.words):
                        word.text += " " + w.text
                        word.vars += w.vars
                        word.subs.update(w.subs)
                elif word is not None:
                    word.text += "()"
                    if s[self.i:self.i + 1] in ("{", "("):  # f(){ ...; }
                        end_word()
            elif c == "{" and self.ps:
                self.i += 1
                block, table = self.parse("}"), word is not None  # a table @{ ... } is no code
                word = word or Word()
                word.text += "{}"
                if not table:
                    word.block = block
                for w in (w for p in block for st in p for w in st.words) if table else ():
                    word.vars += w.vars
                    word.subs.update(w.subs)
            elif c == ")" or c == "}" and self.ps:
                self.i += 1
                end_pipeline()
            else:
                word = word or Word()
                m = self.PLAIN.match(s, self.i)
                word.text += m.group() if m else c
                self.i = m.end() if m else self.i + 1
        if close == ")" and not closed:
            raise ValueError("unclosed bracket")
        end_pipeline()
        return pipelines

    def quoted(self, word):
        """A quoted part, a variable, $(...) or `...` at the current position; goes into `word`."""
        s, c = self.s, self.s[self.i]
        if c == "@":
            m = self.HERE_STRING.match(s, self.i)
            self.i, word.quoted = m.end(), True
            self.expand(word, m.group(2), m.group(1) == "'")
        elif c == "'" or s.startswith("$'", self.i):
            self.i, word.quoted = self.i + (1 if c == "'" else 2), True
            m = re.compile(r"[^']*" if c == "'" else r"(?:[^'\\]|\\.)*", re.S).match(s, self.i)
            if m.end() >= len(s):
                raise ValueError("unclosed quote")
            word.text += m.group()
            self.i = m.end() + 1
        elif c == '"':
            self.i, word.quoted = self.i + 1, True
            while s[self.i:self.i + 1] != '"':
                if self.i >= len(s):
                    raise ValueError("unclosed quote")
                self.expandable(word)
            self.i += 1
        else:
            self.expandable(word)

    def expandable(self, word, text=re.compile(r"[^\\`\"$]+")):
        """One piece of text in which variables and $(...) count, as between double quotes."""
        s, c = self.s, self.s[self.i]
        if c == self.escape:
            nxt = s[self.i + 1:self.i + 2]
            word.text += nxt if self.ps or nxt in ("$", "`", '"', "\\") else "" if nxt == "\n" else c + nxt
            self.i += 2
        elif c == "`":
            m = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S).match(s, self.i)
            if not m:
                raise ValueError("unclosed quote")
            self.sub(word, Parser(re.sub(r"\\([`$\\])", r"\1", m.group(1))).parse())
            self.i = m.end()
        elif s.startswith("$(", self.i):
            m = self.ARITHMETIC.match(s, self.i)
            if m:  # a number; or an error message with the text that a $(...) in it printed
                self.i = m.end()
                self.expand(word, m.group()[3:-2], False)
            else:
                self.i += 2
                self.sub(word, self.parse(")"))
        elif c == "$":
            start, m = self.i, self.BRACED.match(s, self.i)
            if m:
                flag, name, end = m.groups()
                how = "!" if flag == "!" or flag and "P" in flag else True  # ${!X}, and ${(P)X} in zsh
                if flag == "#" or end and (end[-1] == "+" or flag == "!"):  # ${#X}, ${X:+set}, ${!X[@]}: a length, a fixed text, names
                    how = False
                self.i, inner = m.end() - (end or "").endswith("}"), Word()
                while s[self.i:self.i + 1] != "}":  # ${X:-$(...)}, ${X#"${Y}"}
                    if self.i >= len(s):
                        raise ValueError("unclosed bracket")
                    self.expandable(inner, re.compile(r"[^\\`\"$}]+"))
                self.i += 1
                word.vars += [(name, s[start:self.i], how)] + inner.vars
                word.subs.update(inner.subs)
            else:
                m = self.SIMPLE.match(s, self.i)
                self.i = m.end() if m else self.i + 1
                if m:
                    word.vars.append((m.group(1), m.group(), not (self.ps and s[m.end():m.end() + 7].lower() == ".length")))
            word.text += s[start:self.i]
        else:
            m = text.match(s, self.i)
            word.text += m.group() if m else c
            self.i = m.end() if m else self.i + 1

    def expand(self, word, body, literal):
        """Adds a text of many lines; unless it is literal, variables and $(...) count in it."""
        inner, pieces = Parser(body, self.ps), [body] if literal else []
        inner.marks = self.marks
        while not literal and inner.i < len(body):
            piece = Word("", word)
            inner.expandable(piece)
            pieces.append(piece.text)
        self.marks = inner.marks
        word.text += "".join(pieces)

    def heredoc(self, delimiter, literal, tabs):
        """The body of a heredoc that starts at the current position; tabs: `<<-` allows them before the delimiter."""
        end = re.compile(("^\t*" if tabs else "^") + re.escape(delimiter) + r"\r?(?=\)|$)", re.M).search(self.s, self.i)
        word, body = Word(), self.s[self.i:end.start() if end else len(self.s)]
        self.i = end.end() + self.s.startswith("\n", end.end()) if end else len(self.s)
        self.expand(word, body, literal)
        return word


# ---- the commands ----

GREP = {"grep", "egrep", "fgrep", "ggrep", "zgrep", "rg", "ag", "ack"}
SED, AWK, JQ = {"sed", "gsed"}, {"awk", "gawk", "mawk", "nawk"}, {"jq", "gojq", "jaq", "yq"}
READERS = GREP | SED | AWK | JQ | set(
    "cat tac nl head tail less more most bat batcat strings xxd od hexdump hd base64 base32 sort uniq cut paste join comm diff sdiff"
    " colordiff delta fold fmt column pr rev expand unexpand iconv zcat gzcat dd".split())
PS_READERS = set("get-content gc cat type import-csv format-hex select-string sls findstr".split())
PS_GREP = {"select-string", "sls", "findstr"}
# These print what they get on stdin; as arguments they take something else than files.
FILTERS = {"tee", "tr", "envsubst"}
PS_FILTERS = re.compile(r"where(-object)?|\?|(format|convertto|convertfrom)-\w+|f[clwt]|out-(string|host|default)|oh|(sort|tee|group|compare)-object"
                        r"|compare|group|gu|get-unique|join-string|select(-object)?")
INTERPRETERS = re.compile(r"python[\d.]*|node|perl|ruby|php|deno|bun")
SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
PACKERS = {"tar", "gtar", "bsdtar", "unzip", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz", "zstd", "openssl"}
ECHO = {"echo", "printf", "print", "write-output", "write-host", "write-information", "write-warning", "write-error"}
LISTERS = {"ls", "realpath", "readlink", "basename"}  # they print the file names they get
PS_LISTERS = set("get-childitem gci dir ls get-item gi resolve-path join-path".split())
CONTAINERS = {"docker", "podman", "nerdctl", "docker-compose", "podman-compose", "kubectl", "oc"}
# These run another command: their short options that take a value, and how many words stand before that command.
WRAPPERS = {
    **dict.fromkeys(("command", "builtin", "exec", "nohup", "setsid", "noglob"), ("a", 0)), **dict.fromkeys(CONTAINERS, ("euwvplhmcnf", 1)),
    "sudo": ("ugpCrtUDRT", 0), "doas": ("uC", 0), "env": ("uCP", 0), "time": ("fo", 0), "nice": ("n", 0), "ionice": ("cnp", 0),
    "timeout": ("ks", 1), "gtimeout": ("ks", 1), "stdbuf": ("ioe", 0), "caffeinate": ("tw", 0), "script": ("cIOBEmT", 1),
    "arch": ("", 0), "flock": ("wEc", 1), "sshpass": ("pfe", 0), "direnv": ("", 2), "wsl": ("du", 0),
    "xargs": ("InPLsEdaJRS", 0), "parallel": ("jIaNnC", 0), "ssh": ("BbcDEeFIiJLlmOopQRSWw", 1), "watch": ("nq", 0), "find": ("", 0), "fd": ("", 0),
}
# Their long options without a value; every other one takes the next word.
NO_VALUE = (r"--(?!(rm|it|interactive|tty|detach|init|privileged|read-only|quiet|no-|build|service-ports|use-aliases|remove-orphans|stdin|null|verbose"
            r"|foreground|preserve-|login|background|non-interactive|ignore-env|open-tty|exit|differences|help|version)).*")
NAME_PART = r"(?:\w|\[(?:(?![\d-]-[A-Za-z_])[\w-])+\]|\\w)[*+?]?"  # not [0-z], which has a `=` in it
NAMES_ONLY = re.compile(  # what `grep -o` prints for it has no `=` with something behind it: a fixed word, ^NAME, ^(A|B)_[A-Z]*=, ^[^=]*=
    rf"\w+|\^(\\?\(?export[ +]+\\?\)?\\?\??)?(?:{NAME_PART}|\\?\((?:{NAME_PART})+(?:\\?\|(?:{NAME_PART})+)*\\?\)[*+?]?)+=?|\^\[\^=\][*+]=")
QUIET_GREP = {"-q", "-c", "-l", "--quiet", "--silent", "--count", "--files-with-matches", "--files-without-match", "--files"}
QUIET_GIT = re.compile(r"--(stat|shortstat|numstat|dirstat|summary|quiet|no-patch)\b.*|-[qs]")
GIT_READS = {"cat-file": {"-p", "--textconv", "--filters"}, "format-patch": {"--stdout"}, "blame": None, "annotate": None}  # None: always
VALUES = {  # options that take a value, short and long
    "grep": ("efmABCdD", r"--(regexp|file|max-count|(after-|before-)?context|include|exclude(-dir|-from)?|label|binary-files|devices|directories)"),
    "rg": ("efgtTmABCjMrEd", r"--(regexp|file|i?glob|type(-not|-add|-clear)?|max-(count|depth|columns|filesize)|(after-|before-)?context|replace|encoding"
           r"|engine|sortr?|threads|pre(-glob)?|colors?|ignore-file|(path|context)-separator|field-\w+-separator)"),
    "sed": ("efl", r"--(expression|file|line-length)"), "awk": ("Ffv", r"--(field-separator|file|assign)"),
    "jq": ("fL", r"--(from-file|indent)"), "yq": ("opIs", r"--(output-format|input-format|indent|from-file|split-exp)"),
    "diff": ("xIUCWLF", r"--(exclude|label|ignore-matching-lines|width)"), "cut": ("dfbc", r"--(delimiter|fields|bytes|characters|output-delimiter)"),
}
JQ_PATH = r"""(?:\.[\w-]+|\."[^"]+"|\["[^"]+"\]|\[\$?\w*\]|\.)*"""
HARMLESS_FIELD = r"(?:url|base_?url|host(?:name)?|port|user(?:name)?|login|project|region|version|currentContext|credsStore|command|type|name|enabled|model)"
DATABASE = r"(?i:.*(?:\bdb|database|redis|mongo|postgres|mysql|amqp|broker|dsn))"
JQ_TEST = (r"""(?:"[^"]*"|\b(?:test|contains|inside|startswith|endswith|length|type|has|any|all|map|tostring|ascii_downcase|not|and|or|null|true|false)\b"""
           r"""|[\s.;|,!=<>?\d\[\]-])""")  # what may stand in a select()
JQ_NAMES = re.compile(  # keys, paths, length or type of something; or one setting that is no secret by its name; or no output at all
    r"""[\s\[(]* (?:""" + JQ_PATH + r"""\??\s*(?://\s*(?:\{\}|\[\])\s*)?\|\s*)*
    [\s\[(]* (?:keys(?:_unsorted)?(?:\[\])? | to_entries(?:\[\]\s*\|\s*\.key|\s*\|\s*map\(\.key\)) | paths(?:\(\w+\))? | length | type | has\("[^"]*"\)) [\s\])]*
    (?:\|\s*(?:map\(tostring\) | (?:map\()?select\((?:""" + JQ_TEST + r"""|\(""" + JQ_TEST + r"""*\))*\)\)? | \.\[-?\d*:-?\d*\] | join\("[^"]*"\) | length | sort | unique | \.\[\]) [\s\])]*)*
    |\s*(?!""" + DATABASE + ")" + JQ_PATH + r"""\.""" + HARMLESS_FIELD + r"""\??(?:\s*//\s*(?:empty|"[^"]*"))?\s*
    |\s*""" + JQ_PATH + r"""\s*[!=]=\s*(?:null|"")\s*|\s*empty\s*""", re.X | re.I)
TOKEN_COMMAND = re.compile(
    r"gh auth token\b.*|(gh|glab) auth status .*(--show-token|-t\b).*|glab config get .*token.*"
    r"|glab variable (get|export|list .*json)\b.*|glab api (.* )?\S*/variables\b.*"
    r"|gcloud (.* )?(auth (\S+ )?print-\S+-token|secrets versions access)\b.*|az (.* )?(account get-access-token|keyvault secret show)\b.*"
    r"|aws (.* )?(configure (export-credentials|get \S*(secret|token))|secretsmanager get-secret-value|ssm get-parameter.* --with-decryption"
    r"|ecr get-login-password).*|security (.* )?find-(generic|internet)-password (.* )?-\w*[wg]( .*)?|git credential\S* (fill|get).*|op read .*"
    r"|vault kv get .*|pass show .*|sops (.* )?(-d|--decrypt|decrypt)\b.*|ansible-vault view .*|terraform (.* )?output .*-(json|raw)\b.*"
    r"|composer config .*(--list|-l\b|github-oauth|http-basic|gitlab-token|bearer).*")
# What docker inspect and docker compose config show about a container besides its environment.
HARMLESS_IN_CONFIG = (r"(?:State|Status|Health\w*|NetworkSettings|Networks?|IPAddress|Gateway|Ports?|Mounts|Image|Name|Id|Created|StartedAt|ExitCode|Platform"
                      r"|Restart\w*|LogPath|PortBindings|Binds|Volumes|Profiles|Container_name|Depends_on|Hostname|WorkingDir)")
JQ_FIELDS = re.compile(r"""(?:\.(?:[A-Za-z_][\w-]*|"[^"]*"|\[[^][]*\])(?:\[[^][]*\])*)+""")
CONFIG_FIELD = re.compile(r"(?!.*env(?!ironment_scope)).*[.\"](" + HARMLESS_IN_CONFIG + r"|key|masked|protected|variable_type|environment_scope)\b.*", re.I)
# How code for an interpreter reads the environment, printing it, and harmless ways to ask for a variable.
READS_ENV = {"python": r"\b(?:environ|getenv)\b(?:\.get\b)?", "node": r"\bprocess\.env\b", "deno": r"\bDeno\.env\b(?:\.get\b)?", "bun": r"\b(?:process|Bun)\.env\b",
             "php": r"(?:\bgetenv\b|\$_ENV\b|\$_SERVER\b)", "ruby": r"\bENV\b(?:\.fetch\b)?", "perl": r"\bENV\b"}
PRINTS = r"\b(?:print\w*|echo|console\.\w+|puts|say|var_dump|p)\b[^;\n]*?%s[\s(\[{.'\"]*(\w*)"
ASKS_ENV = re.compile(
    r"(?:\b(?:bool|len|strlen|isset|empty|Boolean|sorted|list|Object\.keys)|!!)\(?(?:os\.)?(?:environ|getenv|process\.env|\$_ENV|ENV)(?:\.get)?(?:\([^()]*\)|\[[^]]*\]|\.\w+)?\)"
    r"|!!process\.env\.\w+|\bin (?:os\.)?environ\b(?!\.(?:items|values))|\benv ?= ?(?:\{\s*\*\*|dict\()?(?:os\.)?environ\b(?:\.copy\(\))?"
    r"|\bif (?:not )?(?:os\.)?(?:environ|getenv)[^;\n]*|(?:os\.)?(?:environ|getenv)[^;\n,]*?\bis (?:not )?None|process\.env\.\w+ *\?(?![?.])")
QUIET_CONFIG = {"-q", "--quiet", "--services", "--images", "--volumes", "--profiles", "--networks", "--models", "--hash", "--variables"}
INSPECT_ALL = re.compile(r"\.Env\b|\{\{\s*(json\s+)?\.(Config|ContainerConfig)?\s*\}\}")
PS_TARGET = re.compile(r"(?i)(?:\[[\w.\[\]]+\])?\$\{?(?:(?:env|script|global|local):)?(\w+)\}?")
PS_TRUE_OR_FALSE = re.compile(r"-(is|isnot|and|or|[ic]?(not)?(contains|in))")
PS_COMPARE = re.compile(r"-[ic]?(eq|ne|gt|lt|ge|le|(not)?(like|match))")  # true or false for one value; of a list they print what fits


def base(word):
    """The command name in a word: no folder, no .exe."""
    return re.sub(r"\.exe$", "", re.split(r"[/\\]", word.text)[-1].lower())


def getopt(words, short="", long="", first=False):
    """Splits arguments into options, as a dict from the option to its values, and the other words.

    short: the letters that take a value; long: a pattern for the long options that do; first: stop at the first other word."""
    given, rest, words = {}, [], list(words)
    while words:
        w = words.pop(0)
        if w.text == "--":
            return given, rest + words
        if w.text.startswith("--"):
            key, eq, value = w.text.partition("=")
            takes = not eq and long and re.fullmatch(long, key) and words
            given.setdefault(key, []).extend([Word(value, w)] if eq else [words.pop(0)] if takes else [])
        elif w.text[:1] == "-" and len(w.text) > 1:
            for n, c in enumerate(w.text[1:], 2):
                values = given.setdefault("-" + c, [])
                if c in short:
                    values += [Word(w.text[n:], w)] if w.text[n:] else [words.pop(0)] if words else []
                    break
        else:
            rest.append(w)
            if first:
                return given, rest + words
    return given, rest


def fill(words, names, mark=None):
    """The command that find or xargs runs, with a found name in it."""
    if names and mark and any(mark in w.text for w in words):
        return [Word(w.text.replace(mark, names[0]), w) for w in words]
    return words + [Word(n) for n in names[:1]]


def bare(words):
    """The words of a command without the keywords before it (then, do, !, ...)."""
    n = next((n for n, w in enumerate(words) if w.quoted or not KEYWORD.fullmatch(w.text)), len(words))
    return words[n:]


def join(*flows):
    """Several outputs on one stream: a reason wins, the one that a filter can do least about; lists of names add up."""
    reasons = [f for f in flows if isinstance(f, str)]
    return min(reasons, key=lambda r: (r.pairs, r.mixed, len(r.done))) if reasons else [n for f in flows for n in f or ()][:50] or None


def shows_one_setting(pattern):
    """`^NAME=`, `^(A|B)=` or `^DB_(HOST|PORT)=`: the lines of settings whose names do not look secret."""
    p = re.sub(r"\(([\w|]+)\)", lambda m: "{" + m.group(1).replace("|", ",") + "}", re.sub(r"\\([()|])", r"\1", pattern))
    names = [re.fullmatch(r"\^(?:export +)?(\w+)=[^|(){}]*", n) for part in p.split("|") for n in braces(part)]
    return all(n and not LOOKS_SECRET.search(n.group(1)) for n in names)


def picks_lines(pattern):
    """True when only lines with a certain word match it, so not every line of a private key."""
    words = re.sub(r"\[[^]]*\]|\\[a-zA-Z]|\{[\d,]*\}|\\?[()?*+]", "", pattern)
    return all(re.search(r"\w{3}|=|\^\w\w", part) for part in re.split(r"\\?\|", words))


def harmless_words(pattern):
    """True when a pattern has only plain lower-case words, or names of fields of a container, and none looks secret or names a database.

    `export` is in every line that sets a variable, and a group that may be absent, as in `(alias )?.*`, picks nothing.
    """
    if re.search(r"\)\\?[?*{]", pattern):
        return False
    parts = [re.sub(r"\[[^]]*\]|\\[a-zA-Z]|\{[\d,]*\}|\\?[()?*+^$.]|[/:;\"'`=, -]+", " ", p).split() for p in re.split(r"\\?\|", pattern)]
    return all(max(map(len, words), default=0) > 2 and all(re.fullmatch(r"(?!export$)[a-z][a-z0-9_]*|" + HARMLESS_IN_CONFIG, w) and not LOOKS_SECRET.search(w)
                                                          and not re.match(DATABASE, w) for w in words) for words in parts)


# ---- judging it ----

class Judge:
    """Follows what flows from command to command. A flow is None, the reason (str) why it shows a secret, or a list of covered file names."""

    def __init__(self, powershell=False):
        self.ps, self.screen, self.sourced = powershell, None, False  # screen: the reason for what got there past all pipes, as stderr does
        self.calls = 0
        self.known, self.functions = {}, {}  # variable -> its possible texts (list) or the reason why it is secret (str); function -> its body

    def text(self, command, flow=None):
        return self.run(Parser(command, self.ps).parse(), flow)

    def run(self, pipelines, stdin=None):
        """What these pipelines leave on their stdout."""
        found, stdin = None, stdin.but(inherited=True) if isinstance(stdin, str) else stdin
        for stages in pipelines:
            words, flow, targets, here = stages[0].words, stdin, [], ()
            if [w.text for w in bare(words)[:1]] == ["SECRET_GUARD_OFF=1"]:
                continue
            if self.ps and words:
                first = copy.copy(stages[0])
                targets, first.words = self.assigned(words)
                stages = [first] + stages[1:]
            before = dict(self.known) if len(stages) > 1 else {}
            for st in stages:
                flow, words = self.stage(st, flow, st.here or here), bare(st.words)
                name = base(words[0]) if words else ""
                here = st.here if name == "cat" and len(words) == 1 else words[1:] if name in ECHO else ()  # cat <<EOF | bash
            for name, value in before.items():  # a pipeline runs in subshells: what was known before still counts after it
                self.known[name] = join(value, self.known.get(name)) or value
            self.known.update(dict.fromkeys(targets, flow or [t for w in words for t in self.texts(w)]))
            found = found if targets else join(found, flow)
        return found

    @staticmethod
    def assigned(words):
        """PowerShell: the variables that `$a = ...`, `$a, $b = ...` or `$a += ...` fills, and the words of the value."""
        at = next((n for n, w in enumerate(words) if w.text in ("=", "+=", "??=") and not w.quoted), 0)
        names = [PS_TARGET.fullmatch(w.text) for w in words[:at]]
        if at and all(names):
            return [m.group(1) for m in names], words[at + 1:]
        m = re.match(PS_TARGET.pattern + r"\+?=", words[0].text)
        if not m:
            return [], words
        value = Word(words[0].text[m.end():], words[0])
        value.vars = value.vars[1:]
        return [m.group(1)], ([value] if value.text else []) + words[1:]

    def apart(self, pipelines, stdin=None):
        """Runs them in a shell of their own: the variables they set are gone afterwards."""
        known, sourced = dict(self.known), self.sourced
        out = self.run(pipelines, stdin)
        self.known, self.sourced = known, sourced
        return out

    def stage(self, st, flow, here):
        """Judges one command and sends its output where its redirections say. Returns what goes on to the next command."""
        for w in st.stdin:  # zsh reads the pipe and the file; a loop's stdin gives way to the file
            flow = join(self.read(w), None if isinstance(flow, str) and flow.inherited else flow)
        for w in st.here:
            flow = self.shown(w) or len(w.text) < 1000 and self.names([Word(n) for t in self.texts(w) for n in t.split()]) or None
        before, self.screen = self.screen, None
        for w in st.words + st.stdin + st.here:
            for mark in w.subs:
                self.flow(w, mark)
        function = st.group is not None and st.words and re.fullmatch(r"([\w.-]+)\(\)", st.words[-1].text)
        if function:
            self.functions[function.group(1)], out = st.group, None
        else:
            out = self.command(st, flow, here) if st.group is None else (self.apart if st.subshell else self.run)(st.group, flow)
        err, self.screen, onward = self.screen, before, None
        for what, where in (out, st.fd["1"]), (out if st.piped else None, "out"), (err, st.fd["2"]):  # zsh: `> file | x` writes to both
            if where == "out":
                onward = join(onward, what)
            elif where == "screen" and isinstance(what, str):
                self.screen = self.screen or what
        return onward

    # -- words --

    def flow(self, word, mark):
        """What a $(...) or <(...) in a word prints."""
        sub = word.subs[mark]  # the pipelines; then the call of a function in which they ran, and what they printed
        if sub[1:2] != [self.calls]:
            sub[1:] = [self.calls, self.apart(sub[0])]
        return sub[2]

    def texts(self, word):
        """The word with everything filled in that is known from the same command: variables, and names that a $(...) prints."""
        out = [word.text]
        known = [(raw, self.known.get(name)) for name, raw, how in word.vars if how is True] + [(m, self.flow(word, m)) for m in word.subs if m[0] == "$"]
        for raw, values in known:
            if isinstance(values, list) and values:
                out = [t.replace(raw, v[:500]) for t in out for v in values][:50]
        return out

    def read(self, word):
        """What a command gets when it opens this word as a file."""
        reason = join(*map(secret_file, self.texts(word)))
        if reason:
            return reason
        for name, raw, how in word.vars:
            if raw == word.text and how is True and (isinstance(self.known.get(name), str) or name not in self.known and secret_var(
                    re.sub(r"(?i)_(FILE|PATH)$", "", name))):  # "$GOOGLE_APPLICATION_CREDENTIALS", "$TOKEN_FILE"
                return FILE
        flows = [(m, self.flow(word, m)) for m in word.subs]
        return join(*(f for m, f in flows if m[0] == "<" or isinstance(f, str)))

    def shown(self, word):
        """The reason when printing this word shows a secret."""
        for name, _, how in word.vars:
            name = re.sub(r"(?i)^env:", "", name)
            known = self.known.get(name)
            literal = isinstance(known, list) and not any("$" in t for t in known)  # then its text already stands in the command
            if how == "!":
                if not literal or any(map(secret_var, known)):
                    return VAR
            elif how and isinstance(known, str):
                return known
            elif how and not literal and (secret_var(name) or self.sourced and LOOKS_SECRET.search(name)):
                return VAR
        return next((f for f in (self.flow(word, m) for m in word.subs) if isinstance(f, str)), None)

    def names(self, words):
        """The covered file names among some words."""
        return [t for w in words for t in self.texts(w) if covered(t)][:50] or None

    def assign(self, name, value):
        self.known[name] = self.shown(value) or [v for t in self.texts(value) for v in t.split() or [""]]

    def call(self, body, args, flow):
        """Runs a function or the CODE of `sh -c CODE ARGS`; args: what $0, $1, $2, ... stand for."""
        given = [self.shown(w) or self.texts(w) for w in args]
        before = {n: self.known.pop(n, None) for n in "0123456789@*"}
        self.calls += 1
        self.known.update(zip("0123456789", given))
        self.known["@"] = self.known["*"] = join(*given[1:]) or []
        out = body(flow)
        self.known.update(before)
        self.calls += 1
        return out

    # -- commands --

    def command(self, st, flow, here):
        words = st.words if self.ps else bare(st.words)
        while words and not self.ps and re.match(r"[A-Za-z_]\w*(\[\w*\])?\+?=", words[0].text):
            name, _, value = words[0].text.partition("=")
            self.assign(re.match(r"\w+", name).group(), Word(value, words.pop(0)))
        if not words:
            return flow if st.stdin and not st.words else None  # $(< FILE); zsh shows a plain `< FILE` too
        return self.simple(words, flow, here)

    def simple(self, words, flow, here=()):
        """What one command, given by its words, leaves on its stdout."""
        if not words:
            return None
        name, args = base(words[0]), words[1:]
        if self.ps and (words[0].vars or words[0].subs or words[0].quoted):
            return self.expression(words)
        if words[0].text.startswith("$("):
            return self.shown(words[0])
        if name in self.functions:
            body = self.functions.pop(name)
            out = self.call(lambda stdin: self.run(body, stdin), words, flow)
            self.functions[name] = body
            return out
        if name in WRAPPERS:
            return self.wrapper(name, args, flow, here)
        if name in SHELLS or name in ("eval", "su", "pwsh", "powershell", "cmd"):
            return self.shell(name, args, flow, here)
        if name in ECHO or name in LISTERS and not self.ps:
            return join(*map(self.shown, args), flow if self.ps else None) or self.names(args)
        if self.ps and name in ("return", "throw"):
            return self.simple(args, flow)
        if name in ("for", "select", "foreach") and args and (name != "foreach" or args[0].subs) and not (self.ps and name == "select"):
            return self.loop(args)
        if name in ("read", "mapfile", "readarray"):
            self.known.update((w.text, flow or []) for w in args if re.fullmatch(r"[A-Za-z_]\w*", w.text))
            return None
        if name in ("printenv", "set", "export", "declare", "typeset", "local", "readonly", "source", "."):
            return self.environment(name, args)
        if TOKEN_COMMAND.fullmatch(" ".join([name] + [w.text for w in args])):
            return STORED.but(mixed=name == "glab" and args[0].text == "api")
        if name == "git":
            return self.git(args)
        if name in ("curl", "wget"):
            return self.curl(name, args)
        if any(re.fullmatch(r"/dev/(stdout|stderr|tty)", w.text) for w in args):  # cp FILE /dev/stdout, tee /dev/stderr
            shown = join(*map(self.read, args), flow)
            self.screen = shown if isinstance(shown, str) and args[-1].text != "/dev/stdout" else self.screen
            return shown
        if name in PACKERS:
            return self.unpack(name, args, flow)
        if self.ps:
            return self.cmdlet(name, args, flow)
        if name in READERS:
            return self.reader(name, args, flow)
        if INTERPRETERS.fullmatch(name):
            return self.interpreter(name, args, flow, here)
        return flow if name in FILTERS else None

    def loop(self, args):
        if self.ps:  # foreach ($f in Get-ChildItem .env*) { ... }
            head = [w for sub in args[0].subs.values() for p in sub[0] for st in p for w in st.words]
            variable, rest = head[0].text.lstrip("$") if head else "", head[2:]
            self.known[variable] = self.simple(rest, None) or [t for w in rest for t in self.texts(w)]
            return join(*(self.run(w.block) for w in args if w.block is not None))
        if len(args) == 1:  # for f; do ...: the same as for f in "$@"
            self.known[args[0].text] = self.known.get("@")
        else:
            self.known[args[0].text] = next(filter(None, map(self.shown, args[2:])), None) or [t for w in args[2:] for t in self.texts(w)]
        return None

    def environment(self, name, args):
        names, options = [w for w in args if w.text[:1] != "-"], " ".join(w.text for w in args if w.text[:1] == "-")
        if name in ("source", "."):
            self.sourced = self.sourced or bool(self.names(args))
            return None
        if name in ("printenv", "set"):
            if name == "set" and args:
                return None
            return ENV if not names else VAR if any("$" in t or secret_var(t) for w in names for t in self.texts(w)) else None
        for w in names:
            if "=" in w.text:
                variable, _, value = w.text.partition("=")
                self.assign(variable, Word(value, w))
        if names:
            return VAR if "p" in options and any(secret_var(t) for w in names for t in self.texts(w)) else None
        return ENV if re.fullmatch(r"(-[px]+ ?)*", options) else None

    def wrapper(self, name, args, flow, here):
        """What a command that runs another command leaves on its stdout."""
        texts = [w.text for w in args]
        if name in ("find", "fd"):
            return self.find(args)
        if name == "command" and texts[:1] in (["-v"], ["-V"]):
            return None
        if name in CONTAINERS:
            reason = self.configuration(name, args)
            if reason:
                return reason
            at = next((n for n, t in enumerate(texts) if t in ("exec", "run")), None)
            if at is None:
                return None
            args = args[at + 1:]
            if "--" in texts[at:] and name in ("kubectl", "oc"):
                return self.simple(args[texts[at + 1:].index("--") + 1:], flow, here)
        short, skip = WRAPPERS[name]
        given, rest = getopt(args, short, NO_VALUE, first=True)
        while rest and name in ("env", "sudo", "doas") and re.match(r"\w+=|\$\(", rest[0].text):  # env A=1 $(cat .env | xargs) command
            rest.pop(0)
        entry = [w for w in given.get("--entrypoint", []) if w.text]
        if entry and name in CONTAINERS:  # docker run --entrypoint cat IMAGE FILE
            return self.simple(entry + rest[skip:], flow, here)
        if name == "env" and not rest:
            return None if given.keys() & {"-i", "--ignore-environment", "--help", "--version"} else ENV
        if name in ("xargs", "parallel"):
            return self.xargs(name, given, rest, flow)
        code = given.get("-c") if name == "script" else rest[skip:] if name in ("ssh", "watch") else None
        if code is None:
            return self.simple(rest[skip:], flow, here)
        code = " ".join(w.text for w in code)
        if here and (not code.strip() or base(Word(code.split()[0])) in SHELLS):  # ssh host 'bash -s' <<EOF
            return join(*(self.text(w.text) for w in here))
        return self.text(code, flow)

    def xargs(self, name, given, rest, flow):
        for w in given.get("-a", []):
            flow = self.read(w)
        mark = next((w.text for key in ("-I", "-J") for w in given.get(key, [])), "{}" if name == "parallel" else None)
        if isinstance(flow, str):  # lines of a secrets file as arguments
            if not rest or base(rest[0]) in ECHO | READERS:
                return flow
            rest = fill(rest, ["$SECRET"], mark)
            for w in rest:
                w.vars = w.vars + [("SECRET", "$SECRET", True)] if "$SECRET" in w.text else w.vars
            return self.simple(rest, flow)
        rest = fill(rest or [Word("echo")], flow or [], mark)
        return self.text(" ".join(w.text for w in rest)) if name == "parallel" else self.simple(rest, None)

    def find(self, args):
        """find and fd print the names they find, or give them to the commands after -exec."""
        names, at, texts = [], [], [w.text for w in args]
        for n, t in enumerate(texts):
            left_out = n > 1 and texts[n - 2] in ("!", "-not") or n and texts[n - 1] in ("-E", "--exclude") or texts[n + 1:n + 2] == ["-prune"]
            if re.fullmatch(r"-(exec|ok)(dir)?|-[xX]|--exec(-batch)?", t):
                at.append(n)
            elif not at and not left_out:  # fd takes a regex, and an extension after -e
                names += [t for t in (t, re.sub(r"[\\^$]", "", t), "." + t if texts[n - 1:n] == ["-e"] else "") if covered(t)][:1]
        if not at:
            return names or None
        return join(*(self.simple(fill(args[a + 1:b], names, "{}"), None) for a, b in zip(at, at[1:] + [None])))

    def configuration(self, name, args):
        """docker compose config, docker inspect and kubectl get secret -o yaml print passwords and the environment of a container."""
        if name in ("kubectl", "oc"):
            given, words = getopt(args, "nolfcsk", r"--(?!all|no-|show-|watch|raw|minify|flatten|list|help).*")
            command, what = [w.text for w in words[:2]] + [""] * (2 - len(words[:2]))
            output = "".join(w.text for o in ("-o", "--output", "--template") for w in given.get(o, []))
            whole = re.fullmatch(r"=?(ya?ml|json)", output)
            shows = (command == "get" and re.search(r"(^|,)secrets?\b", what) and (whole or re.search(r"\.data\b", output))
                     or command == "create" and what == "secret" and whole or given.keys() & {"--raw"} and [command, what] == ["config", "view"]
                     or given.keys() & {"--list"} and [command, what] == ["set", "env"])
            return STORED if shows else None
        _, rest = getopt(args, "cHlfpn", NO_VALUE, first=True)
        compose = name.endswith("compose")
        if rest and rest[0].text == "compose":
            compose, (_, rest) = True, getopt(rest[1:], "fp", NO_VALUE, first=True)
        words = [w for w in rest if w.text not in ("container", "service")]
        if compose:
            options = {w.text.partition("=")[0] for w in rest}
            shows = [w.text for w in rest[:1]] in (["config"], ["convert"]) and not options & QUIET_CONFIG and not {"--no-interpolate", "--no-env-resolution"} <= options
            return STORED.but(mixed=True) if shows else None
        if [w.text for w in words[:1]] != ["inspect"]:
            return None
        given, _ = getopt(words, "f", "--(format|type)")
        formats = given.get("-f", []) + given.get("--format", [])
        shows = not formats or any(INSPECT_ALL.search(w.text) for w in formats)
        return STORED.but(mixed=not formats, pairs=bool(formats)) if shows else None

    def shell(self, name, args, flow, here):
        """bash -c CODE, eval CODE, su -c CODE, bash <<EOF, pwsh -Command CODE, cmd /c CODE."""
        if name in ("pwsh", "powershell", "cmd"):
            texts, inner = [w.text for w in args], Judge(True)
            at = next((n for n, t in enumerate(texts) if re.fullmatch(r"(?i)-c(ommand)?|//?[ck]", t)), None)
            if at is None:  # powershell -NoProfile -ExecutionPolicy Bypass "CODE"
                at = next((n for n, t in enumerate(texts) if t[:1] != "-" and not re.fullmatch(r"(?i)-(ep|ex\w*|version|\w+format|windowstyle)", texts[n - 1])), len(args)) - 1
            code = " ".join(texts[at + 1:])
            inner.known = self.known
            if name == "cmd":
                code = re.sub(r"%(\w+)%", r"$env:\1", code)
            return inner.text(code, flow)
        if name == "eval":
            code = Word(" ".join(w.text for w in args))
            for w in args:
                code.vars += w.vars
                code.subs.update(w.subs)
            return join(*(self.text(t, flow) for t in self.texts(code)[:5]))
        given, rest = getopt(args, "coO" if name != "su" else "cs", first=name != "su")
        if given.get("-c"):
            return self.call(lambda stdin: self.apart(Parser(given["-c"][0].text).parse(), stdin), rest, flow)
        return join(*(self.text(w.text) for w in here)) if not rest or "-s" in given or name == "su" else None

    def git(self, args):
        _, rest = getopt(args, "Cc", "--(git-dir|work-tree|namespace)", first=True)
        command, args = rest[0].text if rest else "", rest[1:]
        if command == "grep":
            return self.reader("grep", args, None)
        given, words = getopt(args, "SGLnOl", "--(grep|author|committer|since|until|after|before|format|pretty|max-count|skip|date|diff-filter)")
        names = self.names(words + given.get("-L", []))
        patch = any(re.fullmatch(r"-[puUL]|--(patch.*|unified|cc)", o) for o in given)
        if command == "ls-files" or not names or given.keys() & {"--name-only", "--name-status"} and not patch:
            return names
        content = join(*map(secret_file, names))
        if command == "show" and any(re.match(r"[^:]+:", n) for n in names) or [command] + [w.text for w in words[:1]] == ["cat-file", "blob"]:
            return content
        if command in GIT_READS:
            return content if GIT_READS[command] is None or GIT_READS[command] & given.keys() else None
        if command in ("diff", "show", "log", "whatchanged", "stash", "diff-tree", "diff-index", "diff-files") and patch:
            return content
        return content if command in ("diff", "show") and not any(map(QUIET_GIT.fullmatch, given)) else None

    def curl(self, name, args):
        """curl -v and wget -d write the request headers to stderr; curl --trace writes all it sends to a file, stdout (-) or stderr (%)."""
        given, rest = getopt(args, "AbcCdDeEFhHKmoPQrtTuUwxXyYz", r"--(trace(-ascii)?|header|user|request|url|data(-\w+)?|json|form(-string)?|upload-file)")
        in_headers = rest + [w for o, values in given.items() if not re.fullmatch(r"-[dFT]|--(data.*|json|form.*|upload-file)", o) for w in values]
        if given.keys() & ({"-v", "--verbose"} if name == "curl" else {"-d", "--debug"}) and any(map(self.shown, in_headers if name == "curl" else args)):
            self.screen = HEADERS
        traces = [w.text for o in ("--trace", "--trace-ascii") for w in given.get(o, [])] if any(map(self.shown, args)) else []
        if any(t in ("%", "/dev/stderr") for t in traces):
            self.screen = HEADERS
        return HEADERS if any(t in ("-", "/dev/stdout") for t in traces) else None

    def interpreter(self, name, args, flow, here):
        texts = [w.text for w in args]
        flat = " ".join(texts)
        at = next((n for n, t in enumerate(texts) if re.fullmatch(r"-([ceErp]|[np]*e)|--(eval|print)", t)), None)
        code = "" if at is None else ("print " if "p" in texts[at] else "") + " ".join(texts[at + 1:])
        reads = READS_ENV.get(re.match(r"[a-z]+", name).group())
        shown = [m.group(1) for m in re.finditer(PRINTS % reads, ASKS_ENV.sub("", code))]
        if {"", "items", "values"} & set(shown):
            return ENV
        if any(map(secret_var, shown)):
            return VAR
        if name == "php" and texts[:1] in (["-i"], ["--info"]):
            return ENV.but(pairs=False, mixed=True)
        if here and flat in ("", "-"):  # the heredoc is the program, not its input
            return None
        in_place = any(re.match(r"-(?![MmI])[a-zA-Z0]*i", t) for t in texts)
        if name in ("perl", "ruby") and any(re.match(r"-\w*[pn]", t) for t in texts) and not in_place or "-m json.tool" in flat:
            flow = join(*map(self.read, args), flow)
        return flow if isinstance(flow, str) and not flow.mixed else None  # code that gets a mixed text picks something out of it

    def unpack(self, name, args, flow):
        """tar -xO, unzip -p, gzip -dc and openssl rsa -in write a file to stdout."""
        texts = [w.text for w in args]
        flat = " ".join(t for t in texts if t[:1] == "-")
        if name == "openssl":
            source = next((args[n + 1:n + 2] for n, t in enumerate(texts) if t == "-in"), [])
            keys = texts[:1] and texts[0] in ("rsa", "pkey", "ec", "dsa", "pkcs8", "pkcs12", "enc", "base64")
            if not keys or re.search(r"-(pubout|pubin|out)\b", flat) or "-noout" in flat and "-text" not in flat:
                return None
            return join(*map(self.read, source)) if source else flow
        if name in ("tar", "gtar", "bsdtar"):
            shown = re.search(r"(^| )-\w*O|--to-stdout", flat) or re.fullmatch(r"\w*O\w*", texts[0] if texts else "")
        else:
            shown = re.search(r"(^| )-\w*[pc]" if name == "unzip" else r"(^| )-\w*c|--(to-)?stdout", flat)
        return join(*map(self.read, args), flow) if shown else None

    # -- commands that read files --

    def reader(self, name, args, flow):
        """A command that prints what is in its files, or on its stdin."""
        given, programs, files = self.split(name, args)
        if isinstance(flow, str) and flow.inherited and any(not w.text.isdigit() for w in files) and all(w.text != "-" for w in files):
            flow = None
        flow = join(*map(self.read, files), flow)
        if name == "dd" and any(re.match(r"of=(?!/dev/(stdout|tty))", w.text) for w in args):
            return None
        if name in GREP:
            quiet = given.keys() & QUIET_GREP or name != "rg" and "-L" in given
            if quiet:
                return self.names(files) if given.keys() & {"-l", "-L", "--files", "--files-with-matches", "--files-without-match"} else None
            if not files and not isinstance(flow, str) and not given.keys() & {"-v", "--invert-match"}:  # ls -a | grep '^\.env'
                patterns = [re.sub(r"[\\^$]", "", p) for t in programs for p in re.split(r"\\?\|", t)]
                flow = join(flow, [n for p in patterns for n in (p, "." + p) if covered(n)])
        own = self.program(name, given, programs) if name in JQ | AWK else None
        return join(own, self.filtered(name, given, programs, flow) if isinstance(flow, str) else flow)

    def split(self, name, args):
        """(options, the texts of patterns or programs, files) of a command that reads files."""
        kinds = {**dict.fromkeys(GREP - {"rg"}, "grep"), **dict.fromkeys(SED, "sed"), **dict.fromkeys(AWK, "awk"), "gojq": "jq", "jaq": "jq", "colordiff": "diff"}
        kind = kinds.get(name, name)
        args, files, values = list(args), [], []
        at = next((n for n, w in enumerate(args) if kind == "jq" and w.text in ("--arg", "--argjson", "--slurpfile", "--rawfile")), None)
        while at is not None:  # these take two values
            (files if args[at].text.endswith("file") else values).extend(args[at + 1:at + 3])
            del args[at:at + 3]
            at = next((n for n, w in enumerate(args) if w.text in ("--arg", "--argjson", "--slurpfile", "--rawfile")), None)
        given, rest = getopt(args, *VALUES.get(kind, ()))
        given["--arg"] = values
        if name == "dd":
            return given, [], [Word(w.text[3:], w) for w in rest if w.text.startswith("if=")]
        if kind not in ("grep", "rg", "sed", "awk", "jq", "yq"):
            return given, [], rest
        if kind == "yq" and rest and rest[0].text in ("eval", "e", "eval-all", "ea"):
            rest.pop(0)
        programs = [w for o in ("-e", "--regexp", "--expression", "-f", "--file", "--from-file") for w in given.get(o, [])]
        if not programs and rest and "--files" not in given:
            programs = [rest.pop(0)]
        # grep -r x --include=.env prints that file
        globs = [w for o in ("--include", "--glob", "--iglob", "-g" if kind == "rg" else "") for w in given.get(o, []) if not w.text.startswith("!")]
        return given, [t for w in programs for t in self.texts(w)], files + rest + globs

    def program(self, name, given, programs):
        """A program for jq or awk that prints a variable of the environment or a value from the command line."""
        code, prints = " ".join(programs), name in JQ and "-n" in given or any("print" in p for p in programs)
        code = re.sub(r'(?<!\[)"[^"]*"', "", code) if name in JQ else code
        if name in JQ:
            names = re.findall(r"(?:\$ENV\b|(?<![\w.$\"-])env\b(?!\s*[:(-]))(?:\.(\w+)|\[\"(\w+)\"\])?(?!\s*\|\s*keys)", code)
            names = [a or b for a, b in names]
            values = given["--arg"][1::2] if prints else []
        else:
            names = re.findall(r"ENVIRON\[\"(\w+)\"\]", code) if prints else []
            names += [""] if prints and re.search(r"print[^;}]*ENVIRON\[\w", code) else []
            values = [w for w in given.get("-v", []) if re.search(r"print[^;}]*\b" + re.escape(w.text.partition("=")[0]) + r"\b", code)]
        return ENV if "" in names else VAR if any(map(secret_var, names)) else join(*(f for f in map(self.shown, values) if f))

    @staticmethod
    def filtered(name, given, programs, flow):
        """What is left of a secret stream after a reader with these options and programs; None when no value is left."""
        def value(*options):
            return "".join(w.text for o in options for w in given.get(o, []))

        if name in GREP:
            if programs and not (given.keys() & {"-v", "-A", "-B", "-C", "-z", "--invert-match", "--context", "--after-context", "--before-context", "--null-data"}
                                 or any(o[1:].isdigit() for o in given)):
                names = flow.pairs and given.keys() & {"-o", "--only-matching"} and all(
                    NAMES_ONLY.fullmatch(p) and (p[-1] == "=" or not re.search(r"\\w|a-z.*\d|\d.*a-z", p)) for p in programs)  # letters and digits fit a whole line of a private key
                words = flow.mixed and all(map(harmless_words, programs)) and not (flow.pairs and given.keys() & {"-i", "--ignore-case"})
                if names or words or all(map(shows_one_setting, programs)):
                    return None
                flow = flow.after("grep") if all(map(picks_lines, programs)) else flow
            return flow and {FILE: GREP_FILE, ENV: GREP_ENV}.get(flow, flow).but(pairs=flow.pairs, mixed=flow.mixed, done=flow.done)
        if name in SED:
            if given.keys() & {"-i", "--in-place"}:
                return None
            if "-n" in given:
                names = programs and all(
                    p == "$=" or flow.pairs and re.fullmatch(r"s(.)=\.\*\1[^&\\]*\1p|s(.)\^\\?\((\[[\w-]+\]|\\w)[*+]\\?\)=\.\*\2\\1\2p", p)
                    or (m := re.fullmatch(r"s(.)\^(\w+)=\1\1p", p)) and not LOOKS_SECRET.search(m.group(2)) for p in programs)
                return None if names else flow
            return flow.after("cut") if programs and all(re.fullmatch(r"s(.)=\.[*+]\$?\1[^&\\]*\1[gI]?", p) for p in programs) else flow
        if name in AWK:
            if programs and all(re.fullmatch(r"\s*END\s*\{\s*print NR;?\s*\}\s*", p) for p in programs):
                return None
            first = value("-F") == "=" and programs and re.fullmatch(r"\s*(NF\s*>\s*1)?\s*\{\s*print \$1;?\s*\}\s*", " ".join(programs))
            return (None if flow.pairs and first.group(1) else flow.after("cut")) if first else flow
        if name in JQ:
            fields = [f for p in programs for f in JQ_FIELDS.findall(p) if re.search(r"\w{2}", f)]
            harmless = programs and all(map(JQ_NAMES.fullmatch, programs)) or flow.mixed and fields and all(map(CONFIG_FIELD.fullmatch, fields))
            return None if harmless or given.keys() & {"-i", "--inplace"} else flow
        if name == "cut" and value("-d", "--delimiter") == "=" and value("-f", "--fields") == "1":
            return None if flow.pairs and given.keys() & {"-s", "--only-delimited"} else flow.after("cut")
        return None if name in ("diff", "colordiff") and given.keys() & {"-q", "--brief"} else flow

    # -- PowerShell --

    def expression(self, words):
        """PowerShell prints the value of an expression: a variable, a string, (...), [Type]::Method(...)."""
        first, rest = words[0], [w.text.lower() for w in words[1:]]
        given = [t for sub in first.subs.values() for p in sub[0] for st in p for w in st.words for text in self.texts(w) for t in text.split(",")]
        if re.match(r"(?i)!|\[(bool|void)\]|\[[\w.]+\]::(isnull|set|exists)", first.text) or rest[:1] in (["="], ["+="]) or (
                rest and PS_TRUE_OR_FALSE.fullmatch(rest[0])):
            return None
        if rest[:1] == ["?"]:  # $env:X ? 'set' : 'unset'
            return join(*map(self.shown, words[2:]))
        if re.search(r"(?i)\.(names?|keys?|count|length|lines|" + HARMLESS_FIELD + ")$", first.text) and not re.match(DATABASE, first.text):
            return None
        if re.search(r"(?i)::getenvironmentvariables", first.text):
            reason = ENV
        elif re.search(r"(?i)::getenvironmentvariable\b", first.text):
            reason = VAR if any(map(secret_var, given)) else None
        elif re.search(r"(?i)::read(all)?(text|lines|bytes)\b", first.text) and any(map(covered, given)):
            reason = join(*map(secret_file, given))
        else:
            reason = join(*map(self.shown, words)) or join(*(self.flow(first, m) for m in first.subs))
        steps = list(zip(rest, rest[1:]))
        if first.text.endswith("[0]") and (given[1:3] == ["-split", "="] or given == ["="]):  # ($_ -split '=')[0], $_.Split('=')[0]
            steps.insert(0, ("-replace", "=.*"))
        for operator, value in steps if isinstance(reason, str) else ():
            if reason and operator == "-match":
                reason = None if shows_one_setting(value) else reason.after("grep") if picks_lines(value) else reason
            elif reason and (operator, value) == ("-replace", "=.*"):
                reason = reason.after("cut")
        return None if reason == VAR and rest and PS_COMPARE.fullmatch(rest[0]) else reason

    def cmdlet(self, name, args, flow):
        """A PowerShell command. Its options have long names and one dash."""
        blocks, words = [w.block for w in args if w.block is not None], [w for w in args if w.block is None]
        given, rest = {}, []
        while words:
            w = words.pop(0)
            joined = re.match(r"(-[A-Za-z]\w*):(.+)", w.text)  # -Path:.env
            if name == "findstr" and w.text.startswith("/"):
                continue
            if not re.match(r"-[A-Za-z]", w.text):
                rest.append(w)
            elif joined:
                given.setdefault(joined.group(1).lower(), []).append(Word(joined.group(2), w))
            elif re.fullmatch(r"(?i)-(raw|recurse|force|wait|quiet|casesensitive|simplematch|notmatch|list|allmatches|file|directory|hidden|name)", w.text):
                given[w.text.lower()] = []
            else:
                given.setdefault(w.text.lower(), []).extend([words.pop(0)] if words and words[0].text[:1] != "-" else [])
        for w in rest + [w for values in given.values() for w in values] if name in PS_LISTERS | PS_READERS else ():  # Get-ChildItem env:, Get-Content env:NAME
            m = re.fullmatch(r"(?i)env:[\\/]?(.*)", w.text)
            if m:
                return ENV if not m.group(1) or "*" in m.group(1) else VAR if secret_var(m.group(1)) else None
        if name in ("foreach-object", "foreach", "%", "where-object", "where", "?"):
            self.known["_"] = flow or []
            if name[0] in "f%":
                return join(*map(self.run, blocks)) if blocks else None if [w.text.lower() for w in rest] == ["name"] else flow
        chosen = [w.text.lower() for w in rest + given.get("-property", []) + given.get("-expandproperty", [])]
        if chosen in (["name"], ["key"]) and re.fullmatch(r"select(-object)?|f[ltw]|format-\w+", name):
            return None
        if name in PS_READERS:
            programs = given.get("-pattern", []) or ([rest.pop(0)] if name in PS_GREP and rest else [])
            files = rest + [w for o, values in given.items() if o not in ("-pattern", "-exclude") for w in values if covered(w.text)]
            flow = join(*map(self.read, files), *map(secret_file, flow) if isinstance(flow, list) else [flow])
            if isinstance(flow, str) and name in PS_GREP and not given.keys() & {"-context", "-notmatch"}:
                patterns = [t for w in programs for t in self.texts(w)]
                if "-quiet" in given or patterns and all(map(shows_one_setting, patterns)):
                    return None
                flow = flow.after("grep") if patterns and all(map(picks_lines, patterns)) else flow
            return flow
        if name in PS_LISTERS:
            return self.names(rest + [w for o, values in given.items() if o != "-exclude" for w in values])
        if name in READERS:
            return self.reader(name, args, flow)
        if INTERPRETERS.fullmatch(name):
            return self.interpreter(name, args, flow, ())
        if name in FILTERS or PS_FILTERS.fullmatch(name):
            return join(flow, *map(self.shown, args))
        return join(*map(self.run, blocks))


def command_reason(command, powershell=False):
    try:
        judge = Judge(powershell)
        flow = judge.text(command)
        return flow if isinstance(flow, str) else judge.screen
    except (ValueError, RecursionError):
        # The shell will most likely refuse this line too. Coarse check: a reader and a covered name anywhere in it.
        words = re.split(r"[\s'\"`;|&()<>=]+", command)
        return FILE + " (the command line could not be split)" if any(map(covered, words)) and READERS & set(words) else None


def decide(tool, inp):
    """Why this tool call must not run, or None."""
    if tool == "Read" and covered(inp.get("file_path") or ""):
        return FILE
    if tool == "Grep" and inp.get("output_mode") == "content" and any(covered(inp.get(k) or "") for k in ("path", "glob")):
        return GREP_FILE
    return command_reason(inp.get("command") or "", tool == "PowerShell")


FILE_HINT = ("Use a value without printing it: T=$(jq -r .a.b FILE.json) or T=$(grep '^NAME=' FILE | cut -d= -f2-) inside the command "
             "that needs it. Names only: jq '[paths(scalars)|map(tostring)|join(\".\")]' FILE.json, or for lines NAME=value: cut -s -d= -f1 FILE. "
             "One harmless setting: jq -r .url FILE.json or grep '^NAME=' FILE.")
HINT = {
    ENV: "Names only: env | cut -s -d= -f1, or env | grep NAME | sed 's/=.*//'. One harmless setting: env | grep '^NAME='.",
    VAR: "To see whether it is set: [ -n \"$NAME\" ] && echo set.",
    STORED: "Use a token without printing it: T=$(gh auth token) inside the command that needs it. For docker compose config add "
            "--no-interpolate --no-env-resolution or pick lines with grep 'image:', for docker inspect name the field with -f.",
    HEADERS: "Leave out -v or --trace (-i shows the response headers), or add 2>/dev/null to -v.",
}
HINT[GREP_ENV] = HINT[ENV]
PS_FILE_HINT = ("Use a value without printing it: $t = (Get-Content FILE.json | ConvertFrom-Json).a.b before the command that needs it. "
                "Names only, for lines NAME=value: (Get-Content FILE) -match '=' -replace '=.*'. One harmless setting: Select-String '^NAME=' FILE.")
PS_HINT = {**HINT, ENV: "Names only: (Get-ChildItem env:).Name.", VAR: "To see whether it is set: [bool]$env:NAME."}


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        data = json.load(sys.stdin)
    except Exception as e:
        print(f"secret-file-guard: could not parse the hook payload ({type(e).__name__}); this call was NOT checked",
              file=sys.stderr)
        sys.exit(1)
    tool = data.get("tool_name")
    reason = decide(tool, data.get("tool_input") or {})
    if reason:
        hint = PS_HINT.get(reason, PS_FILE_HINT) if tool == "PowerShell" else HINT.get(reason, FILE_HINT)
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"secret-file-guard: this command {reason}. {hint} "
                                        "If the value itself has to be on the screen, ask the user; do not work around this check.",
        }}))


if __name__ == "__main__":
    main()
