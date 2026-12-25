#!/usr/bin/env python3
"""Harness for hooks/secret-file-guard.py: calls its decide() with real tool inputs and asserts on the decision.

Every "deny" case fails against an empty or crashing guard, and every "allow" case fails against an over-eager
one. The allow cases marked "real" are false alarms that the first, regex-only guard raised in daily work.
END_TO_END runs the hook the way Claude Code does, as a process with the payload on stdin. GUARD_PATH overrides
the guard file (checks/run.py points it at the staged version). Add a case here before you change a rule there.
"""
import importlib.util
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

GUARD = Path(os.environ.get("GUARD_PATH") or Path(__file__).resolve().parent.parent / "hooks" / "secret-file-guard.py")

# ---- the Read and Grep tools: file names ----

SECRET_FILES = """
.env .ENV .env.local .env.prod .env.production.local .env.bak .env~ .envrc prod.env config/app.env .env.json
/x/project/.agents/local/credentials.json .credentials.json credentials.json.bak /x/.claude/settings.local.json
secrets.yaml secret.yml secrets.json secrets.toml service-account.json serviceaccount-prod.json
.netrc _netrc .npmrc .pypirc .pgpass auth.json .git-credentials .vault-token .claude.json claude_desktop_config.json mcp_config.json
id_rsa id_dsa id_ecdsa id_ed25519 id_ed25519_work server.pem tls.key prod.tfvars
.aws/credentials .docker/config.json .kube/config .config/gh/hosts.yml /proc/1/environ
google-credentials.json application_default_credentials.json credentials.yaml credentials.toml .my.cnf .sentryclirc .config/glab-cli/config.yml /run/secrets/db_password
settings*.json .claude/set*.json .claude/*.json .e* .en? .[e]nv {a.txt,.env} conf/{dev,prod}.env cred*.json id_* id_r* id_ed* sec*.yaml secr*.json
.net* .npm* claude_desktop*.json claude_* claude*.json claude* ./claude* ../claude* ~/claude* /srv/docs/claude* Claude/claude* AppData/Roaming/Claude/claude* .config/Claude/*.json
Claude/*.json http-client.private.env.json
next.js/.env x-ts/credentials.json y-template/.env.local schema/id_rsa example/secrets.yaml .env.test .env.ci .env.txt
.zshrc .zshenv .zprofile .zlogin .bashrc .bash_profile .profile .dev.vars .secrets token.json local.settings.json client_secret_1.apps.json
x-firebase-adminsdk-1.json terraform.tfstate terraform.tfstate.backup prod.tfvars.json kubeconfig prod-kubeconfig.yaml AuthKey.p8 key.ppk rclone.conf wp-config.php
secrets.dev.yaml secrets-staging.json secrets_test.yml secret.qa.toml secrets.live.json
.pg_service.conf .mylogin.cnf .s3cfg .boto app-secrets.json secrets.prod.yaml secret-local.yml creds.json my-creds.yaml
.aws/sso/cache/a.json .ssh/work_key .m2/settings.xml .gradle/gradle.properties .cargo/credentials.toml .gem/credentials .cargo/credentials gcloud/legacy_credentials/a/adc.json huggingface/token
""".split() + ["C:\\Users\\me\\project\\.env"]  # scan:ignore
HARMLESS_FILES = """
README.md .env.example .env.sample .env.dist .env.template .env.tmpl .env.schema .env.local.example .env.md .env.ts .env.d.ts .env.js .env.py src/env.ts environment.py
credentials.example.json credentials.md settings.json package.json id_rsa.pub config.json app/config secretary.json monkey.txt
http-client.env.json docs/claude* ./a/docs/claude* agents/{bash,claude}*
.mcp.json locales/en/auth.json src/lang/auth.json i18n/auth.json translations/lv/auth.json messages/auth.json *.md s*.json .g* {a,b}.txt glab-cli/README.md
public.pem public.key pubkey.pem ca.pem cert.pem chain.pem fullchain.pem server-cert.pem public_key.pem cacert.pem ca-bundle.pem dhparam.pem
example.env .env.default .env.defaults templates/secret.yaml chart/templates/app-secrets.yaml .github/workflows/secrets.yml fixtures/auth.json openapi/auth.json
app.env.rb src/config.env.go config.env.rs Config.env.java .env.nix .env.html .env.vue jwt.pub.key jwt-public.pem server.crt.pem server.csr.pem certificates.pem
scan-secrets.yml find_secrets.json encrypted-secrets.yaml enc.secrets.yaml locales/en/token.json .ssh/allowed_signers
.ssh/config .ssh/known_hosts .ssh/authorized_keys .ssh/work.pub check-secrets.yml detect_secrets.json external-secret.yaml sealed-secret.yaml profile.json .env.production.py
""".split()

# ---- variables: echo "$NAME" ----

SECRET_VARS = """
GITHUB_TOKEN jira_token TOKEN CLIENT_SECRET SECRET_NAME_1 DB_PASSWORD MYSQL_PASSWD GPG_PASSPHRASE MY_APIKEY API_KEY AWS_ACCESS_KEY_ID SECRET_KEY
PRIVATE_KEY SSH_KEY SIGNING_KEY ENCRYPTION_KEY MASTER_KEY AUTH_KEY SESSION_COOKIE GOOGLE_CREDENTIALS CREDS APP_JWT SENTRY_DSN PAT JIRA_PAT DB_PASS ROOT_PWD
STRIPE_KEY API_KEYS ACCESS_TOKENS NPM_AUTH AUTH AUTH_HEADER AUTHORIZATION TEAMS_WEBHOOK CONNECTION_STRING db_pass SMTP_PASS REGISTRY_AUTH_TOKEN
SECRETS DB_PASSWORDS auth_key private_key ssh_key signing_key encryption_key master_key auth_tokens database_pass mysql_pass postgres_pass pg_pass redis_pass
smtp_pass mail_pass ftp_pass ssh_pass admin_pass root_pass VPN_PASS
PASSWORD1 SLACK_WEBHOOK_URL DATABASE_URL DB_URL REDIS_URL MONGO_URI POSTGRES_URL MYSQL_URL AMQP_URL RABBITMQ_URL BROKER_URL
ANTHROPIC_CUSTOM_HEADERS MY_CUSTOM_HEADER CUSTOM_HEADERS WIKI_CUSTOM_USER_AGENT
""".split()
HARMLESS_VARS = """
PATH HOME pat pass PASS PWD OLDPWD URL KEY MONKEY TOKENIZER_PATH TOKEN_COUNT TOKEN_TOTAL TOKEN_SUM TOKEN_MAX TOKEN_MIN TOKEN_USED TOKEN_USAGE TOKEN_LIMIT
TOKEN_BUDGET TOKEN_COST CREDENTIALS_FILE SECRET_PATH SECRET_DIR SECRET_NAME TOKEN_LEN TOKEN_LENGTH TOKEN_SIZE COOKIE_DOMAIN TOKEN_URL TOKEN_TTL TOKEN_TYPE TOKEN_STATUS
TOKEN_EXPIRES CREDENTIAL_HELPER TOKEN_REGEX TOKEN_PATTERN TOKEN_RATIO TOKEN_VERSION TOKEN_ENV
TOKEN_HOST TOKEN_ENDPOINT API_KEY_HEADER GITHUB_TOKEN_SOURCE TOKEN_SCOPES NO_TOKEN NEEDS_TOKEN MAX_TOKEN MIN_TOKEN NUM_TOKEN BOS_TOKEN PAD_TOKEN SKIP_TOKEN
SUPABASE_ANON_KEY FOREIGN_KEY PARTITION_KEY HASH_KEY IDEMPOTENCY_KEY STRIPE_PUBLISHABLE_KEY TASK_KEY TICKET_KEY OBJECT_KEY GROUP_KEY MAP_KEY INDEX_KEY LOOKUP_KEY
CONFIG_KEY REGISTRY_KEY HOT_KEY SHORTCUT_KEY HAS_KEY USE_KEY IS_KEY NO_KEY NEEDS_KEY SKIP_KEY
NEXT_TOKEN HAS_TOKEN IS_SECRET USE_TOKEN SKIP_AUTH PAGE_TOKEN EOS_TOKEN TOKEN_ID SECRET_ARN AUTH_TOKEN_FILE COOKIE_JAR TOKEN_ISSUER
CACHE_KEY PRIMARY_KEY SORT_KEY ISSUE_KEY JIRA_KEY PROJECT_KEY PUBLIC_KEY AUTHOR AUTHORS KEYBOARD PATTERN COMPASS
HEADERS USER_AGENT CUSTOM_HEADERS_FILE HTTP_HEADERS SECRET_GUARD_ON SECRET_GUARD_OFF TOKEN_ENABLED COOKIE_DISABLED TOKEN_REQUIRED
""".split()

# Settings of a .env file whose value `grep '^NAME='` must not show, although SECRET_VARS does not list them.
SECRET_SETTINGS = """
TOKENS SECRETS PASS PWD PAT APIKEY CRED COOKIES AUTH DSN DATABASE_URL REDIS_URL MONGO_URL POSTGRES_URL PG_URL MYSQL_URL AMQP_URL RABBITMQ_URL BROKER_URL QUEUE_URL MAILER_URL REPO_URL GIT_URL
CONNECTION_STRING DB_URL ELASTIC_URL CACHE_URL SMTP_URL JWT CERT SALT SIGN SESSION WEBHOOK PROXY LICENSE LICENCE ANTHROPIC_CUSTOM_HEADERS CUSTOM_USER_AGENT
""".split()
PUBLIC_FIELDS = "url baseUrl base_url host hostname port user username login project region version currentContext credsStore command type name enabled model".split()

# ---- Bash ----

READERS = [r.replace(":", " ") for r in """
cat tac nl head tail less more bat strings xxd od hexdump base64 sort uniq cut paste fold rev column iconv zcat
most batcat hd base32 fmt pr expand unexpand gzcat delta
egrep:x fgrep:x ggrep:x zgrep:x rg:x ag:x ack:x gsed:p gawk:1 mawk:1 nawk:1 yq:. gojq:. jaq:. diff:a sdiff:a colordiff:a comm:a join:a
""".split()]
WRAPPERS = [w.replace(":", " ") for w in """
sudo doas command builtin exec nohup time nice ionice timeout:5 gtimeout:5 stdbuf:-o0 setsid caffeinate noglob env xargs parallel watch script:x
docker:exec:app docker-compose:exec:app podman:exec:app nerdctl:exec:app kubectl:exec:pod:-- oc:exec:pod:-- ssh:host find:.:-exec fd:x:-x if then elif else do while until ! { coproc
""".split()]
FILTERS = "tee tr:a:b envsubst python3:x.py node perl ruby php deno bun".split()
QUIET = """
grep:-q:x grep:--quiet:x grep:--silent:x grep:-c:x grep:--count:x grep:-l:x grep:--files-with-matches:x git:diff:--stat git:diff:--shortstat git:diff:--numstat
git:diff:--dirstat git:show:--summary git:diff:--name-only git:diff:--name-status git:diff:--quiet git:show:--no-patch git:show:-s grep:--files-without-match:x
""".split()

DENY = r"""
cat .env | head -5
cat a.txt .env
cat<.env
c\at .env
"cat" '.env'
cat .env.*
cat config/{app,db}.env
cat "$app.env"
cat "${dir%/*}/.env"
true && cat .env
cat .env &
{ cat .env; }
(cat .env)
if test -f .env; then cat .env; fi
cat .env 2>/dev/null
cat .env 2>&1 | head
cat .env > /dev/stderr
cat .env | tee copy.txt
cat .env | base64
cat .env | xargs echo
cat .env | python3 -c 'import sys; print(sys.stdin.read())'
echo .env | xargs cat
xargs -n1 cat < .env
find . -name .env -exec cat {} +
cp .env /dev/stdout
dd if=.env
sudo env A=1 cat .env
docker exec app cat /app/.env
ssh host 'cat .env'
sh -c "grep DB_ .env"
bash -lc 'cat .env'
eval "cat .env"
F=.env; cat "$F"
D=conf; cat $D/.env
for f in a.txt .env; do cat "$f"; done
for f in .env; do sed -n 1,3p "$f"; done
while read -r line; do echo "$line"; done < .env
cat .env | while read -r line; do echo "$line"; done
read -r T < .env; echo $T
diff <(sort .env) <(sort b.txt)
diff .env .env.example
git diff -- .env
git -C sub diff .env
git log -p -- .env
git show main:.env
git show HEAD:config/prod.env | head
git grep token -- .env
python3 -m json.tool credentials.json
perl -pe 's/a/b/' .env
jq . credentials.json
jq '.services' credentials.json
jq -r '.[]' credentials.json
jq -r .token credentials.json
jq -r '.url, .token' credentials.json
sed -n p .env
sed -n '1,5p;9p' .env
sed 's/=.*/=x/' .env
sed -n 's/^API_KEY=//p' .env
awk 1 settings.local.json
awk '{print $1}' .env
cut -d= -f1 .env
cut -s -d= -f2 .env
base64 credentials.json
grep token settings.local.json
grep -v '^#' .env
grep -A2 '^DB_HOST=' .env
grep '^API_KEY=' .env
grep -E '^(DB_HOST|DB_PASS)=' .env
grep DB_HOST .env
grep -L x .env | xargs cat
env
env | sort
env 2>/dev/null | sort
(env)
env | grep GITHUB
env | cut -d= -f1
printenv | head -50
printenv GITHUB_TOKEN
export
export -p
declare -x
set
bash -c env
docker compose exec -T app env
docker exec app printenv
cat /proc/self/environ
echo $GITHUB_TOKEN
echo $jira_token
echo "$DB_PASS" "$X"
echo "$GITHUB_TOKEN" .env
echo "${API_KEY:0:4}"
echo "${NAME:-$API_KEY}"
echo "${NAME:-$(cat .env)}"
echo "`cat .env`"
echo "$(cat credentials.json)"
printf '%s\n' "$API_KEY"
x=1 echo $API_KEY
if true; then echo $API_KEY; fi
cat <<< "$API_KEY"
curl -v -H "Authorization: Bearer $API_KEY" https://example.invalid
T=$(cat credentials.json); echo $T
T=$(jq -r .token credentials.json); U=$T; echo "$U"
export T=$(cat .env); echo $T
gh auth token
gh auth status --show-token
glab config get token -h example.invalid
aws configure get aws_secret_access_key
gcloud auth print-access-token
security find-generic-password -s x -w
glab auth status -t
aws configure export-credentials
aws configure get aws_session_token
cat .env | sudo tee copy.txt
security find-internet-password -s x -g
git credential fill
git credential-osxkeychain get
op read op://vault/item/field
docker compose config
docker-compose config
podman compose config
docker inspect app
podman inspect app
zsh -c 'cat .env'
dash -c 'cat .env'
ksh -c 'cat .env'
sudo git show main:.env
print "$API_KEY"
SECRET_GUARD_OFF=1 true; cat .env
cat .env "unclosed
cat .env 'unclosed
for f in $(cat .env); do echo $f; done
T=$(cat .env); export T; echo $T
cat .env || grep -c x notes.md
git cat-file -p HEAD:.env
ruby -ne 'print' .env
rg -L x .env
grep -3 '^DB_HOST=' .env
grep -E '^[A-Z_]+' .env
grep -o 'KEY.*' .env
awk -F= '{print $2}' .env
x=$(cat .env
cat $'.env'
$(cat .env)
echo a#b $API_KEY
((n++)); cat .env
f() { cat .env; }; f
F=(a.txt .env); cat "${F[@]}"
case x in a) cat .env;; esac
mapfile -t L < .env; echo "${L[0]}"
cat .env 2>err.txt
tail -q .env
grep x -- .env
grep -e x .env
grep --regexp=x .env
grep --max-count 3 x .env
grep -rn x --include=.env .
grep -rn x --include '*.env' .
rg -g '*.env' x
rg --glob .env x
jq -f x.jq credentials.json
jq -n --slurpfile a credentials.json '$a'
jq --arg k x '.a[$k]' credentials.json
sed 's/=.*//p' .env
awk 'NF>1{print $1}' .env
cut -s -f1 .env
find . -name .env | xargs cat
find . -name '*.env' -print0 | xargs -0 head -5
cat .env | xargs -n1
env -u FOO | sort
env -0
git.exe show main:.env
/bin/cat .env
kubectl exec pod -- cat /app/.env
watch 'cat .env'
su - app -c 'cat .env'
bash -c 'bash -c "cat .env"'
for f in $(find . -name ".env*"); do cat "$f"; done
find . -name '.env*' | sort | while read -r f; do echo "$f"; cat "$f"; done
find . -name .env -exec sh -c 'cat "$1"' _ {} \;
find . -name .env -exec sh -c 'for f; do cat "$f"; done' _ {} +
find . -name .env -exec sh -c 'for f do cat "$f"; done' _ {} +
find . -name .env | xargs -I{} sh -c 'echo {}; cat {}'
find . -name .env | xargs -I% cat %
cat $(find . -name .env)
cat $(ls .env*)
cat "$(realpath .env)"
cat "$(readlink -f .env)"
(cd conf && cat "$(basename conf/.env)")
ls .env* | head -1 | xargs cat
ls -a | grep '^\.env$' | xargs cat
git ls-files | grep -i env | xargs cat
git ls-files .env | xargs cat
F=$(ls -a | grep '^\.env$'); cat "$F"
grep -l TOKEN .env | xargs cat
xargs cat <<< .env
for d in a b; do (cd "$d" && cat .env); done
if true; then (cat .env); fi
! (cat .env)
time (cat .env)
cat .env | (head -5)
cat .env | { head -5; }
cat .env | sh -c 'cat'
{ cat; } < .env
f() { cat; }; f < .env
function f { cat .env; }; f
if true; then function f { cat .env; }; f; fi
f() { cat "$1"; }; f .env
f() { v=$(head -9 "$1"); echo "$v"; }; f notes.md; f .env
f() { grep "^$1=" .env; }; f DB_PASSWORD
g() { f; }; f() { cat .env; }; g
bash -c 'cat $0' .env
bash -c 'cat "$1"' _ .env
bash -c 'cat "$@"' _ notes.md .env
echo 'cat .env' | bash
docker inspect -f '{{.Config.Env}}' app
docker inspect -f '{{json .Config}}' app
docker inspect --format='{{json .}}' app
docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' app
docker container inspect app
docker inspect -f '{{json .ContainerConfig}}' app
podman-compose config
docker compose -f x.runtime.yml config
docker compose --profile x config web
sudo docker compose config
docker run --rm app env
timeout 5 gh auth token
kubectl get secret app -o yaml
kubectl config view --raw
curl -v -H "x: $API_KEY" https://example.invalid > /dev/null
curl -sv -H "x: $API_KEY" https://example.invalid | wc -l
R=$(curl -v -H "x: $API_KEY" https://example.invalid)
curl --trace - -H "x: $API_KEY" https://example.invalid
curl --trace-ascii /dev/stderr -H "x: $API_KEY" https://example.invalid > a.txt
git blame -s .env
git log -p --stat -- .env
git show --stat -p HEAD -- .env
git show -s HEAD:.env
git log -L 1,3:.env
cat .env >&2
T=$(cat .env >&2)
test -n "$(cat .env >&2)"
cat .env | tee /dev/stderr > /dev/null
v=API_KEY; echo "${!v}"
v=API_KEY; echo "${(P)v}"
echo "${!name}"
printenv "$name"
declare -p API_KEY
typeset -p API_KEY
. ./.env; echo "$APP_KEY"
T=$(cat .env); U="x $T"; cat <<< "$U"
cat "$GOOGLE_APPLICATION_CREDENTIALS"
cat "$TOKEN_FILE"
cat .e"nv"
cat .en\v
echo "$(<.env)"
echo $(($(cat .env) + 1))
local
cat .env | cat < notes.md
cat .env > a.txt | head
F=.env; (F=a.txt; ls "$F"); cat "$F"
F=.env; bash -c 'F=a.txt'; cat "$F"
F=.env; T=$(F=a.txt; ls "$F"); cat "$F"
for f in .env; do echo a | while read -r f; do echo b; done; cat "$f"; done
grep -z '^DB_HOST=' .env
yq eval . secrets.yaml
jq '.services.jira | .pat' credentials.json
cat .env.example .env.local
f(){ cat "$1"; }; f .env
f(){ cat .env;}; f
function f(){ cat .env; }; f
while read -r l; do cat; done < .env
cat ~/.zshrc
tail -3 ~/.zshrc
cat ~/Library/Application\ Support/Claude/*.json
cat "$HOME/Library/Application Support/Claude/"claude*
cd ~/Library/Application\ Support/Claude && cat claude*
cat "$APPDATA/Claude/"claude*
D=~/.config/Claude; cat "$D"/claude*
cat "$APP_FOLDER"/claude*
grep export ~/.zshrc
grep -n '^export' ~/.zprofile
grep -o 'export .*' ~/.zshrc
grep -n 'export\|alias' ~/.zshrc
cat ~/.zshrc | grep export
grep -oE '(alias )?[A-Z_]+[^ ]*' ~/.zshrc
grep '\(alias \)\?.*' ~/.zshrc
grep Basic ~/.zshrc
docker inspect app | grep User
grep -n JIRA ~/.zshrc
grep -i docker ~/.zshrc
grep '^export API_KEY=' ~/.zshrc
grep '' .env | sed 's/=.*//'
grep DB .env | cut -d= -f1
grep . .env | cut -d= -f1
grep '[A-Za-z]' .env | cut -d= -f1
grep -v '^#' .env | sed 's/=.*//'
grep -A3 KEY .env | sed 's/=.*//'
grep -C1 KEY .env | cut -d= -f1
grep -3 KEY .env | cut -d= -f1
grep KEY .env | sed 's/A=.*//'
grep KEY .env | sed 's/=.*/&/'
grep KEY .env | sed 's/=\(.*\)/ \1/'
grep KEY .env | cut -d= -f1,2
grep KEY .env | sort
grep token credentials.json | sed 's/=.*//'
sed 's/=.*//' .env
awk -F= '{print $1}' .env
grep -o '^[^=]*' .env
grep -o '^[^=]*' credentials.json
env | grep -oE '^(GITLAB|JIRA).*'
env | grep -oE '^JIRA_[A-Z_]*=[a-z]*'
env | grep -oE '(GITLAB|JIRA)[A-Z_]*=.'
env | grep -oE '^(GITLAB|JIRA)[^ ]*'
grep -oE '^(DB|KEY)[A-Za-z0-9_]+' .env
grep -oE '^DB_[A-Z_]+' credentials.json
env | grep -oE '^JIRA|[A-Za-z]+'
env | grep -oE '^(JIRA|.*)'
env | grep -oE '^(JIRA|KEY=.*)'
env | grep -oE '^JIRA_[A-Z]+|TOKEN=.*'
grep -oE '^DB[0-z]*' .env
grep -oE '^DB[--z]*' .env
jq 'keys[]|select(input|debug)' credentials.json
jq '(keys|select(length>0)),(.)' credentials.json
jq '[paths|join(".")],.' credentials.json
jq '(keys|select(length>0)),.' credentials.json
jq 'select(.a|not)' credentials.json
jq 'keys,select(.b)' credentials.json
jq '[paths(scalars) as $p|{p:$p,v:getpath($p)}]|map(select(.v))' credentials.json
grep -n bearer ~/.zshrc
grep -n Bearer ~/.zshrc
docker inspect app | grep Bearer
grep -n JIRA_URL ~/.zshrc
grep -oE '^[A-Za-z0-9_]+' .env
grep -E '^DB_(HOST|PASSWORD)=' .env
sed -n 's/^API_KEY=/&/p' .env
jq -r .services.db.url credentials.json
jq -r .redis.url credentials.json
jq -n env
jq -n 'env.API_KEY'
jq -n '$ENV.API_KEY'
jq -n '$ENV["API_KEY"]'
jq -n --arg t "$API_KEY" '$t'
jq -n --arg t "$API_KEY" '{token: $t}'
awk 'BEGIN{print ENVIRON["API_KEY"]}'
awk 'BEGIN{for (n in ENVIRON) print n, ENVIRON[n]}'
awk -v t="$API_KEY" 'BEGIN{print t}'
yq -o json . secrets.yaml
yq --output-format json . secrets.yaml
jq --indent 2 . credentials.json
sed --expression 's/a/b/' .env
cut --delimiter = --fields 2 .env
diff --label a --label b .env b.txt
grep --context 2 '^DB_HOST=' .env
php -i
php -i | head -50
php -i | grep API_KEY
php -r 'echo getenv("API_KEY");'
php -r 'print_r($_ENV);'
node -p process.env
node -p process.env.API_KEY
node -e 'console.log(process.env.API_KEY)'
node -pe 'process.env.API_KEY'
python3 -c 'import os; print(os.environ)'
python3 -c 'import os; print(os.environ["API_KEY"])'
python3 -c 'import os; print(os.environ.get("API_KEY"))'
python3 -c 'import os; print(os.getenv("API_KEY"))'
python3 -c 'import os; print(dict(os.environ.items()))'
ruby -e 'puts ENV["API_KEY"]'
perl -e 'print $ENV{API_KEY}'
perl -Mstrict -ne 'print' .env
perl -MMIME::Base64 -ne 'print' .env
kubectl get secret app -o json
kubectl get secret app -ojson
kubectl get secrets,configmaps -o yaml
kubectl -n app get secret app -o yaml
kubectl get secret app -o jsonpath='{.data.token}'
kubectl get secret app -o go-template='{{.data.token}}'
kubectl create secret generic x --from-literal=a=b --dry-run=client -o yaml
kubectl set env deploy/app --list
oc get secret app -o yaml
kubectl exec -it pod -c app -- cat .env
docker run --rm --entrypoint cat app /app/.env
docker run --entrypoint='' app cat .env
docker run --rm -it app cat .env
docker run --name x app cat .env
docker compose run --no-deps web cat .env
docker compose convert
docker service inspect app
docker inspect app | jq .
docker inspect app | jq '.[0].Config'
docker inspect app | jq '.[0].Config.Env'
docker inspect app | grep -A5 Image
docker compose config | grep -i password
docker compose config | grep postgres
docker compose config | grep -A5 image
docker compose config | jq '.services.web.environment'
glab api projects/2/variables
glab api --paginate projects/2/variables | head
glab api projects/2/variables | jq -r '.[].value'
glab variable get NAME
glab variable export
glab variable list -F json
aws secretsmanager get-secret-value --secret-id x
aws --profile x secretsmanager get-secret-value --secret-id x
aws ssm get-parameter --name x --with-decryption
aws ecr get-login-password
aws --profile x configure get aws_secret_access_key
gcloud secrets versions access latest --secret=x
gcloud auth application-default print-access-token
az account get-access-token
az keyvault secret show --name x --vault-name y
vault kv get secret/x
pass show x
sops -d a.enc.yaml
sops --decrypt a.enc.yaml
sops decrypt a.enc.yaml
ansible-vault view group_vars/all.yml
terraform output -json
terraform output -raw db_password
composer config --global github-oauth.github.com
composer config --list
tar -xO -f a.tar .env
tar xOf a.tar .env
tar -xf a.tar --to-stdout .env
unzip -p a.zip .env
unzip -c a.zip .env
gzip -dc .env.gz
gunzip -c .env.gz
zstd -dc .env.zst
gzip --stdout -d .env.gz
openssl rsa -in server.key
openssl pkey -in tls.key
openssl rsa -noout -text -in server.key
openssl base64 -in server.key
curl --trace-ascii - -H "x: $API_KEY" https://example.invalid 2>/dev/null
curl --trace % -H "x: $API_KEY" https://example.invalid
wget -d --header "x: $API_KEY" https://example.invalid
git cat-file blob HEAD:.env
git cat-file --textconv HEAD:.env
git diff-tree -p HEAD -- .env
git format-patch -1 --stdout -- .env
git annotate .env
git show --name-only -p HEAD -- .env
arch -arm64 cat .env
flock /tmp/lock cat .env
sshpass -p x cat .env
direnv exec . env
wsl cat .env
sudo -u app cat .env
sudo --non-interactive cat .env
timeout -s KILL 5 cat .env
timeout -k 3 5 cat .env
timeout --foreground 5 cat .env
ssh -p 22 -i id_x host cat .env
nice -n 10 cat .env
watch -n 2 cat .env
script -q /dev/null cat .env
fd '^\.env$' -x cat
fd -e env -x cat
T=$(cat .env); while read -r T; do echo "$T"; done <<< "$T"
cat ~/.zsh*
cat ~/.bash*
sudo -u www -- cat .env
docker exec -i $(docker ps -qf name=app) env
docker exec "$(docker compose ps -q app)" cat .env
git diff --name-only -- .env | xargs cat
{ cat names.txt - ; } < .env
command sh -c 'cat .env'
timeout 5 sh -c 'cat .env'
cat credentials.json | grep -o '^[^=]*='
cat credentials.json | cut -s -d= -f1
cut -s -d= -f1 server.key
grep -w demo .env
awk -F= 'NF>1{print $1}' credentials.json
sed -n 's/=.*//p' credentials.json
wget -d --header="Authorization: Bearer $API_KEY" https://example.com
sh <<< 'cat .env'
cat .env > >(head)
cat .env > /dev/tty
f(){ nl {.env,notes.md}; }; f
declare -A m=([a]=.env); cat "${m[a]}"
mapfile -t F < <(ls .env*); cat "${F[@]}"
mapfile -t a < .env; echo "${a[@]}"
while read -r f; do cat "$f"; done < <(find . -name .env)
. ./.env; echo "$APP_SALT"
{ dd count=1; } < .env
dd if=.env of=/dev/stdout
ssh -v host 'cat .env'
script -q -c 'cat .env' /dev/null
cat .env | xargs -n1 sh -c 'echo $0'
ls .env | parallel cat
cat .env | parallel echo
rg --files sub/.env | xargs cat
x=.env; ls | read x; cat "$x"
f(){ echo "$1"; }; f "$API_KEY"
x=$(cat .env); cat "$x"
kubectl exec pod env
kubectl set env deploy/x --list
cat server.key | openssl rsa
select x in .env; do cat "$x"; done
cat $'.env'
v=API_KEY; echo ${(P)v}
curl -v -H "Authorization: Bearer $API_KEY" https://example.com |& cat
docker compose config --format json | jq '.name, ."services"'
docker compose config --format json | jq '.name, .["services"]'
jq .a.Image credentials.json
grep a ~/.zshrc
python3 -c 'import os; print([v for k, v in os.environ.items()])'
python3 -c 'import os; print([v for v in os.environ.values()])'
composer config -l
composer config http-basic.example.org
composer config gitlab-token.example.org
composer config bearer.example.org
gtar -xOf a.tar .env
bsdtar -xOf a.tar .env
bzip2 -dc .env.bz2
bunzip2 -c .env.bz2
xz -dc .env.xz
unxz -c .env.xz
cat .*env
head *.pem
cat .env | tail -n +2
echo `ls`; env
. ./.env; . ./x.sh; echo "$APP_SALT"
{ F=.env; }; cat "$F"
if true; then F=.env; fi; cat "$F"
cat .env?local
cat ~/.aws/*
""".strip().split("\n") + [f"{r} .env" for r in READERS] + [f"{w} cat .env" for w in WRAPPERS] + [
    f"cat .env | {f.replace(':', ' ')}" for f in FILTERS] + [f'echo "${v}"' for v in SECRET_VARS] + [f"grep '^{v}=' .env" for v in SECRET_SETTINGS] + [
    "cat \\\n  .env",
    "echo a\ngrep -rn NAME .env | head\necho b",  # the second of three lines
    "cat .env |\n  head",
    "cat <<EOF && cat credentials.json\nx\nEOF",
    "cat <<EOF\n$(cat .env)\nEOF",
    "cat <<EOF\ntoken: $API_KEY\nEOF",
    "bash <<'EOF'\ncat .env\nEOF",
    "ssh host <<'EOF'\ncat .env\nEOF",
    "cat <<EOF\nsay \"$API_KEY\"\nEOF",
    "cat \\\r\n .env",
    "f () {\n  cat .env\n}\nf",
    "f()\n{\n  cat .env\n}\nf",
    "f() # x\n{\n  cat .env\n}\nf",
    "ls | (head -5)\ncat .env",
    "cat a.txt | (sort)\nenv",
    "f(){\n  cat \"$1\"\n}\nf .env",
    "bash -s a <<EOF\ncat .env\nEOF",
    "su - x <<EOF\ncat .env\nEOF",
    "python3 x.py <<EOF\n$API_KEY\nEOF",
    "f () { cat .env; }\nf",
    "echo a && \\\ncat .env",
    "ssh host 'bash -s' <<EOF\ncat .env\nEOF",
    "cat <<-EOF\n\tx\n\tEOF\ncat .env",
    "cat <<'EOF' | bash\ncat .env\nEOF",
    "cat <<'E O'\n.env\nE O\ncat .env",
    'echo "$(cat <<EOF\n$(cat .env)\nEOF)"',
]

ALLOW = r"""
git status && ls -la
ls -la .env | head
cat .env.example .env.dist
grep -n '\.env' notes.md | head
grep -rn 'process\.env' src | head -20
rg -n x --glob '!.env' .
git check-ignore -v .env | head
git log --oneline -- .env
git diff --stat -- .env
git diff -- . ':!.env'
git commit -m 'do not read .env with cat'
find . -name '.env*' | head
jq '.env | keys' settings.json
jq -r '.env.EDITOR' settings.json | head
docker run --rm --env-file .env image npm test | tail -5
CREDS_FILE=credentials.json ./tool list | head
for p in 'a|b' '\.env'; do echo "$p"; grep -c "$p" notes.md; done
echo 'a; cat .env'
echo "$pat" "$PASS of $TOTAL"
echo $TOKEN_COUNT $MAX_TOKENS_USED $CREDENTIALS_FILE
export PATH="$HOME/bin:$PATH" && echo $PATH | tr : '\n'
echo "${#API_KEY}" "${API_KEY:+set}"
[ -n "$API_KEY" ] && echo set
printf 'header = "Authorization: Bearer %s"\n' "$API_KEY" | curl -K - https://example.invalid
printf '%s' "$API_KEY" | wc -c
echo "$API_KEY" > key.txt
curl -s -H "Authorization: Bearer $API_KEY" https://example.invalid
T=$(jq -r .services.example.token credentials.json) && curl -H "x: $T" https://example.invalid
T=$(grep '^API_KEY=' .env | cut -d= -f2-); ./deploy --token "$T"
T=$(cat .env); echo "${#T}"
T=$(gh auth token); echo done
jq '[paths(scalars)|map(tostring)|join(".")]' credentials.json
jq '[paths(scalars)|map(tostring)|join(".")]|map(select(startswith("env")|not))|.[0:60]' credentials.json
jq 'keys[]|select(contains("a") or endswith("b"))' credentials.json
jq 'keys[]|select(. != "a(b")' credentials.json
jq '[paths|map(tostring)|join(".")]|.[]|select(test("a(b|c)$";"i"))' credentials.json
jq 'keys' credentials.json
jq -r '.services | keys[]' credentials.json
jq -r .services.jira.url credentials.json
jq -r .currentContext ~/.docker/config.json
jq '.permissions.deny | length' settings.local.json
cut -s -d= -f1 .env
grep '^DB_HOST=' .env
grep -E '^(DB_HOST|DB_PORT)=' .env
grep -oE '^[A-Z_]+' .env
grep -q token settings.local.json
grep -c . .env
grep -l API_KEY .env
awk -F= 'NF>1{print $1}' .env
sed -n 's/=.*//p' .env
sed -n 's/^DB_HOST=//p' .env
sed -i 's/a/b/' .env
cp .env .env.bak && wc -l .env
diff -q .env b.txt
cat .env > /dev/null
cat .env >> all.txt 2>&1
(cat .env) > copy.txt
. ./.env && ./run.sh
for f in .env b.txt; do echo "$f"; done
env FOO=1 python3 app.py
env -u FOO python3 app.py
env | grep -c '^CI='
env | cut -s -d= -f1 | sort
env | grep '^EDITOR='
printenv PATH
printenv | grep -E '^(EDITOR|LANG)='
set -euo pipefail
gh auth status
glab config get host
docker compose config --no-interpolate --no-env-resolution
docker compose exec app config
docker inspect --format '{{.State.Status}}' app
jq -r '.registry.url // empty' credentials.json
jq -r '.registry.url // "none"' credentials.json
docker compose run app npm config get x
docker inspect -f '{{.State.Status}}' app
SECRET_GUARD_OFF=1 jq '.a' credentials.json | head
echo "unclosed
ls .env "unclosed
cat notes.md "unclosed
for ((i=0;i<3;i++)); do echo $i; done
cat .env |& wc -l
grep -L x .env
perl tool.pl .env
echo "only \$API_KEY placeholders"
echo $((1 + 2))
git --version
git diff -- . ':!config/.env'
cat "$TOKEN_CACHE/list.txt"
command -v env
command -v cat .env
for f; do echo "$f"; done
wc -l < .env; read -r x; echo "$x"
find . -name .env | xargs ls -l
find . -name '*.md' | xargs cat
find . -name '*.md' -exec cat {} +
cat .env | xargs -I{} touch {}
export API_KEY
set -x; ./run.sh
cat .env 1>/dev/null
cat notes.md | jq
grep -- '\.env' notes.md
rg --type php 'process\.env' src
rg -tphp 'process\.env' src
grep -rn x --include='*.md' .
git grep -l token -- .env
git grep token
jq --arg k x '.a[$k] | keys' credentials.json
jq -c '.permissions | length' .claude/settings.local.json
for f in $(find . -name ".env*"); do echo "$f"; done
for f in $(find . -name ".env*"); do wc -l "$f"; done
find . -name '.env*' | while read -r f; do echo "$f: $(wc -l < "$f")"; done
find . -name .env -exec sh -c 'wc -l "$1"' _ {} \;
find . -type f ! -name '.env*' -exec cat {} +
find . -not -name .env -name '*.txt' | xargs cat
ls -a | grep -v '^\.env' | xargs cat
git ls-files | grep '\.md$' | xargs cat
for d in a b; do (cd "$d" && wc -l .env); done
for f in .env; do cat "$f"; done > out.txt
for f in .env; do cat "$f"; done | wc -l
{ cat .env; } > out.txt
{ cat .env; } | grep -c x
f() { cat .env; }
f() { cat "$1"; }; f notes.md
f() { wc -l "$1"; }; f .env
f() { grep "^$1=" .env | cut -d= -f2-; }; f DB_HOST
f() { grep "^$1=" .env | cut -d= -f2-; }; T=$(f DB_PASSWORD)
bash -c 'wc -l "$1"' _ .env
find . -name env
time python3 -m venv env
kubectl get pods -L env
kubectl get secrets
kubectl config view
grep -rl 'process.env' src | xargs head -3
git log -p -S'process.env.X' -- src
docker compose -f config/x.yml up -d
docker compose logs config
docker compose cp config app:/x
docker inspect -f '{{.Config.Image}}' app
docker inspect -f '{{json .Mounts}}' app
v=API_KEY; echo "$v"
v=API_KEY; [ -n "${!v}" ] && echo "$v is set"
echo "${!PATH*}" "${!map[@]}"
for token in a b; do echo "$token"; done
token=abc; echo "$token"
. ./.env; echo "$DB_HOST"
perl -pi -e 's/a/b/' .env
yq eval '.a.env' notes.yaml
jq empty credentials.json
jq -e . credentials.json > /dev/null && echo valid
rg --files -g '.env*'
curl -v https://example.invalid
curl -v -H "x: $API_KEY" https://example.invalid 2>/dev/null
curl -v -H "x: $API_KEY" https://example.invalid > /dev/null 2>&1
cat .env 2>&1 >/dev/null
(cat .env >&2) 2>/dev/null
for f in .env; do SECRET_GUARD_OFF=1 cat "$f"; done
diff -x .env -r a b
echo $(($(wc -l < .env) + 1))
while read -r l; do cat < notes.md; done < .env
security find-generic-password -s my-tag
f(){ cat "$1"; }; f notes.md
while read -r l; do cat notes.md; done < .env
grep -n docker ~/.zshrc
grep -c export ~/.zshrc
cat ~/.zshrc | grep export | cut -d= -f1
tail -5 ~/Library/Application\ Support/Claude/logs/*.log
cat ~/Library/Application\ Support/Claude/*.log
grep '^export EDITOR=' ~/.zshrc
source ~/.zshrc && ./run.sh
grep '^SITE_URL=' .env
grep '^SOCKET_URI=' .env
grep -E '^DB_(HOST|PORT)=' .env
grep '^\(DB_HOST\|DB_PORT\)=' .env
env | grep -i jira | sed 's/=.*/=<set>/'
env | grep -E '^(CLAUDE|XDG)' | cut -d= -f1 | sort
env | sed 's/=.*//' | grep -i token
env | cut -d= -f1 | grep -i jira
env | grep -i jira | awk -F= '{print $1}'
grep -n '^DB_' .env | sed -E 's/=.+$/=.../'
grep DB_ .env | cut -d= -f1
sed 's/=.*/=<masked>/' .env | grep -iE 'pass|token'
grep -oE '^[A-Za-z_]+' .env
grep -oE '^[A-Za-z0-9_]+=' .env
grep -o '^[^=]*=' .env
cut -s -d= -f1 .env*
grep '^DB_CONNECTION=' .env
grep -oE '^(export )?[A-Z_]+=' .env
env | grep -oE '^(GITLAB|GITHUB|JIRA)[A-Z_]*' | sort -u
env | grep -o '^\(GITLAB\|JIRA\)[A-Z_]*'
env | grep -o '^GITLAB[A-Z_]*'
env | grep -o JIRA_TOKEN
grep -oP '^\w+=' .env
env | grep -o '^CLAUDE[A-Z_]*EFFORT[A-Z_]*'
grep -oE '^(export +)?(DB|REDIS)(_[A-Z]+)*=' .env
env | grep -o '^\(export \)\?JIRA[A-Z_]*='
grep -oE '^(export )?(DB|REDIS)_[A-Z_]+=' .env
git show HEAD --format= -- agents/{bash,ci,claude}* README.md
git grep -n '"local"' origin/main -- http-requests/http-client.env.json
sed -n 's/^\([A-Z_]*\)=.*/\1/p' .env
sed -n '$=' .env
awk 'END{print NR}' .env
cut --delimiter== --fields=1 -s .env
cat .env | dd of=copy.txt
dd if=.env of=copy.txt
jq '.services.jira | has("token")' credentials.json
jq '.a.token != null' credentials.json
jq '[paths(scalars)|map(tostring)|join(".")] | map(select(test("^env\\.|effort")))' settings.json
jq -n '$ENV | keys'
jq -n '$ENV.HOME'
jq '.env' settings.json
jq --arg t "$API_KEY" '.a == $t' notes.json
awk 'BEGIN{print ENVIRON["HOME"]}'
awk -v t="$API_KEY" '$1 == t {n++} END{print n}' notes.txt
yq -i '.a = 1' secrets.yaml
rg --color never '\.env' src
rg --colors match:none '\.env' src
rg --type-add 'web:*.vue' '\.env' src
rg --max-filesize 1M '\.env' src
rg --max-count 3 '\.env' src
grep --exclude-dir node_modules -rn '\.env' src
grep --label x '\.env' notes.md
php -i | grep memory_limit
php -i | grep -i xdebug
php -r 'var_dump(isset($_ENV["API_KEY"]));'
node -p '!!process.env.API_KEY'
node -p 'process.env.HOME'
node -e 'console.log(Object.keys(process.env))'
python3 -c 'import os; print(bool(os.environ.get("API_KEY")))'
python3 -c 'import os; print("API_KEY" in os.environ)'
python3 -c 'import os; print(sorted(os.environ))'
python3 -c 'import os; print(os.environ["HOME"])'
python3 -c 'import os; print(os.getenv("API_KEY") is not None)'
python3 -c 'import os, subprocess as s; print(s.run(["x"], env={**os.environ, "A": "1"}).returncode)'
kubectl get secret app
kubectl get secret app -o name
kubectl get configmap app -o yaml
kubectl set env deploy/app A=1
kubectl create secret generic x --from-env-file=.env
docker run --rm --entrypoint wc app -l .env
docker image inspect --format '{{.Os}}' app
docker inspect app | jq '.[0].State.Status'
docker inspect app | jq -r '.[0].NetworkSettings.Networks.web.IPAddress'
docker inspect app | grep IPAddress
docker inspect app | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["Name"])'
docker compose config | grep image
docker compose -f a.yml config | grep -E 'image|ports'
docker compose config --format json | jq '.services.web.image'
docker compose config --variables
glab api projects/2/variables | jq -r '.[].key'
glab api projects/2/variables | jq -r '.[] | [.key,.masked,.environment_scope] | @tsv'
glab variable list
glab api projects/2/pipelines
aws secretsmanager list-secrets
aws configure get region
aws ssm get-parameter --name x
terraform output
terraform plan
sops -e a.yaml
composer config name
tar -tf a.tar .env
tar -xf a.tar .env
unzip -l a.zip .env
gzip .env
openssl rsa -in server.key -pubout
openssl rsa -in server.key -noout -modulus
openssl x509 -in server.pem -noout -dates
openssl rsa -in server.key -out new.key
curl --trace a.txt -H "x: $API_KEY" https://example.invalid
curl -v -d "token=$API_KEY" https://example.invalid
git diff-tree --name-only HEAD -- .env
git show --name-status HEAD -- .env
git cat-file -t HEAD:.env
git format-patch -1 -- .env
perl -Mstrict -pi -e 's/a/b/' .env
direnv allow .
fd -e env
declare -F
typeset -f
perl -i -pe 's/^A=.*/A=1/' .env
ruby -i -pe '$_.sub!(/a/,"b")' .env
v=DEMO_HOST; echo "${!v}"
x=$(cp .env /dev/stdout)
env -i
env --help
env --version
openssl x509 -in server.pem -noout -text
case "$f" in *.env|.env*) echo skip;; *) cat "$f";; esac
while read -r l; do echo x; done < .env
cat <<< "$(ls .env)"
while read -r token; do echo "$token"; done < words.txt
set -- $(env); echo $#
echo "${x//"'"/}"; cat notes.md; ls .env
((a = (b + (c * d)))); cat notes.md; ls .env
echo $(( ((1+2)*3) + (4*(5+6)) )); cat notes.md; ls .env
(( a > 1 )) && cat notes.md; ls .env
fd env
fd env | xargs cat
exec 2>&1; ls
echo if cat .env
docker --version
docker
yq --version
yq
yq e keys secrets.yaml
source venv/bin/activate; echo "$APP_SALT"
echo "$APP_SALT"
declare -p PATH
fd -E .env . -x cat
find . -name .env -prune -o -type f -exec cat {} +
awk '{ if (ENVIRON["API_KEY"] == "") exit 1 }' f
node -e 'f(process.env.API_KEY)'
curl --trace - https://example.com
ls .env >&2
kubectl create configmap x --dry-run=client -o yaml
TOKEN_FILE=notes.md; cat "$TOKEN_FILE"
echo ${x
echo ${(U)name}
cat .env &> /dev/null
cat .env |& wc -l
git add -u .env
jq '.services.jira.pat != ""' credentials.json
docker inspect app | jq '.[0]["State"]'
python3 -c 'import os; print(len(os.environ["API_KEY"]))'
python3 -c 'import os; print(list(os.environ))'
python3 -c 'import os; print(bool(os.getenv("API_KEY")))'
python3 -c 'import os; print("yes" if os.environ.get("API_KEY") else "no")'
python3 -c 'import os; print(os.getenv("API_KEY") is not None)'
python3 -c 'import os; print("yes" if os.getenv("API_KEY") else "no")'
python3 -c 'import os, subprocess; print(subprocess.run(["ls"], env=dict(os.environ, A="1")))'
python3 -c 'import os, subprocess; print(subprocess.run(["ls"], env=os.environ.copy()))'
php -r 'echo strlen(getenv("API_KEY"));'
php -r 'var_dump(empty($_ENV["API_KEY"]));'
node -p 'Boolean(process.env.API_KEY)'
node -p '!!process.env.API_KEY'
node -e 'console.log(process.env.API_KEY ? "set" : "unset")'
ruby -e 'puts ENV.empty?'
cut -s -d= -f1 .envrc
cut -s -d= -f1 .dev.vars
cut -s -d= -f1 /proc/1/environ
dd if=.env of=copy
ls .env | parallel wc -l
for x in .env notes.md; do echo "$x"; done; for x in $(find . -name '*.md'); do cat "$x"; done
grep docker ~/.zshenv
grep docker ~/.zprofile
grep docker ~/.zlogin
grep docker ~/.bashrc
grep docker ~/.bash_profile
grep docker ~/.profile
""".strip().split("\n") + [f"{q.replace(':', ' ')} .env" for q in QUIET] + [f'echo "${v}"' for v in HARMLESS_VARS] + [f"jq -r .a.{f} credentials.json" for f in PUBLIC_FIELDS] + [
    f"docker compose config {o}" for o in "-q --quiet --services --images --volumes --profiles --networks --models --hash=*".split()] + [
    "cat > notes.md <<'EOF'\nnever run cat credentials.json\nEOF",
    "git commit -F - <<'EOF'\nstop `cat .env`; echo $API_KEY\nEOF",
    "python3 - <<'EOF'\nprint('cat .env | head')\nEOF",
    "cat notes.md  # not cat .env",
    "cat <<'EOF'\n$API_KEY `cat .env`\nEOF",
    "cat <<\\EOF\n$API_KEY\nEOF",
    "cat <<'EOF'\nx\n  EOF\ncat .env\nEOF",
    "cat <<-'EOF'\nx\n  EOF\ncat .env\n\tEOF",
    "f()\n{\n  cat .env\n}",
    "bash x.sh <<EOF\ncat .env\nEOF",
    "ssh host 'cat > f' <<EOF\ncat .env\nEOF",
    "cat <<EOF\n\tEOF\ncat .env\nEOF",
    'cat <<"EOF"\n$API_KEY\nEOF',
    "cat <<EOF\nno end",
    "cat .env |\n  grep -c x",
    "python3 - <<EOF\nprint(len('$API_KEY'))\nEOF",
    "cat > .env.new <<'EOF'\nA=1\nEOF",
    "bash -s <<'EOF'\nwc -l .env\nEOF",
    # These must not take seconds: the hook has a timeout, and a timeout blocks the call.
    "echo $" + "_" * 40000, "A=x; " + "A=$A$A; " * 60 + "ls", "echo " + "(" * 3000,
    "cat <<EOF\n" + "a $b " * 200000 + "\nEOF", "jq '" + ".[]" * 30 + "| keys' credentials.json", "ls " + "a.env " * 30000,
]

# ---- PowerShell ----

PS_DENY = r"""
Get-Content .env
gc .env | Select-Object -First 3
type .env
Get-Content "C:\project\.env"
Select-String -Path .env -Pattern x
Get-ChildItem env:
Get-ChildItem Env:\
gci env:*
dir -Path Env:
Get-Item env:GITHUB_TOKEN
$env:GITHUB_TOKEN
"$env:GITHUB_TOKEN"
"token: $($env:GITHUB_TOKEN)"
Write-Output $env:GITHUB_TOKEN
$t = Get-Content .env; $t
[Environment]::GetEnvironmentVariables()
[System.Environment]::GetEnvironmentVariable("API_KEY")
[IO.File]::ReadAllText(".env")
Import-Csv .env
Format-Hex .env
sls x .env
gi env:GITHUB_TOKEN
ls env:
gc env:GITHUB_TOKEN
Get-Content env:GITHUB_TOKEN
cat env:GITHUB_TOKEN
type env:GITHUB_TOKEN
Write-Host $env:GITHUB_TOKEN
Write-Information $env:GITHUB_TOKEN
Get-ChildItem env: | Sort-Object Name
Get-ChildItem env: | Select-Object Name, Value
Get-ChildItem env: | Select-Object Value, Name
Get-Content .env | Select-Object
if ($env:CI) { $env:GITHUB_TOKEN }
Get-ChildItem -Filter .env | Get-Content
Get-ChildItem .env* | ForEach-Object { Get-Content $_ }
foreach ($f in Get-ChildItem .env*) { Get-Content $f }
Get-Content (Join-Path . .env)
$x=Get-Content .env; $x
Get-Content .env | findstr KEY
Select-String KEY .env
cmd /c type .env
pwsh -c "Get-Content .env"
(Get-Content .env) -match 'KEY'
(gc .env) -notlike '#*'
(Get-Content .env) -ne ''
$t = Get-Content .env; $t -match 'KEY'
$t = gc .env; $t | Where-Object { $_ -match 'KEY' }
Get-Content .env | ForEach-Object { if ($_ -match 'KEY') { $_ } }
[Convert]::ToBase64String([IO.File]::ReadAllBytes(".env"))
[Console]::WriteLine($env:GITHUB_TOKEN)
Get-Content (Resolve-Path .env)
Get-Content -Path:.env
Get-Content .env | select -First 3
Get-Content .env | Where-Object { $_ } | Out-String
Get-Content .env | Write-Output
(Get-Content .env) -replace '=.*'
Get-Content .env | ForEach-Object { ($_ -split '=')[0] }
$a, $b = Get-Content .env; $b
$x += Get-Content .env; $x
[string]$x = Get-Content .env -Raw; $x
function f { return $env:API_KEY }; f
throw $env:API_KEY
Write-Warning $env:API_KEY
Write-Error "token $env:API_KEY"
Compare-Object (gc .env) (gc b.txt)
Select-String KEY .env -NotMatch
Select-String '^DB_HOST=' .env -Context 2
[IO.File]::ReadAllText((Resolve-Path .env))
cmd /c echo %API_KEY%
cmd /c set
powershell "Get-Content .env"
powershell -NoProfile -ExecutionPolicy Bypass "Get-Content .env"
powershell.exe -Command Get-Content .env
wsl cat .env
$env:API_KEY ? $env:API_KEY : 'unset'
gci env: | ? Name -like '*TOKEN*'
gci env: | select
Get-Content ~\.aws\credentials
'{0}' -f $env:GITHUB_TOKEN
findstr TOKEN .env
findstr /i TOKEN .env
$h = @{ Authorization = "Bearer $env:GITHUB_TOKEN" }; $h
Get-ChildItem env: | Format-Table -AutoSize
Get-Content .env | foreach { $_ }
Get-Content .env|%{$_}
if ($x) {Get-Content .env}
Get-Content a.txt, .env
Get-Content a.txt,.env
foreach ($f in '.env', 'a.txt') { Get-Content $f }
(Get-ChildItem .env*) | Get-Content
(gci -Filter .env).FullName | gc
(Get-Content .env) -match '.' -replace '=.*'
Get-Content .env | Select-String 'DB_' | ForEach-Object { ($_ -split '=')[1] }
(Get-Content credentials.json | ConvertFrom-Json).database.url
python -c "import os; print(os.environ['API_KEY'])"
$script:t = Get-Content .env; $t
$global:t = Get-Content .env; $t
$env:T = Get-Content .env; $env:T
return (Get-Content .env)
foreach ($l in Get-Content .env) { $l }
$local:t = Get-Content .env; $local:t
$script:t = Get-Content .env; $script:t
${global:t} = Get-Content .env; "${global:t}"
""".strip().split("\n") + [
    "@\"\n$env:GITHUB_TOKEN\n\"@",
] + [f"Get-Content .env | {f}" for f in """
Out-String Out-Host Format-List fl Format-Table ft Tee-Object ConvertFrom-Json ConvertTo-Json Get-Unique Group-Object
select where Where-Object ? foreach ForEach-Object % Sort-Object fw fc Format-Wide Format-Custom Out-Default oh ConvertTo-Csv ConvertFrom-StringData
sort tee compare group gu Join-String""".split()]
PS_ALLOW = [f"$env:GITHUB_TOKEN {op} 'x'" for op in """
-eq -ne -gt -lt -ge -le -like -notlike -match -notmatch -contains -notcontains -in -notin -is -isnot -and -or -ceq -ine -cmatch""".split()] + r"""
Get-Content README.md
$env:Path
Write-Output $env:PSModulePath
Write-Output $env:GITHUB_TOKEN.Length
Get-ChildItem env: | Select-Object Name
Get-Item env:Path
Test-Path .env
$t = Get-Content .env; Invoke-Thing -Token $t
[Environment]::GetEnvironmentVariable("Path")
if (Test-Path .env) { Write-Output "there" }
if ($env:GITHUB_TOKEN) { "set" }
if ($a) { "a" } elseif ($env:GITHUB_TOKEN) { "set" }
$env:GITHUB_TOKEN = "x"
"`$env:GITHUB_TOKEN"
Remove-Item env:GITHUB_TOKEN
[IO.File]::ReadAllText("notes.md")
[IO.File]::Exists(".env")
[bool]$env:GITHUB_TOKEN
!$env:GITHUB_TOKEN
[string]::IsNullOrEmpty($env:GITHUB_TOKEN)
[Environment]::GetEnvironmentVariable("API_KEY") -ne $null
[Environment]::SetEnvironmentVariable("API_KEY", $env:GITHUB_TOKEN)
(Get-Content .env) -contains 'A=1'
sls '\.env' notes.md
findstr .env notes.md
Get-Content notes.md | findstr .env
Select-String '\.env' notes.md
Select-String '^DB_HOST=' .env
(Get-Content .env) -match '=' -replace '=.*'
(Get-Content .env).Count
(Get-ChildItem env:).Name
Get-ChildItem .env* | ForEach-Object { $_.Name }
Get-Content .env | ForEach-Object { $n, $v = $_ -split '=', 2; [Environment]::SetEnvironmentVariable($n, $v) }
Select-String KEY .env -Quiet
Get-ChildItem env: | Select-Object -ExpandProperty Name
gci env: | select name
Get-ChildItem env: | Format-Table Name
[void](Get-Content .env)
$env:API_KEY ? 'set' : 'unset'
(Get-Content credentials.json | ConvertFrom-Json).registry.url
<# Get-Content .env #> Get-Date
Remove-Item a.txt, .env
$t, $u = 1, 2; $t
cmd /c dir
powershell -NoProfile "Get-Date"
$h.Token = $env:GITHUB_TOKEN
Get-Content .env *> out.txt
(Select-String -Path .env -Pattern '^DB_HOST=').Line
Select-String -Path .env -Pattern '^DB_HOST='
Get-ChildItem env: | ForEach-Object Name
Get-ChildItem env: | Where-Object { $_.Name -like 'GIT*' } | Select-Object Name
Get-Content .env | Where-Object { $_ -match '=' } | ForEach-Object { $p = $_ -split '=', 2; Set-Item -Path "env:$($p[0])" -Value $p[1] }
Get-Content .env | Measure-Object -Line
Get-Content .env | Select-String 'DB_' | ForEach-Object { ($_ -split '=')[0] }
Get-Item $env:TOKEN_FILE
set x 5
[Environment]::NewLine
findstr /i "^DB_HOST=" .env
foreach ($l in Get-Content notes.md) { $l }
""".strip().split("\n") + [
    "@'\n$env:GITHUB_TOKEN\n'@",
    "<#\n Get-Content .env\n #>\nGet-Date",
]

CASES = (
    [("deny", "Read", {"file_path": f}) for f in SECRET_FILES] + [("allow", "Read", {"file_path": f}) for f in HARMLESS_FILES]
    + [("deny", "Bash", {"command": c}) for c in DENY] + [("allow", "Bash", {"command": c}) for c in ALLOW]
    + [("deny", "PowerShell", {"command": c}) for c in PS_DENY] + [("allow", "PowerShell", {"command": c}) for c in PS_ALLOW]
    + [
        ("deny", "Grep", {"pattern": "token", "path": "/x/.env", "output_mode": "content"}),
        ("deny", "Grep", {"pattern": "x", "glob": "**/credentials.json", "output_mode": "content"}),
        ("allow", "Grep", {"pattern": "token", "path": "/x/.env"}),
        ("allow", "Grep", {"pattern": r"\.env", "path": "/x/src", "output_mode": "content"}),
        ("allow", "Edit", {"file_path": "/x/.env"}),
        ("deny", "Monitor", {"command": "tail -f .env"}),
        ("allow", "Bash", {}),
    ])


def load(path):
    spec = importlib.util.spec_from_file_location("secret_file_guard", path)
    guard = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    stdin, sys.stdin = sys.stdin, io.StringIO()  # a guard that reads its payload on import must fail here, not wait for it
    try:
        spec.loader.exec_module(guard)
    finally:
        sys.stdin = stdin
    return guard


def wrong(guard):
    """The cases on which a loaded guard decides something else than expected, or takes too long."""
    bad, start = [], time.process_time()
    for expected, tool, inp in CASES:
        try:
            got = "deny" if guard.decide(tool, inp) else "allow"
        except Exception as e:
            got = f"a crash ({type(e).__name__}: {e})"
        if got != expected:
            bad.append(f"{expected:5} expected, got {got}: {tool} {json.dumps(inp)[:110]}")
    if time.process_time() - start > 5:
        bad.append(f"{len(CASES)} decisions took {time.process_time() - start:.0f} s; together they need well under a second")
    return bad


def hook(payload):
    r = subprocess.run([sys.executable, str(GUARD)], input=payload, capture_output=True)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def end_to_end():
    """What Claude Code sees: exit code, JSON on stdout, and a loud error for a payload the guard cannot read."""
    def call(command):
        return hook(json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}, ensure_ascii=False).encode("utf-8"))

    bad = []
    code, out, err = call("cat .env  # žīvs")
    answer = json.loads(out)["hookSpecificOutput"] if code == 0 and out.strip() else {}
    if answer.get("permissionDecision") != "deny" or answer.get("hookEventName") != "PreToolUse" or "secret-file-guard" not in answer.get("permissionDecisionReason", ""):
        bad.append(f"a denied call must exit 0 with a deny decision and a reason: exit {code} {out[:80]!r} {err[:160]!r}")
    if "SECRET_GUARD_OFF" in out:
        bad.append("the deny message must not tell the agent how to switch the check off")
    if call("git status") != (0, "", ""):
        bad.append("an allowed call must exit 0 without any output")
    if hook(b"\xff\xfe not json")[0] == 0:
        bad.append("an unparsable payload passed silently (exit 0); it must be a loud hook error")
    return bad


def main():
    try:
        bad = wrong(load(GUARD)) + end_to_end()
    except (Exception, SystemExit) as e:
        bad = [f"the guard cannot be loaded or run: {type(e).__name__}: {e}"]
    if bad:
        print("secret-file-guard harness failed:", *bad, sep="\n  ")
        return 1
    print(f"secret-file-guard harness: {len(CASES) + 4} cases passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
