#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# TDCPC Web @VERSION@ installer for a TAK Server (infra-TAK or plain TAK Server, with Docker).
#
#   sudo bash install-tdcpc-web-@VERSION@.sh              install or update
#   sudo bash install-tdcpc-web-@VERSION@.sh --uninstall  remove (keeps saved profiles and packages)
#   sudo bash install-tdcpc-web-@VERSION@.sh --uninstall --purge   remove everything
#
# It looks at the server and picks for itself:
#   sign-in      Authentik (infra-TAK) when it is there, else TDCPC Web's own admin accounts
#   web address  through Caddy when it is there, else TDCPC Web's own HTTPS port
#   cert groups  Authentik tak_ groups when TAK Server uses LDAP, else TAK's UserAuthenticationFile.xml
# What it changes, and nothing else:
#   /opt/tdcpc-web/                            the app (Docker Compose), its settings and data
#   /etc/caddy/snippets.d/60-tdcpc-web.caddy   the web address (only when Caddy is there)
#   Authentik: a "TDCPC Web" application for the "authentik Admins" group (only with Authentik)
#   the firewall: opens TDCPC Web's own port only if you say yes (only without Caddy)
# It does not change infra-TAK, TAK Server's settings or any other Caddy site. From the app, admins can
# add user certificates to TAK Server's certificate folder and change certificate groups and roles.
set -euo pipefail

VERSION="@VERSION@"
APP_DIR=/opt/tdcpc-web
SNIPPET=/etc/caddy/snippets.d/60-tdcpc-web.caddy
CADDYFILE=/etc/caddy/Caddyfile
APP_PORT=8096
AK_UP=127.0.0.1:9090
AK_SLUG=tdcpc-web
AK_NAME="TDCPC Web"
AK_PROVIDER="TDCPC Web Proxy"

c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_bad=$'\e[31m'; c_b=$'\e[1m'; c_0=$'\e[0m'
[ -t 1 ] || { c_ok=; c_warn=; c_bad=; c_b=; c_0=; }
ok()   { echo "  ${c_ok}OK${c_0}  $*"; }
warn() { echo "  ${c_warn}!!${c_0}  $*"; }
die()  { echo "  ${c_bad}ERROR${c_0} $*" >&2; exit 1; }
step() { echo; echo "${c_b}== $* ==${c_0}"; }

UNINSTALL=0; PURGE=0; ASSUME_YES=0
OPT_DOMAIN=""; OPT_TAK_HOST=""; OPT_TAK_NAME=""; OPT_PORT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) UNINSTALL=1 ;;
    --purge) PURGE=1 ;;
    --yes|-y) ASSUME_YES=1 ;;
    --domain) OPT_DOMAIN="${2:-}"; shift ;;
    --tak-host) OPT_TAK_HOST="${2:-}"; shift ;;
    --tak-name) OPT_TAK_NAME="${2:-}"; shift ;;
    --port) OPT_PORT="${2:-}"; shift ;;
    -h|--help) sed -n '3,20p' "$0"; exit 0 ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done

[ "$(id -u)" -eq 0 ] || die "run it with sudo"

ask() {  # ask "Question" "default" -> REPLY
  local q="$1" def="$2"
  if [ "$ASSUME_YES" -eq 1 ] || [ ! -t 0 ]; then REPLY="$def"; return; fi
  read -r -p "  $q [$def]: " REPLY || true
  REPLY="${REPLY:-$def}"
}

# ---------------------------------------------------------------- helpers

find_infratak_settings() {
  # infra-TAK's folder is named differently from install to install (/opt/infratak, ~/infra-TAK, ...)
  local f
  for f in /opt/infratak/.config/settings.json /opt/infra-TAK/.config/settings.json /root/infra-TAK/.config/settings.json \
           /home/*/infra-TAK/.config/settings.json /home/*/infratak/.config/settings.json; do
    [ -f "$f" ] && grep -q '"fqdn"' "$f" 2>/dev/null && { echo "$f"; return; }
  done
  find / -xdev -maxdepth 4 -ipath '*/infra*tak/.config/settings.json' -type f 2>/dev/null | head -1
}

json_get() {  # json_get file key
  python3 - "$1" "$2" <<'PY' 2>/dev/null || true
import json, sys
try:
    v = json.load(open(sys.argv[1])).get(sys.argv[2], '')
    print(v if isinstance(v, str) else '')
except Exception:
    pass
PY
}

env_get() {  # env_get file KEY
  [ -f "$1" ] || return 0
  sed -n "s/^$2=//p" "$1" | tail -1 | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"
}

find_authentik_env() {
  local f
  for f in /root/authentik/.env /home/*/authentik/.env; do
    [ -f "$f" ] && grep -q '^AUTHENTIK_BOOTSTRAP_TOKEN=' "$f" && { echo "$f"; return; }
  done
}

p12_opens() {  # p12_opens file password
  # the password goes to openssl in its environment, never on the command line (ps shows those)
  TDCPC_P12_PW="$2" openssl pkcs12 -in "$1" -passin env:TDCPC_P12_PW -nokeys -noout >/dev/null 2>&1 && return 0
  TDCPC_P12_PW="$2" openssl pkcs12 -legacy -in "$1" -passin env:TDCPC_P12_PW -nokeys -noout >/dev/null 2>&1
}

# a private folder (mode 700) for this run's own files: nothing goes to a fixed name in /tmp
TMPD=$(mktemp -d)
trap 'rm -rf "$TMPD"' EXIT
CADDY_LOG="$TMPD/caddy-validate.log"

caddy_reload() {
  if caddy validate --config "$CADDYFILE" --adapter caddyfile >"$CADDY_LOG" 2>&1; then
    systemctl reload caddy >>"$CADDY_LOG" 2>&1 && return 0
  fi
  return 1
}

# Authentik API work, in Python (the host has it: infra-TAK is a Python app).
authentik() {  # authentik install|uninstall
  AK_TOKEN="$AK_TOKEN" AK_URL="http://$AK_UP" AK_SLUG="$AK_SLUG" AK_NAME="$AK_NAME" AK_PROVIDER="$AK_PROVIDER" \
  APP_URL="https://${DOMAIN:-}" COOKIE_DOMAIN="${COOKIE_DOMAIN:-}" python3 - "$1" <<'PY'
import json, os, sys, urllib.request, urllib.error
url, tok = os.environ['AK_URL'], os.environ['AK_TOKEN']
slug, name, pname = os.environ['AK_SLUG'], os.environ['AK_NAME'], os.environ['AK_PROVIDER']
H = {'Authorization': 'Bearer ' + tok, 'Content-Type': 'application/json', 'Accept': 'application/json'}

def call(method, path, body=None):
    req = urllib.request.Request(url + '/api/v3/' + path, method=method, headers=H,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise SystemExit('Authentik API %s %s: HTTP %d %s' % (method, path, e.code, e.read()[:300].decode('utf-8', 'replace')))

def results(path):
    return call('GET', path).get('results', [])

def outpost():
    ops = results('outposts/instances/?search=embedded')
    op = next((o for o in ops if 'embed' in (o.get('name') or '').lower()), None) or (ops[0] if ops else None)
    if not op:
        raise SystemExit('Authentik embedded outpost not found')
    return call('GET', 'outposts/instances/%s/' % op['pk'])

def pks(op):
    return [p if isinstance(p, int) else (p.get('pk') or p.get('id')) for p in op.get('providers') or []]

changed = False
if sys.argv[1] == 'install':
    flows = results('flows/instances/?designation=authorization')
    auth = next((f['pk'] for f in flows if 'implicit' in f.get('slug', '')), flows[0]['pk'] if flows else None)
    inv = results('flows/instances/?designation=invalidation')
    inval = next((f['pk'] for f in inv if 'provider' not in f.get('slug', '')), inv[0]['pk'] if inv else None)
    if not auth or not inval:
        raise SystemExit('Authentik authorization/invalidation flows not found')
    body = {'name': pname, 'authorization_flow': auth, 'invalidation_flow': inval, 'mode': 'forward_single',
            'external_host': os.environ['APP_URL'], 'access_token_validity': 'hours=24'}
    if os.environ.get('COOKIE_DOMAIN'):
        body['cookie_domain'] = os.environ['COOKIE_DOMAIN']
    prov = next((p for p in results('providers/proxy/?page_size=200') if p.get('name') == pname), None)
    if prov:
        call('PATCH', 'providers/proxy/%s/' % prov['pk'], body)
        ppk = prov['pk']
        print('  OK  Authentik provider updated')
    else:
        ppk = call('POST', 'providers/proxy/', body)['pk']
        print('  OK  Authentik provider created')
    app = next((a for a in results('core/applications/?page_size=200&superuser_full_list=true') if a.get('slug') == slug), None)
    abody = {'name': name, 'slug': slug, 'provider': ppk, 'meta_launch_url': os.environ['APP_URL'] + '/',
             'meta_description': 'TAK Data Connection Package Creator', 'open_in_new_tab': True}
    if app:
        call('PATCH', 'core/applications/%s/' % slug, abody)
        print('  OK  Authentik application updated')
    else:
        app = call('POST', 'core/applications/', abody)
        print('  OK  Authentik application created')
    app = call('GET', 'core/applications/%s/' % slug)
    # only "authentik Admins" may open it (same as Node-RED on infra-TAK)
    grp = next((g for g in results('core/groups/?search=authentik+Admins') if g.get('name') == 'authentik Admins'), None)
    if not grp:
        raise SystemExit('Authentik group "authentik Admins" not found')
    binds = results('policies/bindings/?target=%s&page_size=200' % app['pk'])
    if not any(str(b.get('group')) == str(grp['pk']) for b in binds):
        call('POST', 'policies/bindings/', {'target': app['pk'], 'group': grp['pk'], 'order': 0, 'enabled': True,
                                            'negate': False, 'timeout': 30})
        print('  OK  Access limited to the "authentik Admins" group')
    else:
        print('  OK  Access already limited to "authentik Admins"')
    op = outpost()
    cur = pks(op)
    if ppk not in cur:
        call('PATCH', 'outposts/instances/%s/' % op['pk'], {'providers': cur + [ppk]})
        changed = True
        print('  OK  Added to the Authentik outpost')
else:
    prov = next((p for p in results('providers/proxy/?page_size=200') if p.get('name') == pname), None)
    op = outpost()
    if prov and prov['pk'] in pks(op):
        call('PATCH', 'outposts/instances/%s/' % op['pk'], {'providers': [p for p in pks(op) if p != prov['pk']]})
        changed = True
    if any(a.get('slug') == slug for a in results('core/applications/?page_size=200&superuser_full_list=true')):
        call('DELETE', 'core/applications/%s/' % slug)
        print('  OK  Authentik application removed')
    if prov:
        call('DELETE', 'providers/proxy/%s/' % prov['pk'])
        print('  OK  Authentik provider removed')
sys.exit(10 if changed else 0)
PY
}

# TDCPC Web's own Authentik account: one role with the permissions below and nothing else, so the app never
# holds Authentik's administrator token. "install" makes it or puts it right and prints its token; "uninstall"
# removes it. The infra-TAK Marketplace module (deploy/infra-tak/modules/tdcpc.py) does the same.
authentik_account() {  # authentik_account install|uninstall
  AK_TOKEN="$AK_TOKEN" AK_URL="http://$AK_UP" python3 - "$1" <<'PY'
import json, os, sys, urllib.error, urllib.parse, urllib.request
ACCOUNT = 'tdcpc-web-service'            # the account's and the role's name; its token is ACCOUNT-api
PERMISSIONS = ('view_user',              # who is an admin; does a certificate's user exist, and in which groups
               'add_user',               # a new certificate's user (no password)
               'view_group',             # TAK Server's channels (the tak_ groups)
               'add_group',              # a new channel
               'add_user_to_group', 'remove_user_from_group')      # a user's channels and TAK admin role


def _ak_call(ak, method, path, body=None):
    url, token = ak
    req = urllib.request.Request(f'{url}/api/v3/{path}', method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Authorization': f'Bearer {token}', 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw = r.read()
        return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'Authentik answered HTTP {e.code} on {path.split("?")[0]}') from None


def _ak_find(ak, path, field, value):
    """The row whose field is exactly value: Authentik's filters may match more, or be ignored."""
    rows = _ak_call(ak, 'GET', f'{path}?{field}={urllib.parse.quote(value, safe="")}&page_size=100').get('results') or []
    return next((r for r in rows if r.get(field) == value), None)


def _ak_role_permissions(ak, role):
    rows = _ak_call(ak, 'GET', 'rbac/permissions/?role=%s&page_size=100' % role['pk']).get('results') or []
    return {'%s.%s' % (r['app_label'], r['codename']) for r in rows}


def _app_account(ak):
    """The app's own Authentik account, its role and its token, made or put right. Returns the token. ak is the
    console's (address, admin token). Raises: the app is never given the admin token instead."""
    user = _ak_find(ak, 'core/users/', 'username', ACCOUNT)
    if user and user.get('type') != 'service_account':
        raise RuntimeError(f'Authentik has a user named {ACCOUNT} that is not a service account. Rename it, then try again')
    if not user:
        user = _ak_call(ak, 'POST', 'core/users/', {
            'username': ACCOUNT, 'name': 'TDCPC Web', 'type': 'service_account', 'is_active': True,
            'path': 'goauthentik.io/service-accounts'})
    elif not user.get('is_active'):
        _ak_call(ak, 'PATCH', f'core/users/{user["pk"]}/', {'is_active': True})
    role = _ak_find(ak, 'rbac/roles/', 'name', ACCOUNT) or _ak_call(ak, 'POST', 'rbac/roles/', {'name': ACCOUNT})
    want, have = {f'authentik_core.{p}' for p in PERMISSIONS}, _ak_role_permissions(ak, role)
    assigned = f'rbac/permissions/assigned_by_roles/{role["pk"]}'
    if have - want:
        _ak_call(ak, 'PATCH', f'{assigned}/unassign/', {'permissions': sorted(have - want)})
    if want - have:
        _ak_call(ak, 'POST', f'{assigned}/assign/', {'permissions': sorted(want - have)})
    if _ak_role_permissions(ak, role) != want:
        raise RuntimeError(f"the role {ACCOUNT} in Authentik doesn't hold exactly the permissions it should")
    _ak_call(ak, 'POST', f'rbac/roles/{role["pk"]}/add_user/', {'pk': user['pk']})
    token = _ak_find(ak, 'core/tokens/', 'identifier', f'{ACCOUNT}-api')
    if token and token.get('user') != user['pk']:
        raise RuntimeError(f'Authentik has a token named {ACCOUNT}-api that belongs to somebody else')
    if not token:
        _ak_call(ak, 'POST', 'core/tokens/', {'identifier': f'{ACCOUNT}-api', 'intent': 'api', 'user': user['pk'],
                                              'expiring': False, 'description': 'TDCPC Web'})
    return _ak_call(ak, 'GET', f'core/tokens/{ACCOUNT}-api/view_key/')['key']


def _remove_app_account(ak):
    user = _ak_find(ak, 'core/users/', 'username', ACCOUNT)
    if user and user.get('type') == 'service_account':
        _ak_call(ak, 'DELETE', f'core/users/{user["pk"]}/')        # its token goes with it
    role = _ak_find(ak, 'rbac/roles/', 'name', ACCOUNT)
    if role:
        _ak_call(ak, 'DELETE', f'rbac/roles/{role["pk"]}/')


try:
    ak = (os.environ['AK_URL'], os.environ['AK_TOKEN'])
    if sys.argv[1] == 'install':
        print(_app_account(ak))
    else:
        _remove_app_account(ak)
except Exception as e:
    sys.exit(f'Authentik: {str(e)[:300]}')
PY
}

restart_outpost() {  # restart_outpost "why"
  local c
  c=$(docker ps --format '{{.Names}}' | grep -E '^authentik[-_]server' | head -1 || true)
  if [ -n "$c" ]; then
    docker restart "$c" >/dev/null && ok "Authentik restarted to $1 (sign-in pauses for about a minute)"
  else
    warn "restart the Authentik server container yourself to $1"
  fi
}

# ---------------------------------------------------------------- uninstall

if [ "$UNINSTALL" -eq 1 ]; then
  step "Removing TDCPC Web"
  if [ -f "$APP_DIR/docker-compose.yml" ]; then
    (cd "$APP_DIR" && docker compose down --rmi all >/dev/null 2>&1) && ok "container stopped and removed"
  fi
  if [ -f "$SNIPPET" ]; then
    # the site file holds the proxy secret: it is deleted, not left in /tmp
    mv "$SNIPPET" "$TMPD/60-tdcpc-web.caddy.removed"
    if caddy_reload; then
      ok "web address removed from Caddy"
    else
      cp -p "$TMPD/60-tdcpc-web.caddy.removed" "$SNIPPET"
      cat "$CADDY_LOG" >&2 || true
      warn "Caddy did not reload without the TDCPC Web site, so its file was put back: fix Caddy, then run --uninstall again"
    fi
  fi
  FW=$(env_get "$APP_DIR/tdcpc-web.env" TDCPC_FW)
  case "$FW" in
    ufw:*) ufw delete allow "${FW#ufw:}/tcp" >/dev/null 2>&1 && ok "closed port ${FW#ufw:} again (ufw)" ;;
    firewalld:*) firewall-cmd -q --permanent --remove-port="${FW#firewalld:}/tcp" && firewall-cmd -q --reload && ok "closed port ${FW#firewalld:} again (firewalld)" ;;
  esac
  AKENV=$(find_authentik_env || true)
  if [ -n "$AKENV" ] && [ "$(env_get "$APP_DIR/tdcpc-web.env" TDCPC_AUTH)" != "local" ]; then
    AK_TOKEN=$(env_get "$AKENV" AUTHENTIK_BOOTSTRAP_TOKEN)
    set +e; authentik uninstall; rc=$?; set -e
    [ $rc -eq 10 ] && restart_outpost "drop the removed site"
    [ $rc -ne 0 ] && [ $rc -ne 10 ] && warn "Authentik clean-up did not finish (remove the \"$AK_NAME\" application by hand)"
  fi
  if [ -n "$AKENV" ] && [ -n "$(env_get "$APP_DIR/tdcpc-web.env" TDCPC_AK_TOKEN)" ]; then
    AK_TOKEN=$(env_get "$AKENV" AUTHENTIK_BOOTSTRAP_TOKEN)
    if authentik_account uninstall; then ok "Authentik account removed"
    else warn "remove the tdcpc-web-service account and role in Authentik by hand"; fi
  fi
  if [ -f /etc/systemd/system/tdcpc-web-tak-restart.path ]; then
    systemctl disable --now tdcpc-web-tak-restart.path >/dev/null 2>&1
    rm -f /etc/systemd/system/tdcpc-web-tak-restart.path /etc/systemd/system/tdcpc-web-tak-restart.service
    rm -rf /usr/local/lib/tdcpc-web; systemctl daemon-reload; ok "TAK Server restart helper removed"
  fi
  if [ "$PURGE" -eq 1 ]; then
    rm -rf "$APP_DIR" && ok "removed $APP_DIR (profiles, packages and settings)"
  else
    find "$APP_DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name tdcpc-web.env ! -name .env ! -name tls -exec rm -rf {} + 2>/dev/null || true
    ok "kept $APP_DIR/data (profiles and packages); add --purge to remove it"
  fi
  echo; echo "TDCPC Web removed."
  exit 0
fi

# ---------------------------------------------------------------- checks

echo "${c_b}TDCPC Web $VERSION installer${c_0}"
step "Checking this server"
command -v docker >/dev/null || die "Docker is not installed"
docker compose version >/dev/null 2>&1 || die "the Docker Compose plugin is missing"
ok "Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)"
command -v openssl >/dev/null || die "openssl not found"
[ -d /opt/tak ] || die "TAK Server not found in /opt/tak"
TAK_REAL=$(readlink -f /opt/tak)
[ -f "$TAK_REAL/CoreConfig.xml" ] && [ -d "$TAK_REAL/certs/files" ] || die "no CoreConfig.xml or certs/files in $TAK_REAL"
ok "TAK Server in $TAK_REAL"
OLD_ENV="$APP_DIR/tdcpc-web.env"

HAVE_CADDY=0
if command -v caddy >/dev/null && [ -f "$CADDYFILE" ] && grep -qE '^\s*import\s+/etc/caddy/snippets\.d/\*\.caddy' "$CADDYFILE"; then
  HAVE_CADDY=1; ok "Caddy $(caddy version 2>/dev/null | awk '{print $1}') with snippets.d: the web address goes through Caddy"
elif command -v caddy >/dev/null && [ -f "$CADDYFILE" ]; then
  warn "Caddy is here but $CADDYFILE does not load /etc/caddy/snippets.d: TDCPC Web serves HTTPS itself"
else
  ok "no Caddy: TDCPC Web serves HTTPS itself"
fi

AUTH=local; AK_TOKEN=""
AKENV=$(find_authentik_env || true)
if [ -n "$AKENV" ]; then
  AK_TOKEN=$(env_get "$AKENV" AUTHENTIK_BOOTSTRAP_TOKEN)
  # the token goes to curl through a file descriptor, never on its command line (ps shows those)
  if curl -fsS -o /dev/null -H @<(printf 'Authorization: Bearer %s\n' "$AK_TOKEN") "http://$AK_UP/api/v3/core/users/me/" 2>/dev/null; then
    command -v python3 >/dev/null || die "python3 not found (needed to set up Authentik)"
    if [ "$HAVE_CADDY" -eq 1 ]; then AUTH=authentik; ok "Authentik: sign-in through Authentik (authentik Admins)"
    else warn "Authentik is here but Caddy is not: TDCPC Web uses its own admin accounts"; fi
  else
    warn "Authentik found but its API on $AK_UP does not answer: TDCPC Web uses its own admin accounts"
    AK_TOKEN=""
  fi
else
  ok "no Authentik: TDCPC Web uses its own admin accounts"
fi

# how TAK Server gives a certificate its groups
GRP_MODE=off
if grep -qiE '<auth[^>]*default="ldap"' "$TAK_REAL/CoreConfig.xml" && grep -qiE '<ldap[ >]' "$TAK_REAL/CoreConfig.xml"; then
  if [ -n "$AK_TOKEN" ]; then GRP_MODE=authentik; ok "certificate groups: Authentik tak_ groups (TAK Server uses LDAP)"
  else warn "TAK Server uses LDAP but Authentik is not reachable: editing certificate groups stays off"; fi
elif [ -f "$TAK_REAL/UserAuthenticationFile.xml" ]; then
  GRP_MODE=file; ok "certificate groups: TAK Server's UserAuthenticationFile.xml"
else
  warn "no UserAuthenticationFile.xml in $TAK_REAL: editing certificate groups stays off"
fi
# TAK Server's user file is also where makeCert.sh / UserManager certmod keep the groups of certificate
# users who are not in LDAP, so TDCPC Web reads and edits it in both modes
UAF_MOUNT=0
if [ "$GRP_MODE" != off ] && [ -f "$TAK_REAL/UserAuthenticationFile.xml" ]; then
  UAF_MOUNT=1
  [ "$GRP_MODE" = authentik ] && ok "certificate users not in Authentik: groups from TAK Server's UserAuthenticationFile.xml"
fi
if ss -ltnH "sport = :$APP_PORT" 2>/dev/null | grep -q . && ! docker ps --format '{{.Names}}' | grep -qx tdcpc-web; then
  die "port $APP_PORT is already in use on this server"
fi

# ---------------------------------------------------------------- settings

step "Settings (press Enter to keep the value in brackets)"
SETTINGS=$(find_infratak_settings || true)
FQDN=""; TAK_DOMAIN=""; CFG_PW=""
if [ -n "$SETTINGS" ]; then
  FQDN=$(json_get "$SETTINGS" fqdn)
  TAK_DOMAIN=$(json_get "$SETTINGS" takserver_domain)
  CFG_PW=$(json_get "$SETTINGS" tak_cert_password)
fi
[ -z "$FQDN" ] && FQDN=$(hostname -f 2>/dev/null || hostname)
if [ -n "$TAK_DOMAIN" ] && [[ "$TAK_DOMAIN" != *.* ]] && [ -n "$FQDN" ]; then TAK_DOMAIN="$TAK_DOMAIN.$FQDN"; fi
if [ -z "$TAK_DOMAIN" ]; then
  if [ -n "$SETTINGS" ]; then TAK_DOMAIN="takserver.$FQDN"; else TAK_DOMAIN="$FQDN"; fi
fi
D_DOMAIN=$(env_get "$OLD_ENV" TDCPC_DOMAIN); D_DOMAIN=${D_DOMAIN:-packages.$FQDN}
D_HOST=$(env_get "$OLD_ENV" TDCPC_TAK_HOST); D_HOST=${D_HOST:-$TAK_DOMAIN}
D_NAME=$(env_get "$OLD_ENV" TDCPC_TAK_NAME); D_NAME=${D_NAME:-${FQDN:-TAK Server}}
D_PORT=$(env_get "$OLD_ENV" TDCPC_PUBLIC_PORT); D_PORT=${D_PORT:-8097}

DOMAIN=""; PUBLIC_PORT=""
if [ "$HAVE_CADDY" -eq 1 ]; then
  if [ -n "$OPT_DOMAIN" ]; then DOMAIN="$OPT_DOMAIN"; else ask "Web address for TDCPC Web" "$D_DOMAIN"; DOMAIN="$REPLY"; fi
  [[ "$DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] && [[ "$DOMAIN" == *.* ]] || die "not a host name: $DOMAIN"
else
  if [ -n "$OPT_PORT" ]; then PUBLIC_PORT="$OPT_PORT"; else ask "HTTPS port for TDCPC Web" "$D_PORT"; PUBLIC_PORT="$REPLY"; fi
  [[ "$PUBLIC_PORT" =~ ^[0-9]+$ ]] && [ "$PUBLIC_PORT" -ge 1 ] && [ "$PUBLIC_PORT" -le 65535 ] || die "not a port: $PUBLIC_PORT"
  if ss -ltnH "sport = :$PUBLIC_PORT" 2>/dev/null | grep -q . && ! docker ps --format '{{.Names}}' | grep -qx tdcpc-web; then
    die "port $PUBLIC_PORT is already in use; run again with another port"
  fi
fi
if [ -n "$OPT_TAK_HOST" ]; then TAK_HOST="$OPT_TAK_HOST"; else ask "Address ATAK users connect to (for auto-fill)" "$D_HOST"; TAK_HOST="$REPLY"; fi
if [ -n "$OPT_TAK_NAME" ]; then TAK_NAME="$OPT_TAK_NAME"; else ask "Connection name for auto-fill" "$D_NAME"; TAK_NAME="$REPLY"; fi
HOST_RE='^[][A-Za-z0-9.:-]+$'
[[ "$TAK_HOST" =~ $HOST_RE ]] || die "not a host name or IP: $TAK_HOST"
COOKIE_DOMAIN=""
[ -n "$DOMAIN" ] && [ -n "$SETTINGS" ] && [ -n "$FQDN" ] && [[ "$DOMAIN" == *".$FQDN" ]] && COOKIE_DOMAIN=".$FQDN"

# TAK certificate password: the one in use, infra-TAK's setting, the TAK default, then ask. Checked against admin.p12.
ADMIN_P12="$TAK_REAL/certs/files/admin.p12"
TAK_PW=""
OLD_PW=$(env_get "$OLD_ENV" TDCPC_TAK_CERT_PASSWORD)
if [ -f "$ADMIN_P12" ]; then
  for pw in "$OLD_PW" "$CFG_PW" atakatak; do
    [ -n "$pw" ] && p12_opens "$ADMIN_P12" "$pw" && { TAK_PW="$pw"; break; }
  done
  if [ -z "$TAK_PW" ] && [ -t 0 ] && [ "$ASSUME_YES" -eq 0 ]; then
    for _ in 1 2 3; do
      read -r -s -p "  TAK Server certificate password (opens admin.p12): " pw; echo
      p12_opens "$ADMIN_P12" "$pw" && { TAK_PW="$pw"; break; }
      warn "that password does not open admin.p12"
    done
  fi
  if [ -n "$TAK_PW" ]; then ok "TAK certificate password checked against admin.p12"
  else warn "no working certificate password: auto-fill passwords and publishing stay off"; fi
else
  warn "no admin.p12 in $TAK_REAL/certs/files: publishing to TAK Server stays off"
fi

CERT_CREATE=0
if [ -n "$TAK_PW" ] && [ -f "$TAK_REAL/certs/files/ca.pem" ] && [ -f "$TAK_REAL/certs/files/ca-do-not-share.key" ]; then
  CERT_CREATE=1; ok "new user certificates: signed by TAK Server's CA (like makeCert.sh client)"
else
  warn "no ca.pem / ca-do-not-share.key (or no password): creating certificates stays off"
fi
TAK_RESTART=0
if [ "$CERT_CREATE" = 1 ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  TAK_RESTART=1; ok "revoking certificates: applied with a TAK Server restart you start from TDCPC Web"
fi

if [ -n "$DOMAIN" ] && ! getent hosts "$DOMAIN" >/dev/null 2>&1; then
  warn "$DOMAIN does not resolve yet. Add a DNS record pointing it at this server;"
  warn "Caddy gets its certificate as soon as it resolves."
fi

# first admin account (own sign-in only, first install only)
NEW_ADMIN=""; NEW_PW=""
if [ "$AUTH" = local ] && [ ! -s "$APP_DIR/data/admins.json" ]; then
  [ -t 0 ] || die "run the installer in a terminal: it needs to create the first TDCPC Web admin"
  echo "  TDCPC Web needs a first admin account (more can be added later on its Settings tab)."
  while :; do
    read -r -p "  Admin user name: " NEW_ADMIN
    [[ "$NEW_ADMIN" =~ ^[A-Za-z0-9._@-]{2,64}$ ]] && break
    warn "2-64 letters, digits, dots, dashes, underscores or @"
  done
  while :; do
    read -r -s -p "  Password (10+ characters): " NEW_PW; echo
    read -r -s -p "  Same password again: " pw2; echo
    [ "${#NEW_PW}" -ge 10 ] && [ "$NEW_PW" = "$pw2" ] && break
    warn "the passwords differ or are shorter than 10 characters"
  done
fi

# ---------------------------------------------------------------- app

step "Installing the app"
# the app's own Authentik account, before anything of an earlier install is changed
APP_AK_TOKEN=""
if [ "$AUTH" = authentik ] || [ "$GRP_MODE" = authentik ]; then
  APP_AK_TOKEN=$(authentik_account install) && [ -n "$APP_AK_TOKEN" ] \
    || die "TDCPC Web's own Authentik account could not be set up (the line above says why). Nothing was changed"
  ok "Authentik: its own account, which can only look up and add users and groups"
fi
install -d -m 755 "$APP_DIR"
install -d -m 700 "$APP_DIR/data"
PAYLOAD_LINE=$(awk '/^__TDCPC_PAYLOAD_BELOW__$/ {print NR + 1; exit 0}' "$0")
[ -n "$PAYLOAD_LINE" ] || die "this installer is damaged (no payload)"
mkdir -m 700 "$TMPD/payload"
tail -n +"$PAYLOAD_LINE" "$0" | base64 -d | tar -xz -C "$TMPD/payload"
rm -rf "$APP_DIR/tdcpc"
cp -r "$TMPD/payload"/. "$APP_DIR"/

if [ "$HAVE_CADDY" -eq 1 ]; then BIND="127.0.0.1:$APP_PORT"; TLS=""; BEHIND=1
else BIND="0.0.0.0:$PUBLIC_PORT"; TLS=1; BEHIND=0; fi

# own HTTPS certificate (no Caddy): self-signed, for this server's names and addresses
if [ -n "$TLS" ] && [ ! -s "$APP_DIR/tls/cert.pem" ]; then
  install -d -m 700 "$APP_DIR/tls"
  SAN="DNS:localhost,IP:127.0.0.1"
  for n in "$(hostname)" "$FQDN" "$TAK_HOST"; do
    [ -z "$n" ] && continue
    if [[ "$n" =~ ^[0-9.]+$ ]]; then SAN="$SAN,IP:$n"; else SAN="$SAN,DNS:$n"; fi
  done
  for ip in $(hostname -I 2>/dev/null); do [[ "$ip" == *:* ]] || SAN="$SAN,IP:$ip"; done
  SAN=$(echo "$SAN" | tr ',' '\n' | awk '!seen[$0]++' | paste -sd, -)
  openssl req -x509 -newkey rsa:3072 -nodes -days 1825 -subj "/CN=TDCPC Web" -addext "subjectAltName=$SAN" \
    -keyout "$APP_DIR/tls/key.pem" -out "$APP_DIR/tls/cert.pem" >/dev/null 2>&1 || die "could not make the HTTPS certificate"
  chmod 600 "$APP_DIR/tls/key.pem"
  ok "HTTPS certificate made (self-signed; your browser asks you to accept it once)"
fi

# firewall (own port only, only when asked)
FW=$(env_get "$OLD_ENV" TDCPC_FW)
# shared secret Caddy adds to every request, so nothing else on this server can reach the app
# pretending to be Caddy (with a made-up Authentik user name)
PROXY_SECRET=""
if [ "$HAVE_CADDY" -eq 1 ]; then
  PROXY_SECRET=$(env_get "$OLD_ENV" TDCPC_PROXY_SECRET)
  [[ "$PROXY_SECRET" =~ ^[A-Za-z0-9]{40,}$ ]] || PROXY_SECRET=$(openssl rand -hex 32)
fi
if [ -n "$TLS" ] && [ -z "$FW" ]; then
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ask "Open port $PUBLIC_PORT/tcp in ufw? (y/n)" "n"
    if [[ "$REPLY" =~ ^[Yy] ]]; then ufw allow "$PUBLIC_PORT/tcp" >/dev/null && FW="ufw:$PUBLIC_PORT" && ok "ufw: port $PUBLIC_PORT open"; fi
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    ask "Open port $PUBLIC_PORT/tcp in firewalld? (y/n)" "n"
    if [[ "$REPLY" =~ ^[Yy] ]]; then firewall-cmd -q --permanent --add-port="$PUBLIC_PORT/tcp" && firewall-cmd -q --reload && FW="firewalld:$PUBLIC_PORT" && ok "firewalld: port $PUBLIC_PORT open"; fi
  fi
fi

umask 077
cat > "$APP_DIR/tdcpc-web.env" <<EOF
# TDCPC Web settings (written by the installer). Keep this file private: it holds passwords.
TDCPC_BIND=$BIND
TDCPC_TLS=$TLS
TDCPC_BEHIND_PROXY=$BEHIND
TDCPC_PUBLIC_PORT=$PUBLIC_PORT
TDCPC_DOMAIN=$DOMAIN
TDCPC_AUTH=$AUTH
TDCPC_PROXY_SECRET=$PROXY_SECRET
TDCPC_GROUPS=$GRP_MODE
TDCPC_CERT_CREATE=$CERT_CREATE
TDCPC_TAK_RESTART=$TAK_RESTART
TDCPC_AK_URL=$([ -n "$APP_AK_TOKEN" ] && echo "http://$AK_UP")
TDCPC_AK_TOKEN=$APP_AK_TOKEN
TDCPC_FW=$FW
TDCPC_TAK_NAME=$TAK_NAME
TDCPC_TAK_HOST=$TAK_HOST
TDCPC_TAK_CERT_PASSWORD=$TAK_PW
EOF
printf 'TAK_REAL=%s\n' "$TAK_REAL" > "$APP_DIR/.env"
# Who the app runs as: the owner of TAK Server's certificate folder, when that account can read and
# write everything the app needs (then the container has no root and no extra permissions at all);
# otherwise root inside the container, with only the permissions listed below.
RUN_AS=""
CF="$TAK_REAL/certs/files"
OWN=$(stat -c '%u:%g' "$CF" 2>/dev/null || echo 0:0)
if [ "${OWN%%:*}" != 0 ] && command -v setpriv >/dev/null 2>&1; then
  as_owner() { setpriv --reuid="${OWN%%:*}" --regid="${OWN##*:}" --clear-groups -- "$@" >/dev/null 2>&1; }
  RUN_OK=1
  as_owner test -r "$TAK_REAL/CoreConfig.xml" || RUN_OK=0
  as_owner test -r "$CF" -a -x "$CF" || RUN_OK=0
  for f in "$CF"/*.p12 "$CF/ca.pem"; do [ -e "$f" ] && { as_owner test -r "$f" || RUN_OK=0; }; done
  if [ "$CERT_CREATE" = 1 ]; then
    as_owner test -w "$CF" -a -r "$CF/ca-do-not-share.key" || RUN_OK=0
    [ -e "$CF/revoked" ] && { as_owner test -w "$CF/revoked" || RUN_OK=0; }
    for f in "$CF"/*.crl; do [ -e "$f" ] && { as_owner test -w "$f" || RUN_OK=0; }; done
  fi
  [ "$UAF_MOUNT" = 1 ] && { as_owner test -w "$TAK_REAL/UserAuthenticationFile.xml" || RUN_OK=0; }
  [ "$RUN_OK" = 1 ] && RUN_AS="$OWN"
fi
if [ -n "$RUN_AS" ]; then
  chown -R "$RUN_AS" "$APP_DIR/data"
  [ -d "$APP_DIR/tls" ] && chown -R "$RUN_AS" "$APP_DIR/tls"
  ok "the app runs as TAK Server's certificate owner ($RUN_AS), not root, with no extra permissions"
else
  chown -R 0:0 "$APP_DIR/data"
  [ -d "$APP_DIR/tls" ] && chown -R 0:0 "$APP_DIR/tls"
  warn "the app runs as root inside its container (TAK Server's files belong to root or are not all"
  warn "readable by their owner), with only the permissions it needs"
fi

# extra mounts for this server
{
  echo "# written by the installer for this server"
  echo "services:"
  echo "  tdcpc-web:"
  if [ -n "$TLS" ] || [ "$UAF_MOUNT" = 1 ] || [ "$CERT_CREATE" = 1 ]; then
    echo "    volumes:"
    [ -n "$TLS" ] && echo "      - ./tls:/tls:ro"
    [ "$UAF_MOUNT" = 1 ] && echo "      - \${TAK_REAL:-/opt/tak}/UserAuthenticationFile.xml:/tak/UserAuthenticationFile.xml"
    [ "$CERT_CREATE" = 1 ] && echo "      - \${TAK_REAL:-/opt/tak}/certs/files:/tak/certs/files   # writable: new user certificates"
  fi
  if [ -n "$RUN_AS" ]; then
    echo "    user: \"$RUN_AS\"   # TAK Server's certificate owner: no root, no extra permissions"
  elif [ "$UAF_MOUNT" = 1 ] || [ "$CERT_CREATE" = 1 ]; then
    CAPS="DAC_OVERRIDE"; [ "$CERT_CREATE" = 1 ] && CAPS="DAC_OVERRIDE, CHOWN"
    echo "    cap_add: [$CAPS]   # write TAK Server's user file / certificate folder (and keep TAK's file owner)"
  fi
  [ -n "$TLS" ] || [ "$UAF_MOUNT" = 1 ] || [ "$CERT_CREATE" = 1 ] || [ -n "$RUN_AS" ] || echo "    {}"
} > "$APP_DIR/docker-compose.override.yml"
umask 022
chmod 600 "$APP_DIR/tdcpc-web.env" "$APP_DIR/.env"
ok "files in $APP_DIR"
echo "  ..  building the image (first time takes a few minutes)"
(cd "$APP_DIR" && docker compose build --pull -q) || die "image build failed"
(cd "$APP_DIR" && docker compose up -d --force-recreate) >/dev/null 2>&1 || die "container did not start: docker logs tdcpc-web"
HC="http://127.0.0.1:$APP_PORT/healthz"; [ -n "$TLS" ] && HC="https://127.0.0.1:$PUBLIC_PORT/healthz"
for _ in $(seq 1 30); do
  curl -fsSk "$HC" >/dev/null 2>&1 && break
  sleep 2
done
curl -fsSk "$HC" >/dev/null 2>&1 || die "the app does not answer: docker logs tdcpc-web"
# images of earlier versions are not needed once this one runs
for img in $(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep '^tdcpc-web:' | grep -vx "tdcpc-web:$VERSION"); do
  docker rmi "$img" >/dev/null 2>&1 && ok "removed the old image $img"
done
ok "TDCPC Web $VERSION running ($AUTH sign-in)"

if [ -n "$NEW_ADMIN" ]; then
  printf '%s\n%s\n' "$NEW_ADMIN" "$NEW_PW" | docker exec -i tdcpc-web python -c '
import sys
from tdcpc.auth import Admins
name, pw = sys.stdin.read().split("\n")[:2]
Admins("/data").add(name, pw)' || die "could not create the admin account"
  NEW_PW=""
  ok "admin account $NEW_ADMIN created"
fi

# ---------------------------------------------------------------- TAK Server restart helper
# "Apply revocations" in TDCPC Web drops a request file in its data folder; this root-run helper
# (a systemd path unit) checks the revocation list, adds it to CoreConfig.xml once, and restarts
# TAK Server. The container itself cannot restart anything.
HELPER=/usr/local/lib/tdcpc-web/tak-restart.sh
if [ "$TAK_RESTART" = 1 ]; then
  install -d -m 755 /usr/local/lib/tdcpc-web
  cat > "$HELPER" <<'HELPEREOF'
#!/usr/bin/env bash
# TDCPC Web: applies certificate revocations by restarting TAK Server. Written by install-tdcpc-web.sh.
set -u
DATA="@DATA@"; TAK="@TAK@"
REQ="$DATA/tak-restart.request"; ST="$DATA/tak-restart.status"
# The data folder is writable from inside the container, so this script (root on the host) never
# follows a link there: it reads the request with O_NOFOLLOW and a size limit, and writes the status
# to a new file of its own that is then renamed into place.
[ -e "$REQ" ] || [ -L "$REQ" ] || exit 0
read -r REQ_AT KIND < <(python3 - "$REQ" <<'PY' 2>/dev/null || echo "$(date +%s) revocations"
import json, os, sys, time
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        d = json.loads(os.read(fd, 4096) or b'{}') if __import__("stat").S_ISREG(os.fstat(fd).st_mode) else {}
    finally:
        os.close(fd)
except Exception:
    d = {}
d = d if isinstance(d, dict) else {}
try:
    at = int(float(d.get('at', 0)))
except Exception:
    at = int(time.time())
print(at, d.get('kind') if d.get('kind') in ('restart', 'revocations') else 'revocations')
PY
)
rm -f "$REQ"
status() {   # state message (plain text, no quotes)
  CRLON=false; grep -q '<crl[ >/]' "$TAK/CoreConfig.xml" 2>/dev/null && CRLON=true
  printf '{"state": "%s", "message": "%s", "at": %s, "requested": %s, "kind": "%s", "crl": %s}\n' "$1" "$2" "$(date +%s)" "$REQ_AT" "$KIND" "$CRLON" \
    | python3 -c 'import os, sys, secrets
d, data = os.path.dirname(sys.argv[1]), sys.stdin.buffer.read()
tmp = os.path.join(d, ".tak-restart.status.%s" % secrets.token_hex(8))
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
st = os.stat(d)
os.fchown(fd, st.st_uid, st.st_gid)   # the app (the data folder owner) must read it
with os.fdopen(fd, "wb") as f:
    f.write(data)
os.replace(tmp, sys.argv[1])' "$ST"
  logger -t tdcpc-web "TAK Server restart: $1 $2"
}
fail() { status failed "$1"; exit 1; }
F="$TAK/certs/files"; CC="$TAK/CoreConfig.xml"
CN=$(openssl x509 -in "$F/ca.pem" -noout -subject -nameopt multiline 2>/dev/null | sed -n 's/^ *commonName *= *//p' | head -1)
# the CA name goes into a file name and into CoreConfig.xml: plain names only
if [ -n "$CN" ] && ! [[ "$CN" =~ ^[A-Za-z0-9][A-Za-z0-9._\ -]{0,99}$ ]]; then CN=""; BADCN=1; else BADCN=0; fi
CRL="$F/$CN.crl"
BACKUP=""
# a plain restart checks the revocation list only when TAK Server uses one
if [ "$KIND" = revocations ] || grep -q '<crl[ >/]' "$CC"; then
status running "checking the revocation list"
[ "$BADCN" = 0 ] || fail "the CA name in ca.pem has characters this helper does not accept; nothing was changed"
[ -n "$CN" ] || fail "cannot read the CA name from ca.pem"
[ -f "$CRL" ] && [ ! -L "$CRL" ] || fail "there is no revocation list $CN.crl"
openssl crl -in "$CRL" -noout -CAfile "$F/ca.pem" 2>&1 | grep -q "verify OK" || fail "$CN.crl is not signed by the CA TAK Server uses; nothing was changed"
NEXT=$(openssl crl -in "$CRL" -noout -nextupdate | cut -d= -f2-)
[ "$(date -d "$NEXT" +%s 2>/dev/null || echo 0)" -gt "$(( $(date +%s) + 86400 ))" ] || fail "$CN.crl expires too soon; nothing was changed"
# a certificate that is not revoked must still pass with this list, or every device would be locked out
if [ -f "$F/admin.pem" ]; then
  openssl verify -partial_chain -crl_check -CAfile "$F/ca.pem" -CRLfile "$CRL" "$F/admin.pem" >/dev/null 2>&1 \
    || fail "admin.pem does not pass with $CN.crl; nothing was changed"
fi
WANT="certs/files/$CN.crl"
if grep -q '<crl[ >/]' "$CC"; then
  grep -o 'crlFile="[^"]*"' "$CC" | grep -qF "\"$WANT\"" \
    || fail "CoreConfig.xml already names another revocation list; add $WANT there yourself"
else
  BACKUP="$CC.pre-tdcpc-crl.$(date +%Y%m%d-%H%M%S)"
  cp -p "$CC" "$BACKUP" || fail "cannot back up CoreConfig.xml"
  python3 - "$CC" "<crl _name=\"TAKServer CA\" crlFile=\"$WANT\"/>" <<'PY' || { cp -p "$BACKUP" "$CC"; fail "could not add the revocation list to CoreConfig.xml; it was left as it was"; }
import re, sys, xml.dom.minidom
path, line = sys.argv[1], sys.argv[2]
s = open(path).read()
m = re.search(r'</tls\s*>', s)
if m:
    s = s[:m.start()] + '    ' + line + '\n        ' + s[m.start():]
else:
    m = re.search(r'<tls\b[^>]*?/>', s)
    if not m:
        sys.exit(3)
    t = m.group(0)
    s = s[:m.start()] + t[:-2].rstrip() + '>\n            ' + line + '\n        </tls>' + s[m.end():]
xml.dom.minidom.parseString(s.encode())
with open(path, 'r+') as f:   # in place: keeps the owner, mode and inode (bind mounts)
    f.seek(0); f.write(s); f.truncate()
PY
fi
fi
status running "restarting TAK Server (every device reconnects)"
restart() {
  if command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -qx takserver; then docker restart takserver >/dev/null 2>&1
  elif systemctl list-unit-files takserver.service >/dev/null 2>&1; then systemctl restart takserver
  else return 9; fi
}
restart || { [ -n "$BACKUP" ] && cp -p "$BACKUP" "$CC"; fail "could not restart TAK Server (no takserver service or container found); CoreConfig.xml was left as it was"; }
up() { ss -ltnH 2>/dev/null | grep -qE ':8089 |:8443 '; }
sleep 15
for _ in $(seq 1 60); do up && break; sleep 5; done
if up; then
  if [ "$KIND" = restart ]; then status done "TAK Server restarted"; else status done "TAK Server restarted; the revocations are applied"; fi
  exit 0
fi
if [ -n "$BACKUP" ]; then
  cp -p "$BACKUP" "$CC"; restart
  fail "TAK Server did not come back with the revocation list; CoreConfig.xml was put back and TAK Server restarted again"
fi
fail "TAK Server did not come back within 5 minutes; check it (systemctl status takserver)"
HELPEREOF
  sed -i "s#@DATA@#$APP_DIR/data#; s#@TAK@#$TAK_REAL#" "$HELPER"
  chmod 755 "$HELPER"
  cat > /etc/systemd/system/tdcpc-web-tak-restart.service <<EOF
[Unit]
Description=TDCPC Web: apply certificate revocations (restart TAK Server)
[Service]
Type=oneshot
ExecStart=$HELPER
EOF
  cat > /etc/systemd/system/tdcpc-web-tak-restart.path <<EOF
[Unit]
Description=TDCPC Web: watch for "Apply revocations"
[Path]
PathExists=$APP_DIR/data/tak-restart.request
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now tdcpc-web-tak-restart.path >/dev/null 2>&1 && ok "TAK Server restart helper ready (Apply revocations)"
elif [ -f /etc/systemd/system/tdcpc-web-tak-restart.path ]; then
  systemctl disable --now tdcpc-web-tak-restart.path >/dev/null 2>&1
  rm -f /etc/systemd/system/tdcpc-web-tak-restart.path /etc/systemd/system/tdcpc-web-tak-restart.service "$HELPER"
  systemctl daemon-reload
fi

# ---------------------------------------------------------------- Authentik

if [ "$AUTH" = authentik ]; then
  step "Authentik sign-in"
  set +e; authentik install; rc=$?; set -e
  [ $rc -eq 0 ] || [ $rc -eq 10 ] || die "Authentik setup failed"
fi

# ---------------------------------------------------------------- Caddy

if [ "$HAVE_CADDY" -eq 1 ]; then
  step "Caddy"
  install -d -m 755 /etc/caddy/snippets.d
  BACKUP=""
  [ -f "$SNIPPET" ] && { BACKUP="$TMPD/snippet.bak"; cp "$SNIPPET" "$BACKUP"; }
  if [ "$AUTH" = authentik ]; then
    SIGNIN="        # never trust sign-in headers sent by a browser
        request_header -X-Authentik-Username
        request_header -X-Authentik-Groups
        request_header -X-Authentik-Email
        request_header -X-Authentik-Name
        request_header -X-Authentik-Uid
        request_header -X-Authentik-Jwt
        request_header -X-Authentik-Meta-App
        reverse_proxy /outpost.goauthentik.io/* $AK_UP
        forward_auth $AK_UP {
            uri /outpost.goauthentik.io/auth/caddy
            copy_headers X-Authentik-Username X-Authentik-Meta-App
            header_up X-Forwarded-Host {http.request.hostport}
            header_up X-Forwarded-Proto {http.request.scheme}
        }
        # the sign-in must be for this application, not another one on the same outpost
        @ak_other_app not header X-Authentik-Meta-App $AK_SLUG
        respond @ak_other_app \"Sign-in was checked for another application.\" 403
        request_header -X-Authentik-Meta-App"
    HOW="Sign-in through Authentik (application \"$AK_SLUG\", group \"authentik Admins\")."
  else
    SIGNIN="        # sign-in is TDCPC Web's own; it ignores these headers, and they are removed anyway
        request_header -X-Authentik-Username"
    HOW="Sign-in with TDCPC Web's own admin accounts."
  fi
  cat > "$SNIPPET" <<EOF
# TDCPC Web $VERSION (written by install-tdcpc-web.sh; re-run it to change, --uninstall to remove)
# $HOW
$DOMAIN {
    route {
        # the app only answers requests that carry Caddy's secret; never pass one from a browser on
        request_header -X-TDCPC-Proxy
        # download links (QR codes for onboarding; the random code in the address is the key) and the
        # check-in kiosk (its own secret is the key; it can only check people in) skip the sign-in;
        # nothing else does
        @tdcpc_public path /dl/* /kiosk /kiosk/*
        handle @tdcpc_public {
            request_header -X-Authentik-Username
            request_header -X-Authentik-Meta-App
            reverse_proxy 127.0.0.1:$APP_PORT {
                header_up X-TDCPC-Proxy "$PROXY_SECRET"
                transport http {
                    write_timeout 30m
                }
            }
        }
$SIGNIN
        reverse_proxy 127.0.0.1:$APP_PORT {
            header_up X-TDCPC-Proxy "$PROXY_SECRET"
            transport http {
                read_timeout 30m
                write_timeout 30m
            }
        }
    }
    header {
        Strict-Transport-Security "max-age=31536000"
        -Server
    }
}
EOF
  # the snippet holds the proxy secret: readable by root and Caddy only
  CADDY_USER=$(systemctl show -p User --value caddy 2>/dev/null); CADDY_USER=${CADDY_USER:-root}
  if [ "$CADDY_USER" != root ] && id "$CADDY_USER" >/dev/null 2>&1; then
    chown "root:$(id -gn "$CADDY_USER")" "$SNIPPET"; chmod 640 "$SNIPPET"
  else
    chmod 600 "$SNIPPET"
  fi
  if caddy_reload; then
    ok "https://$DOMAIN added to Caddy"
  else
    if [ -n "$BACKUP" ]; then cp "$BACKUP" "$SNIPPET"; else rm -f "$SNIPPET"; fi
    caddy_reload || true
    cat "$CADDY_LOG" >&2 || true
    die "Caddy did not accept the new site; nothing was changed in Caddy"
  fi
  [ "$AUTH" = authentik ] && [ $rc -eq 10 ] && restart_outpost "load the new site"
fi

echo
echo "${c_ok}${c_b}TDCPC Web $VERSION is installed.${c_0}"
if [ -n "$DOMAIN" ]; then
  echo "  Open https://$DOMAIN and sign in $([ "$AUTH" = authentik ] && echo "with an Authentik admin account" || echo "with your TDCPC Web admin account")."
else
  echo "  Open https://<this server's name or IP>:$PUBLIC_PORT and sign in with your TDCPC Web admin account."
  [ -z "$FW" ] && echo "  If a firewall is in front of this server, allow TCP port $PUBLIC_PORT there."
fi
echo "  App files and data: $APP_DIR    Logs: docker logs tdcpc-web"
echo "  Update: run a newer installer.  Remove: sudo bash $(basename "$0") --uninstall"
exit 0
__TDCPC_PAYLOAD_BELOW__
