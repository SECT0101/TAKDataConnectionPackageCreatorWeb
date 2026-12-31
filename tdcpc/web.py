# SPDX-License-Identifier: AGPL-3.0-or-later
"""TDCPC Web: the HTTP side.

Two ways to sign in (TDCPC_AUTH, set by the installer):
  authentik  Caddy lets a request through only after Authentik's forward-auth check and hands on
             the user name in X-Authentik-Username (it strips any copy a browser sends). The app
             then listens on 127.0.0.1 only, so nothing reaches it except through Caddy, and asks
             Authentik itself whether that user is an admin.
  local      TDCPC Web's own admin accounts (auth.py) and a session cookie. X-Authentik-* headers
             are ignored completely.
"""
import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.parse
import zipfile

import datetime
import secrets

import segno
from cryptography import x509
from flask import Flask, Response, abort, jsonify, redirect, request, send_file, send_from_directory, session

from . import __version__, access, backup, certmaker, links, model, pkcs12, revoke, sheets, uaf, weblog
from .auth import Admins
from .store import TAK_PASSWORD, Store, safe_file_name, strip_passwords
from .takserver import TakServer

QUICK_KEYS = ['locationCallsign', 'locationTeam', 'atakRoleType', 'locationUnitType',
              'coord_display_pref', 'alt_display_pref', 'rab_rng_units_pref', 'speed_unit_pref', 'alt_unit_pref',
              'rab_brg_units_pref', 'rab_north_ref_pref',
              'locationReportingStrategy', 'constantReportingRateReliable',
              'atakScreenLock', 'largeTextMode', 'deviceProfileEnableOnConnect']

HERE = os.path.dirname(os.path.abspath(__file__))


def create_app():
    data_dir = os.environ.get('TDCPC_DATA', '/data')
    tak = TakServer(base=os.environ.get('TDCPC_TAK_DIR', '/tak'),
                    name=os.environ.get('TDCPC_TAK_NAME', ''),
                    host=os.environ.get('TDCPC_TAK_HOST', ''),
                    cert_password=os.environ.get('TDCPC_TAK_CERT_PASSWORD', ''),
                    api_host=os.environ.get('TDCPC_TAK_API_HOST', '127.0.0.1'))
    store = Store(data_dir, tak.files_dir if tak.available else None)
    os.environ['TMPDIR'] = os.path.join(data_dir, 'tmp')   # big uploads spool to disk, not RAM
    dev_user = os.environ.get('TDCPC_DEV_USER', '')        # local testing only, never set in the container
    auth_mode = 'authentik' if os.environ.get('TDCPC_AUTH') == 'authentik' else 'local'
    admins = Admins(data_dir)
    groups_mode = os.environ.get('TDCPC_GROUPS', 'off')    # authentik | file | off
    ak = access.Authentik(os.environ.get('TDCPC_AK_URL', ''), os.environ.get('TDCPC_AK_TOKEN', ''))
    ak_admins = access.AdminCheck(ak)
    userfile = uaf.UserFile(os.environ.get('TDCPC_UAF', '/tak/UserAuthenticationFile.xml'),
                            os.path.join(data_dir, 'uaf-backups'))

    app = Flask(__name__, static_folder=None)
    app.logger.addFilter(weblog.Hide())
    if os.environ.get('TDCPC_BEHIND_PROXY') == '1':
        # behind Caddy: the client address (used to lock out password guessing) is Caddy's X-Forwarded-For
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('TDCPC_MAX_UPLOAD_MB', '4096')) * 1024 * 1024
    key_path = os.path.join(data_dir, 'secret.key')
    if not os.path.exists(key_path):
        with open(key_path, 'w') as f:
            f.write(secrets.token_hex(32))
        os.chmod(key_path, 0o600)
    with open(key_path) as f:
        app.secret_key = f.read().strip()
    app.config.update(SESSION_COOKIE_NAME='tdcpc_session', SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SECURE=os.environ.get('TDCPC_COOKIE_SECURE', '1') == '1',
                      SESSION_COOKIE_SAMESITE='Strict', PERMANENT_SESSION_LIFETIME=datetime.timedelta(hours=12))

    def _one_line(v):
        return re.sub(r'[\x00-\x1f\x7f\u2028\u2029]+', ' ', str(v))

    def audit(what, who=None):
        try:
            who = re.sub(r'\s+', '_', _one_line(who or user() or '-').strip()) or '-'
            with open(os.path.join(data_dir, 'audit.log'), 'a', encoding='utf-8') as f:
                f.write('%s %s %s\n' % (time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()), who, _one_line(what)))
        except OSError:
            pass

    def _cleanup_loop():
        while True:
            try:
                store.cleanup()
            except Exception as e:  # never let clean-up kill the app
                app.logger.warning('clean-up: %s', e)
            time.sleep(600)
    threading.Thread(target=_cleanup_loop, daemon=True).start()

    # ---------------- sign-in and request checks ----------------

    # Own sign-ins: the cookie holds only a random session id; the server keeps the list, so signing
    # out, a password change or removing an admin ends a session at once (also in a copied cookie).
    # The list lives in memory: restarting TDCPC Web signs everyone out.
    sessions, sessions_lock = {}, threading.Lock()
    SESSION_HOURS = 12

    def _session_user():
        sid = session.get('sid')
        if not isinstance(sid, str):
            return ''
        with sessions_lock:
            s = sessions.get(sid)
            if s and time.time() - s['at'] < SESSION_HOURS * 3600 and s['user'] in admins.names():
                return s['user']
            sessions.pop(sid, None)
        return ''

    def _end_sessions(name, keep=None):
        with sessions_lock:
            for sid in [k for k, v in sessions.items() if v['user'] == name and k != keep]:
                del sessions[sid]

    def user():
        if auth_mode == 'authentik':
            return request.headers.get('X-Authentik-Username') or dev_user
        return _session_user() or dev_user

    # Routes anyone may reach, by name (decided after routing, so no address trick can widen them):
    # sign-in pages and the page's own files, plus the two routes whose random code is the key.
    OPEN_ENDPOINTS = {'healthz', 'login_page', 'login', 'static_files'}
    KEYED_ENDPOINTS = {'download_link', 'kiosk_page', 'kiosk_asset', 'kiosk_info', 'kiosk_onboard'}
    proxy_secret = os.environ.get('TDCPC_PROXY_SECRET', '')
    own_https = bool(os.environ.get('TDCPC_TLS'))

    PUBLIC_BODY_LIMIT = 64 * 1024

    @app.before_request
    def _guard():
        # anyone not signed in may send at most 64 KB (the kiosk and sign-in forms need a few hundred
        # bytes); the full upload limit is given back below only after the sign-in check
        request.max_content_length = PUBLIC_BODY_LIMIT   # enforced when the body is read (413)
        if request.endpoint == 'healthz':
            return None   # the container's own health check (no Caddy in between)
        if proxy_secret or auth_mode == 'authentik':
            # behind Caddy: only Caddy knows this secret, so nothing else on the server (another
            # container on the host network, a local program) can call the app with a made-up user
            if not proxy_secret or not secrets.compare_digest(request.headers.get('X-TDCPC-Proxy', ''), proxy_secret):
                return Response('Not reachable this way.' if proxy_secret else
                                'TDCPC Web is not fully set up: run the installer again.', 403, mimetype='text/plain')
        changes = request.method not in ('GET', 'HEAD')
        # Cross-site forms cannot set custom headers: every change must carry this one.
        if changes and request.headers.get('X-TDCPC') != '1':
            return Response('Missing request header.', 403, mimetype='text/plain')
        if request.endpoint in OPEN_ENDPOINTS or request.endpoint in KEYED_ENDPOINTS:
            return None
        if not user():
            if auth_mode == 'local' and request.method == 'GET' and not request.path.startswith('/api/'):
                return redirect('/login')
            msg = 'Sign in through Authentik first.' if auth_mode == 'authentik' else 'Sign in first.'
            return Response(msg, 401, mimetype='text/plain')
        if auth_mode == 'authentik' and not dev_user:
            # Authentik's own policy lets only admins this far. Checked here as well, so a policy that is
            # missing or was changed does not make every Authentik user a TAK admin.
            ok = ak_admins.allowed(user())
            if ok is None and not ak.available:
                return Response('TDCPC Web has no Authentik account of its own yet: run its installer again.', 503,
                                mimetype='text/plain')
            if ok is None:
                return Response('Authentik could not confirm that you are an admin. Try again in a minute.', 503,
                                mimetype='text/plain')
            if not ok:
                return Response('TDCPC Web is for members of the "authentik Admins" group.', 403, mimetype='text/plain')
        request.max_content_length = app.config['MAX_CONTENT_LENGTH']   # signed in: full upload limit
        try:
            store.seen(user())
        except OSError:
            pass
        return None

    @app.after_request
    def _headers(resp):
        resp.headers['X-Content-Type-Options'] = 'nosniff'
        resp.headers['X-Frame-Options'] = 'DENY'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        if own_https:   # behind Caddy, Caddy sends this itself
            resp.headers['Strict-Transport-Security'] = 'max-age=31536000'
        resp.headers['Content-Security-Policy'] = (
            "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; "
            "object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        if request.path.startswith('/api/'):
            resp.headers['Cache-Control'] = 'no-store'
        return resp

    def body():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def _str(v, limit=200):
        """A text field from a request: '' for anything that is not text, trimmed and cut to length."""
        return v.strip()[:limit] if isinstance(v, str) else ''

    @app.errorhandler(TypeError)
    @app.errorhandler(AttributeError)
    @app.errorhandler(ValueError)
    @app.errorhandler(KeyError)
    def _bad_input(e):
        # a value of the wrong kind in a request: a plain message, not a server error page
        app.logger.warning('bad request input on %s: %r', request.path, e)
        return jsonify({'errors': ['The request had a value of the wrong kind. Reload the page and try again.']}), 400

    def _int(v, default, lo, hi):
        """A whole number from a request, kept between lo and hi; default when it is not a number."""
        try:
            n = int(float(v))
        except (TypeError, ValueError, OverflowError):
            return default
        return max(lo, min(hi, n))

    def resolve(cfg):
        """The TAK_PASSWORD marker becomes the TAK Server certificate password (never sent to the browser)."""
        for s in cfg['servers']:
            for k in ('caPassword', 'clientPassword', 'enrollPassword'):
                if s.get(k) == TAK_PASSWORD:
                    s[k] = tak.cert_password
        for r in cfg['batch']:
            if r.get('password') == TAK_PASSWORD:
                r['password'] = tak.cert_password
        return cfg

    # ---------------- pages ----------------

    @app.get('/')
    def index():
        return send_from_directory(os.path.join(HERE, 'static'), 'index.html')

    @app.get('/static/<path:name>')
    def static_files(name):
        return send_from_directory(os.path.join(HERE, 'static'), name, max_age=300)

    @app.get('/healthz')
    def healthz():
        return 'ok'

    # ---------------- own sign-in (no Authentik) ----------------

    @app.get('/login')
    def login_page():
        if auth_mode != 'local':
            return redirect('/')
        return send_from_directory(os.path.join(HERE, 'static'), 'login.html')

    @app.post('/api/login')
    def login():
        if auth_mode != 'local':
            abort(404)
        b = body()
        name = _str(b.get('user'), 64)
        ok, msg = admins.login(name, _str(b.get('password'), 1024), request.remote_addr)
        if not ok:
            if admins.wrong(msg):       # a locked-out try costs nothing: it doesn't keep a thread waiting
                time.sleep(0.5)
            return jsonify({'errors': [msg]}), 401
        sid = secrets.token_urlsafe(32)
        with sessions_lock:
            now = time.time()
            for k in [k for k, v in sessions.items() if now - v['at'] >= SESSION_HOURS * 3600]:
                del sessions[k]
            sessions[sid] = {'user': name, 'at': now}
        session.clear()
        session.permanent = True
        session['sid'] = sid
        return jsonify({'ok': True})

    @app.post('/api/logout')
    def logout():
        sid = session.get('sid')
        with sessions_lock:
            sessions.pop(sid if isinstance(sid, str) else '', None)
        session.clear()
        return jsonify({'ok': True})

    def _local_only():
        if auth_mode != 'local':
            abort(404)

    @app.get('/api/admins')
    def admins_list():
        _local_only()
        return jsonify(admins.names())

    @app.post('/api/admins')
    def admins_add():
        _local_only()
        b = body()
        try:
            admins.add(_str(b.get('user'), 64), _str(b.get('password'), 1024))
        except ValueError as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('added admin %s' % b.get('user'))
        return jsonify(admins.names())

    @app.post('/api/admins/password')
    def admins_password():
        _local_only()
        b = body()
        name = _str(b.get('user')) or user()
        if name == user():
            # your own: only with the current password, so a stolen session cannot lock you out
            ok, msg = admins.login(name, _str(b.get('current'), 1024), request.remote_addr)
            if not ok:
                return jsonify({'errors': ['Your current password is wrong.' if 'Wrong' in msg else msg]}), 400
        try:
            admins.set_password(name, _str(b.get('password'), 1024))
        except ValueError as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('changed the password of %s' % name)
        # every other session of that admin ends (your own change keeps the session you are in)
        _end_sessions(name, keep=session.get('sid') if name == user() else None)
        return jsonify({'ok': True})

    @app.delete('/api/admins/<name>')
    def admins_remove(name):
        _local_only()
        if name == user():
            return jsonify({'errors': ['You cannot remove yourself.']}), 400
        if not admins.remove(name):
            return jsonify({'errors': ['Not removed (the last admin always stays).']}), 400
        audit('removed admin %s' % name)
        _end_sessions(name)
        return jsonify(admins.names())

    # ---------------- TAK Server groups and role of a certificate ----------------

    def _access_mode():
        if groups_mode == 'authentik' and ak.available:
            return 'authentik'
        if groups_mode == 'file' and userfile.available:
            return 'file'
        return None

    def _access_reason():
        if _access_mode():
            return ''
        if not tak.available:
            return "TAK Server's files were not found."
        if groups_mode == 'authentik':
            return 'The Authentik API settings are missing (run the newer installer).'
        if groups_mode == 'file':
            return "TDCPC Web cannot write TAK Server's UserAuthenticationFile.xml (run the newer installer)."
        return 'Not set up by the installer on this server (run the newer installer).'

    def _cert_create():
        if os.environ.get('TDCPC_CERT_CREATE') != '1':
            return False, 'Not set up by the installer on this server (run the newer installer).'
        if not tak.available or not tak.cert_password:
            return False, 'The TAK certificate password is not set.'
        return certmaker.available(tak.files_dir, tak.cert_password)

    def _cert_identity(ref):
        if not (isinstance(ref, str) and ref.startswith('tak:') and store.exists(ref)):
            raise access.AccessError('Pick a certificate from the TAK Server first.')
        try:
            return uaf.cert_info(store.read(ref), tak.cert_password)
        except uaf.UafError as e:
            raise access.AccessError(str(e))

    def _wanted(b):
        """The groups asked for: {channel: 'both'|'in'|'out'} ('dirs'), or a plain list ('groups')."""
        d = b.get('dirs')
        if isinstance(d, dict):
            return {str(k): v for k, v in d.items() if v in ('both', 'in', 'out')}
        g = b.get('groups')
        return [str(x) for x in g if isinstance(x, str)] if isinstance(g, list) else []

    def _ak_apply(name, groups, admin, who=None):
        if isinstance(groups, dict):
            r = access.apply_dirs(ak, name, groups, admin)
            for g in r.get('created') or []:
                audit('created Authentik group %s' % g, who)
            return r
        return access.apply(ak, name, groups, admin)

    def _where(cn):
        """Where a certificate user's groups are kept: 'authentik' when TAK Server uses LDAP and the
        user is in Authentik, else 'file' (TAK Server's UserAuthenticationFile.xml, where makeCert
        and UserManager certmod put them) when the file can be edited, else None."""
        mode = _access_mode()
        if mode == 'authentik':
            try:
                if ak.user(cn):
                    return 'authentik'
            except Exception:
                pass
            return 'file' if userfile.available else 'authentik'
        return mode

    def _file_state(fp, cn):
        known = []
        try:
            known = tak.all_groups()
        except Exception:
            pass
        return userfile.state(fp, cn, known)

    def _access_state(ref):
        cn, fp = _cert_identity(ref)
        where = _where(cn)
        if where == 'authentik':
            st = access.state(ak, cn)
            if userfile.readable:
                e = uaf.find_entry(userfile, fp, cn)
                if e and e['groups'] and {k.lower(): v for k, v in e['dirs'].items()} != \
                        {k.lower(): v for k, v in st['dirs'].items()}:
                    st['fileGroups'] = e['groups']
                    st['fileDirs'] = e['dirs']
        elif where == 'file':
            st = _file_state(fp, cn)
        else:
            raise access.AccessError('Editing TAK Server access is not set up on this server.')
        st['mode'] = where
        st['authentik'] = _access_mode() == 'authentik'
        return st

    @app.post('/api/certs')
    def create_cert():
        ok, why = _cert_create()
        if not ok:
            return jsonify({'errors': [why]}), 400
        b = body()
        name = _str(b.get('name'), 64)
        device = _str(b.get('device'), 32)
        groups, admin = _wanted(b), bool(b.get('admin'))
        mode = _access_mode()
        if mode == 'authentik' and access.PROTECTED.match(name):
            return jsonify({'errors': ['%s is an account infra-TAK or Authentik manages.' % name]}), 400
        try:
            days = certmaker.lifetime(b.get('days'))
            fn = certmaker.make(tak.files_dir, name, tak.cert_password, days=days, device=device)
        except certmaker.CertError as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('created certificate %s (CN %s, %d days)' % (fn, name, days))
        _register_cert(fn, name, days, b.get('incident'))
        ref = 'tak:' + fn
        out = {'ref': ref, 'name': fn, 'notes': []}
        keep = bool(b.get('keepGroups'))
        if not keep and not groups and not admin:
            # no groups picked for a user TAK Server already knows (a second, device certificate): keep theirs
            try:
                keep = bool((mode == 'authentik' and ak.user(name)) or
                            (userfile.available and uaf.find_entry(userfile, None, name)))
            except Exception:
                pass
        elif not keep and mode == 'authentik':
            try:
                if ak.user(name):
                    out['notes'].append('%s is already in Authentik: its groups were set to the ones picked here.' % name)
            except Exception:
                pass
        try:
            if keep:
                # a certificate file for a user TAK Server already knows: its groups stay as they are
                r = None
                in_ak = mode == 'authentik' and ak.user(name)
                e = None if in_ak or not userfile.available else uaf.find_entry(userfile, None, name)
                if in_ak:
                    out['notes'].append('%s keeps the groups it has in Authentik.' % name)
                elif e:
                    _, fp = uaf.cert_info(store.read(ref), tak.cert_password)
                    r = userfile.apply(fp, fn[:-4], e['dirs'], e['admin'])
                    mode = 'file'
                    out['notes'].append("%s's groups in TAK Server's user file were given to the new certificate too." % name)
                else:
                    out['notes'].append('%s has no groups on this TAK Server yet.' % name)
            elif mode == 'authentik':
                if access.create_user(ak, name):
                    audit('created Authentik user %s (certificate only)' % name)
                    out['notes'].append('Authentik user %s created (certificate only, no password).' % name)
                r = _ak_apply(name, groups, admin)
            elif mode == 'file':
                _, fp = uaf.cert_info(store.read(ref), tak.cert_password)
                r = userfile.apply(fp, fn[:-4], groups, admin)
            else:
                r = None
            if r is not None:
                audit('TAK access of %s (%s): +%s -%s admin=%s' % (fn[:-4], mode, ','.join(r.get('added') or []) or '0',
                                                                   ','.join(r.get('removed') or []) or '0', admin))
        except (access.AccessError, uaf.UafError) as e:
            out['notes'].append('The certificate was made, but its groups were not set: %s' % e)
        out['check'] = pkcs12.check(store.read(ref), tak.cert_password)
        return jsonify(out)

    # ---------------- revoking certificate files (CRL; takes effect when TAK Server restarts) ----------------

    revocations = revoke.Revocations(data_dir)
    issued_path = os.path.join(data_dir, 'issued.json')
    issued_lock = threading.Lock()

    def _issued():
        try:
            with open(issued_path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _register_cert(fn, cn, days, incident='', who=None):
        """Notes a certificate file TDCPC Web made: who, when, for how long, for which incident."""
        try:
            chk = pkcs12.check(store.read('tak:' + fn), tak.cert_password)
        except Exception:
            chk = {}
        row = {'file': fn, 'cn': cn, 'serial': chk.get('serial') or '', 'expires': chk.get('certExpires') or '',
               'days': days, 'incident': re.sub(r'\s+', ' ', _one_line(incident or '')).strip()[:80], 'by': who or user(), 'at': time.time()}
        with issued_lock:
            rows = _issued()
            rows.append(row)
            tmp = issued_path + '.new'
            with open(tmp, 'w') as f:
                json.dump(rows, f, indent=1)
            os.replace(tmp, issued_path)
        return row
    restart_req = os.path.join(data_dir, 'tak-restart.request')
    restart_status = os.path.join(data_dir, 'tak-restart.status')

    def _restart_state():
        st = None
        try:
            with open(restart_status) as f:
                st = json.load(f)
        except (OSError, ValueError):
            pass
        if st and st.get('state') == 'done' and st.get('at') and st.get('crl', True):
            revocations.mark_applied(min(st.get('requested') or st['at'], st['at']))
        return {'available': os.environ.get('TDCPC_TAK_RESTART') == '1', 'requested': os.path.exists(restart_req),
                'status': st}

    def _revoke_state():
        ok, why = _cert_create()
        rs = _restart_state()
        return {'available': ok, 'reason': why, 'pending': revocations.pending(),
                'all': sorted(revocations.all(), key=lambda r: -r.get('revokedAt', 0))[:200], 'restart': rs}

    @app.get('/api/revocations')
    def revocations_get():
        return jsonify(_revoke_state())

    @app.post('/api/revoke')
    def revoke_cert():
        try:
            _revoke(body().get('ref') or '')
        except revoke.RevokeError as e:
            return jsonify({'errors': [str(e)]}), 400
        return jsonify(_revoke_state())

    def _managed_cert(ref, verb):
        """(cert, cn, stem, fingerprint) of a certificate file this page may revoke or renew."""
        ok, why = _cert_create()
        if not ok:
            raise revoke.RevokeError('%s is not available: %s' % (verb, why))
        if not (isinstance(ref, str) and ref.startswith('tak:') and ref.endswith('.p12') and store.exists(ref)):
            raise revoke.RevokeError('Pick a certificate file on the TAK Server.')
        fn = ref[4:]
        stem = fn[:-4]
        if stem.lower() == tak.admin_cert.lower()[:-4] or certmaker.RESERVED.match(stem) \
                or not any(c['name'] == fn for c in tak.client_certs()):
            raise revoke.RevokeError('%s is a certificate TAK Server or TDCPC Web needs; it is not changed here.' % fn)
        try:
            cert = revoke.cert_of(store.read(ref), tak.cert_password)
            cn = (cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME) or [None])[0]
            cn = cn.value if cn else stem
            if access.PROTECTED.match(cn):
                raise revoke.RevokeError('%s is an account infra-TAK or Authentik uses itself.' % cn)
            with open(certmaker.ca_paths(tak.files_dir)[0], 'rb') as f:
                ca = x509.load_pem_x509_certificate(f.read())
            if cert.issuer != ca.subject:
                raise revoke.RevokeError('%s was signed by another CA (%s), not the one TAK Server uses now.'
                                         % (fn, cert.issuer.rfc4514_string()))
            _, fp = uaf.cert_info(store.read(ref), tak.cert_password)
        except (certmaker.CertError, uaf.UafError, OSError) as e:
            raise revoke.RevokeError(str(e))
        return cert, cn, stem, fp

    def _revoke(ref):
        with revoke.LOCK:   # revocation list, revoke records and the user file change together
            return _revoke_locked(ref)

    def _revoke_locked(ref):
        cert, cn, stem, fp = _managed_cert(ref, 'Revoking')
        fn = stem + '.p12'
        try:
            revoke.write_crl(tak.files_dir, tak.cert_password, add=[cert.serial_number])
            moved = revoke.move_files(tak.files_dir, stem, tag='%x' % cert.serial_number)
        except (certmaker.CertError, OSError) as e:
            raise revoke.RevokeError(str(e))
        entry = None
        if userfile.available:
            try:
                e = uaf.find_entry(userfile, fp)
                if e and userfile.remove(fp):
                    entry = {'name': e['name'], 'dirs': e['dirs'], 'admin': e['admin']}
            except uaf.UafError:
                pass
        rows = revocations.all()
        rows.append({'serial': str(cert.serial_number), 'cn': cn, 'file': fn, 'fingerprint': fp,
                     'expires': cert.not_valid_after_utc.strftime('%Y-%m-%d'), 'revokedAt': time.time(),
                     'by': user(), 'applied': None, 'fileEntry': entry, 'moved': moved})
        revocations.save(rows)
        audit('revoked certificate %s (CN %s, serial %x)%s' % (fn, cn, cert.serial_number,
                                                               ", removed from TAK Server's user file" if entry else ''))
        return entry

    @app.post('/api/certs/renew')
    def renew_cert():
        """A new certificate file in place of one that expires: same name (and device), same groups.
        The old one goes to files/renewed (or is revoked), and kept packages that hold it get the new one."""
        b = body()
        ref = b.get('ref') or ''
        try:
            old, cn, stem, fp = _managed_cert(ref, 'Renewing')
        except revoke.RevokeError as e:
            return jsonify({'errors': [str(e)]}), 400
        old_bytes = store.read(ref)
        old_serial = '%x' % old.serial_number
        device = stem[len(cn) + 1:] if stem.lower().startswith(cn.lower() + '-') and len(stem) > len(cn) + 1 else ''
        if stem.lower() != cn.lower() and not device:
            return jsonify({'errors': ['%s is not named after its user (%s), so it cannot be renewed here; make a new '
                                       'certificate for %s instead.' % (stem + '.p12', cn, cn)]}), 400
        entry = None
        if userfile.readable:
            entry = uaf.find_entry(userfile, fp)
        try:
            if b.get('revokeOld'):
                gone = _revoke(ref)
                entry = entry or gone
            else:
                d = os.path.join(tak.files_dir, 'renewed')
                os.makedirs(d, mode=0o700, exist_ok=True)
                tag = time.strftime('%Y%m%d-%H%M%S')
                for ext in ('.p12', '.pem', '.key', '.csr'):
                    src = os.path.join(tak.files_dir, stem + ext)
                    if os.path.isfile(src) and not os.path.islink(src):
                        os.replace(src, os.path.join(d, '%s.%s%s' % (stem, tag, ext)))
            span = (old.not_valid_after_utc - old.not_valid_before_utc).days
            days = min(certmaker.LIFETIMES, key=lambda d: abs(d - span))
            fn = certmaker.make(tak.files_dir, cn, tak.cert_password, days=days, device=device)
            prev = next((x for x in reversed(_issued()) if x.get('file') == stem + '.p12'), {})
            _register_cert(fn, cn, days, prev.get('incident'))
        except (revoke.RevokeError, certmaker.CertError, OSError) as e:
            return jsonify({'errors': [str(e)]}), 400
        new_ref = 'tak:' + fn
        new_bytes = store.read(new_ref)
        notes = []
        if entry and userfile.available:
            try:
                _, nfp = uaf.cert_info(new_bytes, tak.cert_password)
                userfile.apply(nfp, entry['name'], entry['dirs'], entry['admin'])
                notes.append("The groups it had in TAK Server's user file were given to the new certificate.")
            except uaf.UafError as e:
                notes.append("Its groups in TAK Server's user file were not copied: %s" % e)
        chk = pkcs12.check(new_bytes, tak.cert_password)
        updated = []
        if b.get('updatePackages', True):
            for m in store.all_packages():
                if any(c.get('serial') == old_serial for c in m.get('certs') or []):
                    if store.swap_file_in_package(m['id'], old_bytes, new_bytes):
                        certs = [dict(c, serial=chk['serial'], expires=chk.get('certExpires'), file=fn)
                                 if c.get('serial') == old_serial else c for c in m['certs']]
                        store.update_package(m['id'], certs=certs, published=None if m.get('published') else None,
                                             renewedAt=time.time())
                        updated.append({'name': m['name'], 'builtBy': m.get('builtBy'), 'wasPublished': bool(m.get('published')),
                                        'mine': m.get('builtBy') == user()})
        audit('renewed certificate %s (CN %s)%s, %d package(s) updated' % (fn, cn, ', old one revoked' if b.get('revokeOld') else '', len(updated)))
        return jsonify({'ref': new_ref, 'name': fn, 'check': chk, 'notes': notes,
                        'updated': [dict(u, mine=None) for u in updated if u['mine']],
                        'updatedOthers': sum(1 for u in updated if not u['mine'])})

    @app.post('/api/revoke/undo')
    def revoke_undo():
        serial = str(body().get('serial') or '')
        with revoke.LOCK:
            rows = revocations.all()
            r = next((x for x in rows if x['serial'] == serial and not x.get('applied')), None)
            if not r:
                return jsonify({'errors': ['Only a revoke TAK Server has not applied yet can be undone.']}), 400
            stem = r['file'][:-4]
            try:
                # files back first: if that cannot be done, the list still revokes it (nothing half done)
                back = revoke.move_files(tak.files_dir, stem, back=True, names=r.get('moved'))
                try:
                    revoke.write_crl(tak.files_dir, tak.cert_password, remove=[int(serial)])
                except Exception:
                    if back:
                        revoke.move_files(tak.files_dir, stem)
                    raise
                if r.get('fileEntry') and userfile.available:
                    e = r['fileEntry']
                    userfile.apply(r['fingerprint'], e['name'], e['dirs'], e['admin'])
            except (revoke.RevokeError, certmaker.CertError, uaf.UafError, OSError) as e:
                return jsonify({'errors': [str(e)]}), 400
            revocations.save([x for x in rows if x is not r])
        audit('undid the revoke of %s' % r['file'])
        return jsonify(_revoke_state())

    @app.post('/api/tak/restart')
    def tak_restart():
        rs = _restart_state()
        if not rs['available']:
            return jsonify({'errors': ['Restarting TAK Server from here is not set up on this server (run the newer installer).']}), 400
        if rs['requested'] or (rs['status'] or {}).get('state') == 'running':
            return jsonify({'errors': ['A TAK Server restart is already under way.']}), 409
        kind = 'restart' if body().get('kind') == 'restart' else 'revocations'
        with open(restart_req, 'w') as f:
            json.dump({'by': user(), 'at': time.time(), 'kind': kind}, f)
        audit('asked for a TAK Server restart' + (' (apply revocations)' if kind == 'revocations' else ''))
        return jsonify(_revoke_state())

    # ---------------- TAK users: everyone TAK Server knows, from Authentik, its issued certificates
    # and its certificate files, merged by name the way TAK matches them (case ignored) ----------------

    @app.get('/api/takusers')
    def takusers():
        mode = _access_mode()
        rows, notes = {}, []

        def row(name):
            k = (name or '').lower()
            if k not in rows:
                rows[k] = {'name': name, 'inAuthentik': False, 'inFile': False, 'groups': [], 'admin': False,
                           'protected': bool(access.PROTECTED.match(name or '')), 'akAdmin': False,
                           'certFile': None, 'certFileName': None, 'issued': None, 'display': ''}
            return rows[k]
        if mode == 'authentik':
            try:
                for u in access.summary(ak):
                    r = row(u['name'])
                    r.update({'name': u['name'], 'inAuthentik': True, 'groups': u['groups'], 'dirs': u['dirs'], 'admin': u['admin'],
                              'akAdmin': u['akAdmin'], 'display': u['display'], 'active': u['active']})
            except access.AccessError as e:
                notes.append('Authentik: %s' % e)
        # TAK Server's own user file: certificates made with makeCert.sh and given groups with
        # UserManager certmod (infra-TAK's Create Client Certificate does this) are kept here.
        if userfile.readable:
            for e in uaf.entries(userfile):
                if not e['name']:
                    continue
                r = row(e['name'])
                r.update({'inFile': True, 'fileGroups': e['groups'], 'fileDirs': e['dirs'], 'fileAdmin': e['admin']})
                if not r['inAuthentik']:
                    r.update({'groups': e['groups'], 'dirs': e['dirs'], 'admin': e['admin']})
                elif e['groups'] and {k.lower(): v for k, v in e['dirs'].items()} != \
                        {k.lower(): v for k, v in (r.get('dirs') or {}).items()}:
                    r['conflict'] = True
        elif mode == 'authentik':
            notes.append("TAK Server's UserAuthenticationFile.xml is not readable here, so the groups given to "
                         "certificates with makeCert.sh / UserManager are not shown (run the newer installer).")
        if tak.available:
            by_fp = {e['fingerprint']: e['name'] for e in (uaf.entries(userfile) if userfile.readable else []) if e['name']}
            for c in tak.client_certs():
                cn = (c['check'].get('subject') or '').strip() or c['name'][:-4]
                if c['name'][:-4].lower() != cn.lower() and by_fp:
                    # a device certificate (<user>-<device>.p12) that has its own entry in the user file
                    try:
                        cn = by_fp.get(uaf.cert_info(store.read(c['ref']), tak.cert_password)[1], cn)
                    except Exception:
                        pass
                r = row(cn)
                exp = c['check'].get('certExpires') or c['check'].get('expires')
                days = None
                if exp:
                    days = (datetime.date.fromisoformat(exp) - datetime.date.today()).days
                r.setdefault('certFiles', []).append({'ref': c['ref'], 'name': c['name'], 'check': c['check']['summary'],
                                                      'expires': exp, 'days': days})
                if not r['certFile'] or c['name'][:-4].lower() == cn.lower():
                    r.update({'certFile': c['ref'], 'certFileName': c['name'], 'certCheck': c['check']['summary']})
        if tak.info()['canPublish']:
            try:
                for c in tak.issued_certs():
                    r = row(c['cn'])
                    if not r['issued'] or c['expires'] > r['issued']:
                        r['issued'] = c['expires'] or '?'
                    r['issuedCount'] = r.get('issuedCount', 0) + 1
            except Exception as e:
                notes.append("TAK Server's issued certificates could not be read: %s" % e)
            try:
                for sess in tak.sessions():
                    r = row(sess['cn'])
                    r.setdefault('live', [])
                    r['live'] = sorted(set(r['live']) | set(sess['groups']), key=str.lower)
                    r['connected'] = r.get('connected', 0) + 1
            except Exception as e:
                notes.append("TAK Server's connected devices could not be read: %s" % e)
        editable = {'authentik': mode == 'authentik', 'file': userfile.available}
        for r in rows.values():
            r['where'] = 'authentik' if r['inAuthentik'] else ('file' if (r['inFile'] or r['certFile'] or r['issued'])
                                                               and editable['file'] else None)
        out = sorted(rows.values(), key=lambda r: (r['name'] or '').lower())
        res = {'mode': mode, 'reason': _access_reason(), 'users': out, 'notes': notes, 'fileEditable': editable['file']}
        try:
            with open(certmaker.ca_paths(tak.files_dir)[0], 'rb') as f:
                ca = x509.load_pem_x509_certificate(f.read())
            cn = ca.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            res['ca'] = {'name': cn[0].value if cn else 'CA', 'expires': ca.not_valid_after_utc.date().isoformat(),
                         'days': (ca.not_valid_after_utc.date() - datetime.date.today()).days}
        except Exception:
            pass
        if request.args.get('debug'):
            res['debug'] = {'issued': getattr(tak, 'issued_debug', None), 'uaf': userfile.path,
                            'uafReadable': userfile.readable, 'uafWritable': userfile.available}
        return jsonify(res)

    def _fingerprint_for(name):
        k = name.lower()
        for e in uaf.entries(userfile):
            if e['name'].lower() == k:
                return e['fingerprint']
        for c in tak.client_certs():
            if (c['check'].get('subject') or '').lower() == k:
                return uaf.cert_info(store.read(c['ref']), tak.cert_password)[1]
        if tak.info()['canPublish']:
            try:
                issued = tak.issued_certs()
            except Exception as e:
                raise access.AccessError("TAK Server's issued certificates could not be read: %s" % e)
            for c in issued:
                if c['cn'].lower() == k and uaf.fingerprint_from_hash(c['hash']):
                    return uaf.fingerprint_from_hash(c['hash'])
        raise access.AccessError('No certificate for %s was found on the TAK Server.' % name)

    @app.post('/api/takusers/access')
    def takusers_access():
        b = body()
        name = _str(b.get('name'), 64)
        if not name:
            return jsonify({'errors': ['Give the user name.']}), 400
        groups, admin = _wanted(b), bool(b.get('admin'))
        mode = _where(name)
        try:
            if mode == 'authentik':
                r = _ak_apply(name, groups, admin)
            elif mode == 'file':
                if access.PROTECTED.match(name):
                    raise access.AccessError('%s is an account TAK Server or infra-TAK uses itself.' % name)
                r = userfile.apply(_fingerprint_for(name), name, groups, admin)
            else:
                raise access.AccessError(_access_reason())
        except (access.AccessError, uaf.UafError) as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('TAK access of %s (%s): +%s -%s admin=%s' % (name, mode, ','.join(r.get('added') or []) or '0',
                                                            ','.join(r.get('removed') or []) or '0', admin))
        live = False
        if tak.info()['canPublish']:
            try:
                live = tak.reauth([name])
            except Exception:
                pass
        return jsonify({'changed': r, 'liveRefreshed': live})

    @app.post('/api/takusers/authentik')
    def takusers_add_authentik():
        if _access_mode() != 'authentik':
            return jsonify({'errors': ['There is no Authentik on this server.']}), 400
        b = body()
        name = _str(b.get('name'), 64)
        if not certmaker.NAME_RE.match(name):
            return jsonify({'errors': ['Not a valid user name: %s' % name]}), 400
        try:
            made = access.create_user(ak, name)
            want = _wanted(b)
            r = _ak_apply(name, want, bool(b.get('admin'))) if want or b.get('admin') else None
        except access.AccessError as e:
            return jsonify({'errors': [str(e)]}), 400
        if made:
            audit('created Authentik user %s (certificate only)' % name)
        moved = False
        if b.get('clearFile') and userfile.available:
            e = uaf.find_entry(userfile, None, name)
            try:
                if e and userfile.remove(e['fingerprint']):
                    moved = True
                    audit("removed %s from TAK Server's user file (groups now from Authentik)" % name)
            except uaf.UafError as ex:
                return jsonify({'errors': ['Added to Authentik, but not taken out of the user file: %s' % ex]}), 400
        if r:
            audit('TAK access of %s (authentik): +%s admin=%s' % (name, ','.join(r['added']) or '0', bool(b.get('admin'))))
        live = False
        if tak.info()['canPublish']:
            try:
                live = tak.reauth([name])
            except Exception:
                pass
        return jsonify({'created': made, 'leftFile': moved, 'liveRefreshed': live})

    @app.get('/api/access/channels')
    def access_channels():
        mode = _access_mode()
        if request.args.get('for') == 'file' and userfile.readable:
            mode = 'file'
        try:
            if mode == 'authentik':
                var = access.variants(ak.tak_groups())
                return jsonify({'mode': mode, 'channels': sorted(var, key=str.lower),
                                'variants': {k: [d for d, g in v.items() if g] for k, v in var.items()}})
            elif mode == 'file':
                try:
                    known = tak.all_groups() if tak.info()['canPublish'] else []
                except Exception:
                    known = []
                names = [n for n in userfile.state('-', '-', known)['channels'] if n not in ('__ANON__', 'ROLE_ADMIN')]
            else:
                names = []
        except Exception as e:
            return jsonify({'errors': [str(e)]}), 400
        return jsonify({'mode': mode, 'channels': names})

    @app.get('/api/access')
    def access_get():
        try:
            return jsonify(_access_state(request.args.get('ref')))
        except (access.AccessError, uaf.UafError) as e:
            return jsonify({'errors': [str(e)]}), 400

    @app.post('/api/access')
    def access_set():
        b = body()
        ref = b.get('ref')
        groups, admin = _wanted(b), bool(b.get('admin'))
        try:
            cn, fp = _cert_identity(ref)
            mode = _where(cn)
            if mode == 'authentik':
                r = _ak_apply(cn, groups, admin)
            elif mode == 'file':
                r = userfile.apply(fp, cn, groups, admin)
            else:
                raise access.AccessError('Editing TAK Server access is not set up on this server.')
        except (access.AccessError, uaf.UafError) as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('TAK access of %s (%s): +%s -%s admin=%s' % (cn, mode, ','.join(r.get('added') or []) or '0',
                                                            ','.join(r.get('removed') or []) or '0', admin))
        live = False
        if tak.info()['canPublish']:
            try:
                live = tak.reauth([cn])
            except Exception:
                live = False
        st = _access_state(ref)
        st.update({'changed': r, 'liveRefreshed': live})
        return jsonify(st)

    # ---------------- bootstrap ----------------

    @app.get('/api/bootstrap')
    def bootstrap():
        return jsonify({
            'version': __version__, 'user': user(), 'prefs': model.ATAK_PREFS, 'quickKeys': QUICK_KEYS,
            'managedKeys': sorted(model.MANAGED_KEYS), 'teams': model.TEAMS, 'roles': model.ROLES,
            'protocols': model.PROTOCOLS, 'takPassword': TAK_PASSWORD,
            'tak': tak.info(), 'settings': store.settings(), 'auth': auth_mode, 'access': _access_mode(),
            'accessReason': _access_reason(), 'certCreate': _cert_create()[0], 'certCreateReason': _cert_create()[1],
            'lifetimes': certmaker.LIFETIMES, 'defaultDays': certmaker.DEFAULT_DAYS})

    @app.get('/api/tak/certs')
    def tak_certs():
        if not tak.available:
            return jsonify({'truststores': [], 'clientCerts': []})
        return jsonify({'truststores': tak.truststores(), 'clientCerts': tak.client_certs()})

    # ---------------- files ----------------

    @app.post('/api/files')
    def upload():
        out = []
        for f in request.files.getlist('files'):
            item = store.put(f.filename, f.stream)
            if item['name'].lower().endswith(('.p12', '.pfx')):
                item['check'] = pkcs12.check(store.read(item['ref']), '', untrusted=True)
            out.append(item)
        return jsonify(out)

    @app.post('/api/check')
    def check():
        b = body()
        ref, pw = _str(b.get('ref'), 300), b.get('password') if isinstance(b.get('password'), str) else ''
        if pw == TAK_PASSWORD:
            pw = tak.cert_password
        if not store.exists(ref):
            return jsonify({'summary': 'File no longer available', 'problem': True, 'password': 'unknown'})
        return jsonify(pkcs12.check(store.read(ref), pw, untrusted=not ref.startswith('tak:')))

    # ---------------- preview / build ----------------

    @app.post('/api/preview')
    def preview():
        cfg = resolve(model.normalize(body().get('config')))
        errors = _validate(cfg)
        p = model.plan(cfg)
        entries = [{'zip': 'MANIFEST/manifest.xml', 'source': '(made by TDCPC Web)'}]
        if p['prefEntry']:
            entries.append({'zip': p['prefEntry'], 'source': '(made by TDCPC Web)'})
        for e, item in p['entries']:
            src = item.get('name', '')
            if item['ref'].startswith('tak:'):
                src += '  (from TAK Server)'
            entries.append({'zip': e, 'source': src, 'size': store.size(item['ref'])})
        warnings = [] if errors else model.cert_warnings(cfg, store)
        pref = p['pref'] or ''
        if tak.cert_password:
            # the package needs the TAK Server certificate password; the preview never shows it
            hidden = model._esc(tak.cert_password)
            pref = re.sub(r'(<entry key="[^"]*[Pp]assword\d*" class="[^"]*">)(.*?)(</entry>)',
                          lambda m: m.group(1) + ('(TAK Server certificate password)' if m.group(2) == hidden
                                                  else m.group(2)) + m.group(3), pref)
        return jsonify({'errors': errors, 'warnings': warnings, 'entries': entries, 'manifest': p['manifest'],
                        'pref': pref})

    def _validate(cfg):
        """model.validate plus: from TAK Server's certificate folder a package may only take trust
        stores and user certificate files, never the CA's key, admin.p12 or TAK Server's own files."""
        errors = model.validate(cfg, store)
        if errors or not tak.available:
            return errors
        allowed = None
        for _, item in model.plan(cfg)['entries']:
            ref = item.get('ref') or ''
            if not ref.startswith('tak:'):
                continue
            if allowed is None:
                allowed = tak.package_files()
            if ref[4:] not in allowed:
                errors.append('%s is a file TAK Server keeps for itself; it cannot go into a package.' % ref[4:])
        return errors

    def _package_certs(cfg):
        """The client certificates a package holds: [{file, ref, cn, serial, expires}], so a revoke or
        renew can tell which packages it affects."""
        out = []
        for sv in cfg['servers']:
            c = sv.get('client') if sv.get('auth') == 'cert' else None
            if not c or not c.get('ref') or not store.exists(c['ref']):
                continue
            try:
                chk = pkcs12.check(store.read(c['ref']), sv.get('clientPassword') or '', untrusted=not c['ref'].startswith('tak:'))
            except Exception:
                continue
            if chk.get('serial'):
                out.append({'file': c.get('name') or '', 'ref': c['ref'], 'cn': chk.get('subject') or '',
                            'serial': chk['serial'], 'expires': chk.get('certExpires') or chk.get('expires')})
        return out

    def _incident_of(certs):
        """The incident of the certificates a package holds, when they were made for one."""
        by_serial = {x.get('serial'): x.get('incident') for x in _issued() if x.get('incident')}
        found = {by_serial[c['serial']] for c in certs if c.get('serial') in by_serial}
        return found.pop() if len(found) == 1 else ''

    def _cert_status(serial, expires):
        revoked = {r['serial']: r for r in revocations.all()}
        r = revoked.get(str(int(serial, 16))) if serial else None
        if r:
            return 'revoked' if r.get('applied') else 'revoking'
        if expires and expires < time.strftime('%Y-%m-%d'):
            return 'expired'
        return ''

    def _build_one(cfg):
        fd, tmp = store.new_package_file()
        try:
            with os.fdopen(fd, 'wb') as out:
                _, p = model.build(cfg, store, out)
        except Exception:
            os.unlink(tmp)
            raise
        return tmp, p

    @app.post('/api/build')
    def build():
        b = body()
        cfg = resolve(model.normalize(b.get('config')))
        errors = _validate(cfg)
        if errors:
            return jsonify({'errors': errors}), 400
        warnings = model.cert_warnings(cfg, store)
        if warnings and not b.get('force'):
            return jsonify({'warnings': warnings}), 409
        try:
            tmp, p = _build_one(cfg)
        except model.PackageError as e:
            return jsonify({'errors': e.args[0]}), 400
        pc = _package_certs(cfg)
        meta = store.add_package(tmp, p['name'], user(), extra={'certs': pc, 'incident': _incident_of(pc)})
        return jsonify(meta)

    @app.post('/api/batch')
    def batch():
        cfg = resolve(model.normalize(body().get('config')))
        rows = cfg['batch']
        if not rows:
            return jsonify({'errors': ['Add at least one person to the batch list.']}), 400
        report, made, used = [], [], set()
        fd, all_tmp = store.new_package_file()
        with os.fdopen(fd, 'wb') as out, zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED, allowZip64=True) as allz:
            for row in rows:
                who = model.batch_name(row)
                c = model.for_batch_row(cfg, row)
                problems = _validate(c)
                notes = [] if problems else model.cert_warnings(c, store)
                # same rule as TDCPC for Windows: skip a person on errors or a wrong password,
                # build the rest and note expiring certificates
                if problems or any('WRONG PASSWORD' in n for n in notes):
                    report.append({'who': who, 'status': 'skipped', 'notes': problems + notes})
                    continue
                base = model.safe_name(who)
                cand, i = base, 2
                while cand.lower() in used:
                    cand, i = '%s_%d' % (base, i), i + 1
                used.add(cand.lower())
                try:
                    tmp, p = _build_one(c)
                except Exception as e:
                    report.append({'who': who, 'status': 'failed', 'notes': [str(e)]})
                    continue
                allz.write(tmp, cand + '.zip')
                pc = _package_certs(c)
                meta = store.add_package(tmp, p['name'], user(), kind='batch', file_name=cand + '.zip',
                                         extra={'certs': pc, 'incident': _incident_of(pc)})
                made.append(meta)
                report.append({'who': who, 'status': 'ok', 'file': cand + '.zip', 'id': meta['id'], 'notes': notes})
        if not made:
            os.unlink(all_tmp)
            return jsonify({'errors': ['No package was built.'], 'report': report}), 400
        base = cfg['packageName'].strip() or (cfg['servers'][0]['description'].strip() if cfg['servers'] else 'Packages')
        combined = store.add_package(all_tmp, base + ' - batch of %d' % len(made), user(), kind='batch-all',
                                     extra={'parts': [m['id'] for m in made]})
        return jsonify({'packages': made, 'combined': combined, 'report': report})

    # ---------------- stored packages ----------------

    @app.get('/api/packages')
    def packages():
        out = store.list_packages(user())
        for m in out:
            for c in m.get('certs') or []:
                c['status'] = _cert_status(c.get('serial'), c.get('expires'))
        return jsonify(out)

    @app.get('/api/certs/usage')
    def cert_usage():
        """The kept packages (every admin's) that hold this certificate file."""
        ref = request.args.get('ref') or ''
        serial = ''
        if ref.startswith('tak:') and store.exists(ref):
            serial = pkcs12.check(store.read(ref), tak.cert_password).get('serial') or ''
        serial = request.args.get('serial') or serial
        hits, others = [], 0
        for m in store.all_packages():
            if serial and any(c.get('serial') == serial for c in m.get('certs') or []):
                if m.get('builtBy') == user():
                    hits.append({'id': m['id'], 'name': m['name'], 'builtBy': m.get('builtBy'), 'builtAt': m.get('builtAt'),
                                 'mine': True})
                else:
                    others += 1   # each admin sees only their own packages: the others are only counted
        return jsonify({'serial': serial, 'packages': hits, 'others': others})

    @app.get('/api/packages/<pid>/download')
    def download(pid):
        meta, path = store.package_meta(pid, user()), store.package_path(pid)
        if not meta or not path:
            abort(404)
        return send_file(path, mimetype='application/zip', as_attachment=True, download_name=meta['fileName'])

    @app.delete('/api/packages/<pid>')
    def delete_package(pid):
        if not store.delete_package(pid, user()):
            return jsonify({'errors': ['Only the person who built a package can delete it.']}), 403
        dl.drop_package(pid)
        return jsonify({'ok': True})

    # ---------------- download links (QR codes) for onboarding ----------------

    dl = links.Links(data_dir)

    def _link_view(r):
        base = request.url_root.rstrip('/')
        url = '%s/dl/%s/%s' % (base, r['code'], urllib.parse.quote(r['fileName'].replace(' ', '_')))
        atak = 'tak://com.atakmap.app/import?url=' + urllib.parse.quote(url, safe='')
        return {'code': r['code'], 'url': url, 'short': '%s/dl/%s' % (base, r['code']), 'atak': atak,
                'maxUses': r['maxUses'], 'uses': r['uses'], 'expiresAt': r['expiresAt'], 'createdAt': r['createdAt'],
                'createdBy': r['createdBy'], 'active': r.get('active', True), 'cancelled': r.get('cancelled'),
                'downloads': r.get('downloads', []), 'qrAtak': _svg(atak), 'qrUrl': _svg(url)}

    @app.get('/api/packages/<pid>/links')
    def package_links(pid):
        if not store.package_meta(pid, user()):
            abort(404)
        return jsonify([_link_view(r) for r in sorted(dl.for_package(pid), key=lambda r: -r['createdAt'])])

    @app.post('/api/packages/<pid>/links')
    def package_link_new(pid):
        meta = store.package_meta(pid, user())
        if not meta or not store.package_path(pid):
            abort(404)
        b = body()
        r = dl.create(pid, meta['fileName'], b.get('uses'), b.get('hours'), user())
        # the package stays on this server at least as long as its link
        store.update_package(pid, keepUntil=max(meta.get('keepUntil') or 0, r['expiresAt']))
        audit('made a download link for %s (%d use(s), until %s)' % (meta['name'], r['maxUses'],
                                                                     time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['expiresAt']))))
        return jsonify(_link_view(dict(r, active=True)))

    @app.post('/api/packages/<pid>/links/<code>/cancel')
    def package_link_cancel(pid, code):
        if not store.package_meta(pid, user()) or not dl.cancel(code, pid):
            abort(404)
        audit('cancelled a download link of package %s' % pid)
        return jsonify({'ok': True})

    # Apps that show a preview of a link (texts, chat, mail) fetch it before the person taps it; that
    # must not use up a 1-use link. Such fetches get a short note instead of the package, uncounted.
    # only fetchers that announce themselves: a person tapping the link in any app's browser still gets it
    PREVIEW_UA = re.compile(r'bot\b|bot/|facebookexternalhit|facebot|slack-imgproxy|whatsapp/|skypeuripreview|'
                            r'microsoft office existence|embedly|iframely|mastodon/|snap url preview|viber|'
                            r'yahoo! slurp|google-pagerenderer|googleother|google-inspectiontool|preview', re.I)

    def _is_preview():
        purpose = ' '.join(request.headers.get(h, '') for h in ('Sec-Purpose', 'Purpose', 'X-Purpose', 'X-Moz')).lower()
        return 'prefetch' in purpose or 'preview' in purpose or bool(PREVIEW_UA.search(request.headers.get('User-Agent', '')))

    @app.route('/dl/<code>', methods=['GET', 'HEAD'])
    @app.route('/dl/<code>/<path:name>', methods=['GET', 'HEAD'])
    def download_link(code, name=None):
        addr = request.remote_addr or '?'
        if _is_preview():
            resp = Response('TAK connection package. Open this link on the device that should get it.', 200,
                            mimetype='text/plain')
            resp.headers['Cache-Control'] = 'no-store'
            return resp
        if dl.blocked(addr):
            return Response('Too many wrong links. Try again later.', 429, mimetype='text/plain')
        r = dl.take(code.lower(), addr, request.headers.get('User-Agent'), count=request.method != 'HEAD')
        path = r and store.package_path(r['pid'])
        if not path:
            return Response('This link has expired or has been used up. Ask for a new one.', 404, mimetype='text/plain')
        if request.method != 'HEAD':
            audit('download link %s... used (%d of %d) from %s' % (code[:4], r['uses'], r['maxUses'], addr), who='(link)')
        resp = send_file(path, mimetype='application/zip', as_attachment=True, download_name=r['fileName'],
                         conditional=False, etag=False, max_age=0)
        resp.headers['Cache-Control'] = 'no-store'
        resp.headers['Referrer-Policy'] = 'no-referrer'
        return resp

    @app.post('/api/packages/<pid>/share')
    def share_package(pid):
        m = store.share_package(pid, user(), body().get('users'))
        if not m:
            return jsonify({'errors': ['Only the person who built a package can share it.']}), 403
        return jsonify({'sharedWith': m['sharedWith']})

    @app.post('/api/packages/<pid>/publish')
    def publish(pid):
        meta, path = store.package_meta(pid, user()), store.package_path(pid)
        if not meta or not path:
            abort(404)
        if not tak.info()['canPublish']:
            return jsonify({'errors': ['Publishing is not set up on this server (admin certificate or password missing).']}), 400
        try:
            r = tak.publish(path, meta['fileName'])
        except Exception as e:
            return jsonify({'errors': [str(e)]}), 502
        store.update_package(pid, published={'hash': r['hash'], 'at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                                             'by': user()})
        return jsonify(r)

    @app.get('/api/users')
    def users():
        """Other admins who have signed in to TDCPC Web (to share with)."""
        names = set(store.known_users())
        if auth_mode == 'local':
            names |= set(admins.names())
        return jsonify(sorted((u for u in names if u != user()), key=str.lower))

    @app.get('/api/tak/published')
    def tak_published():
        try:
            return jsonify(tak.published())
        except Exception as e:
            return jsonify({'errors': [str(e)]}), 502

    @app.delete('/api/tak/published/<sha>')
    def tak_unpublish(sha):
        try:
            tak.unpublish(sha)
        except Exception as e:
            return jsonify({'errors': [str(e)]}), 502
        return jsonify({'ok': True})

    # ---------------- open a package ----------------

    @app.post('/api/open')
    def open_pkg():
        f = request.files.get('file')
        if not f:
            return jsonify({'errors': ['Choose a .zip data package.']}), 400
        try:
            cfg, notes = model.open_package(f.stream, lambda name, fo: store.put(name, fo), f.filename or 'package.zip')
        except model.PackageError as e:
            return jsonify({'errors': e.args[0]}), 400
        return jsonify({'config': cfg, 'notes': notes})

    # ---------------- profiles ----------------

    @app.get('/api/profiles')
    def profiles():
        return jsonify(store.list_profiles(user()))

    @app.get('/api/profiles/<pid>')
    def profile(pid):
        p = store.get_profile(pid, user())
        if not p:
            abort(404)
        p['config'] = model.normalize(p.get('config'))
        return jsonify(p)

    @app.post('/api/profiles')
    def save_profile():
        b = body()
        name = _str(b.get('name'), 100)
        if not name:
            return jsonify({'errors': ['Enter a name for the profile.']}), 400
        cfg = model.normalize(b.get('config'))
        return jsonify(store.save_profile(name, cfg, user()))

    @app.post('/api/profiles/<pid>/share')
    def share_profile(pid):
        p = store.share_profile(pid, user(), body().get('users'))
        if not p:
            return jsonify({'errors': ['Only the person who saved a profile can share it.']}), 403
        return jsonify({'sharedWith': p['sharedWith']})

    @app.delete('/api/profiles/<pid>')
    def delete_profile(pid):
        if not store.delete_profile(pid, user()):
            return jsonify({'errors': ['Only the person who saved a profile can delete it.']}), 403
        return jsonify({'ok': True})

    # ---------------- QR codes ----------------

    @app.post('/api/qr')
    def qr():
        b = body()
        cfg = model.normalize({'servers': [b.get('server') if isinstance(b.get('server'), dict) else {}]})
        s = cfg['servers'][0]
        out = {}
        if not s['host'].strip():
            return jsonify({'errors': ['This server has no address yet.']}), 400
        itak = model.qr_itak(s)
        out['itak'] = {'text': itak, 'svg': _svg(itak)}
        u, pw = (b.get('user') or '').strip(), b.get('password') or ''
        if u and pw:
            atak = model.qr_atak(s, u, pw)
            out['atak'] = {'text': 'tak://com.atakmap.app/enroll?host=%s&username=%s&token=********' % (s['host'].strip(), u),
                           'svg': _svg(atak)}
        return jsonify(out)

    def _svg(data):
        buf = io.BytesIO()
        segno.make(data, error='m', micro=False).save(buf, kind='svg', scale=6, border=4, dark='#000', light='#fff',
                                                      xmldecl=False, svgns=True)
        return buf.getvalue().decode()

    @app.post('/api/qr.png')
    def qr_png():
        b = body()
        cfg = model.normalize({'servers': [b.get('server') if isinstance(b.get('server'), dict) else {}]})
        s = cfg['servers'][0]
        data = model.qr_itak(s) if b.get('kind') != 'atak' else model.qr_atak(s, b.get('user') or '', b.get('password') or '')
        buf = io.BytesIO()
        segno.make(data, error='m', micro=False).save(buf, kind='png', scale=10, border=4)
        return Response(buf.getvalue(), mimetype='image/png')

    # ---------------- batch helpers ----------------

    XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'

    @app.get('/api/templates/<kind>.xlsx')
    def list_template(kind):
        if kind not in sheets.KINDS:
            abort(404)
        presets = [p['name'] for p in _jload(presets_path)] if kind == 'roster' else ()
        return Response(sheets.template(kind, presets), mimetype=XLSX, headers={
            'Content-Disposition': 'attachment; filename="%s"' % sheets.KINDS[kind]['file']})

    def _list_upload(reader):
        f = request.files.get('file')
        if not f:
            return jsonify({'errors': ['Choose the filled-in Excel (.xlsx) or CSV file.']}), 400
        try:
            return jsonify(reader(sheets.read_rows(f.stream)))
        except sheets.SheetError as e:
            return jsonify({'errors': [str(e)]}), 400

    @app.post('/api/batch/csv')
    def batch_csv():
        return _list_upload(model.read_csv)

    @app.post('/api/batch/devices/csv')
    def device_csv():
        return _list_upload(model.read_device_csv)

    @app.post('/api/batch/devices')
    def device_certs():
        """Makes the certificate file of every row (or uses the one that is there) and returns batch rows."""
        ok, why = _cert_create()
        if not ok:
            return jsonify({'errors': ['Making certificates is not available: ' + why]}), 400
        bb = body()
        rows = bb.get('rows') or []
        bdays, bincident = bb.get('days'), bb.get('incident') or ''
        if not isinstance(rows, list) or not rows or len(rows) > 500:
            return jsonify({'errors': ['The list is empty (or longer than 500 rows).']}), 400
        mode = _access_mode()
        out, report = [], []
        for r in rows:
            if not isinstance(r, dict):
                continue
            name, device = str(r.get('user') or '').strip(), str(r.get('device') or '').strip()
            label = name + ('-' + device if device else '')
            if not name:
                report.append({'who': label or '(empty)', 'status': 'skipped', 'notes': ['No user name.']})
                continue
            try:
                # checked before an existing file is used, so a row can never pick up admin.p12,
                # takserver.p12 or another file TAK Server or infra-TAK uses itself
                fn = certmaker.check_name(name, device) + '.p12'
                if access.PROTECTED.match(name) or fn.lower() == tak.admin_cert.lower():
                    raise certmaker.CertError('%s is an account TAK Server, infra-TAK or Authentik uses itself.' % name)
            except certmaker.CertError as e:
                report.append({'who': label, 'status': 'skipped', 'notes': [str(e)]})
                continue
            note = ''
            if os.path.exists(os.path.join(tak.files_dir, fn)):
                note = 'already there, used as it is'
            else:
                try:
                    days = certmaker.lifetime(r.get('days') or bdays)
                    fn = certmaker.make(tak.files_dir, name, tak.cert_password, days=days, device=device)
                except certmaker.CertError as e:
                    report.append({'who': label, 'status': 'skipped', 'notes': [str(e)]})
                    continue
                note = 'made (%d days)' % days
                audit('created certificate %s (CN %s, %d days, from a device list)' % (fn, name, days))
                _register_cert(fn, name, days, r.get('incident') or bincident)
                try:   # groups: the user's own (Authentik by name; or copied in the user file)
                    in_ak = mode == 'authentik' and ak.user(name)
                    e = None if in_ak or not userfile.available else uaf.find_entry(userfile, None, name)
                    if e:
                        _, fp = uaf.cert_info(store.read('tak:' + fn), tak.cert_password)
                        userfile.apply(fp, fn[:-4], e['dirs'], e['admin'])
                    elif not in_ak:
                        note += '; %s has no groups on this TAK Server yet' % name
                except Exception as ex:
                    note += '; groups not copied: %s' % ex
            out.append({'cert': {'ref': 'tak:' + fn, 'name': fn}, 'callsign': str(r.get('callsign') or '').strip(),
                        'team': str(r.get('team') or '').strip(), 'role': str(r.get('role') or '').strip(),
                        'password': TAK_PASSWORD})
            report.append({'who': label, 'status': 'ok', 'file': fn, 'notes': [note]})
        return jsonify({'rows': out, 'report': report})

    # ---------------- quick onboarding: certificate + package + download link in one go ----------------

    def _tak_only_config():
        """A package for this TAK Server alone, like "Add this TAK Server" on the Servers tab."""
        info = tak.info()
        ts = (tak.truststores() or [None])[0]
        return model.normalize({'servers': [{
            'description': info.get('name') or 'TAK Server', 'host': info.get('host') or '',
            'port': (info.get('ports') or {}).get('ssl') or 8089, 'protocol': 'ssl', 'auth': 'cert',
            'ca': {'ref': ts['ref'], 'name': ts['name']} if ts else None, 'caPassword': tak.cert_password,
            'clientPassword': tak.cert_password}]})

    class OnboardError(Exception):
        pass

    def _onboard_one(b, new_only=False, who=None):
        """Certificate + package + download link for one person. new_only (kiosk): never a user
        TAK Server already knows; the name gets a number instead. who: the admin it is done for
        (a kiosk has no signed-in user). Raises OnboardError([...])."""
        who = who or user()
        ok, why = _cert_create()
        if not ok:
            raise OnboardError(['Making certificates is not available here: ' + why])
        name, device = str(b.get('user') or '').strip(), str(b.get('device') or '').strip()
        incident = re.sub(r'\s+', ' ', _one_line(b.get('incident') or '')).strip()[:80]
        days = certmaker.lifetime(b.get('days'))
        if not name:
            raise OnboardError(['Give the user name.'])
        mode = _access_mode()
        if access.PROTECTED.match(name):
            raise OnboardError(['%s is an account infra-TAK or Authentik manages.' % name])
        if b.get('base') == 'tabs':
            cfg = resolve(model.normalize(b.get('config')))
            if not any(model.uses_tls(sv) and sv['auth'] == 'cert' for sv in cfg['servers']):
                raise OnboardError(['The Servers tab has no server that signs in with a client certificate.'])
        else:
            cfg = _tak_only_config()
            if not cfg['servers'][0]['host'] or not cfg['servers'][0]['ca']:
                raise OnboardError(['This TAK Server\'s address or trust store was not found; use the Servers tab instead.'])
        notes = []
        # the user: known (keeps its groups) or new (gets the groups picked here)
        def is_known(n):
            return bool((mode == 'authentik' and ak.user(n)) or (userfile.readable and uaf.find_entry(userfile, None, n))
                        or os.path.exists(os.path.join(tak.files_dir, n + '.p12')))
        try:
            known = is_known(name)
            if new_only and known:
                # a walk-up must never get a certificate for somebody else's account
                base = name[:58]
                for i in range(2, 1000):
                    if not is_known('%s-%d' % (base, i)):
                        name = '%s-%d' % (base, i)
                        break
                else:
                    raise OnboardError(['No free user name for %s.' % base])
                known = False
            known = known and ((mode == 'authentik' and ak.user(name)) or (userfile.readable and uaf.find_entry(userfile, None, name)))
        except OnboardError:
            raise
        except Exception as e:
            raise OnboardError([str(e)])
        try:
            fn = certmaker.make(tak.files_dir, name, tak.cert_password, days=days, device=device)
        except certmaker.CertError as e:
            raise OnboardError([str(e)])
        audit('created certificate %s (CN %s, %d days, onboarding)' % (fn, name, days), who)
        _register_cert(fn, name, days, incident, who)
        ref = 'tak:' + fn
        dirs = b.get('dirs') if isinstance(b.get('dirs'), dict) else {}
        admin = bool(b.get('admin'))
        try:
            if known:
                if mode == 'file' or (mode == 'authentik' and not ak.user(name)):
                    e = uaf.find_entry(userfile, None, name)
                    if e and userfile.available:
                        _, fp = uaf.cert_info(store.read(ref), tak.cert_password)
                        userfile.apply(fp, fn[:-4], e['dirs'], e['admin'])
                notes.append('%s keeps the groups it has.' % name)
            elif mode == 'authentik':
                if access.create_user(ak, name):
                    audit('created Authentik user %s (certificate only)' % name, who)
                if dirs or admin:
                    r = _ak_apply(name, dirs, admin, who)
                    audit('TAK access of %s (authentik): +%s admin=%s' % (name, ','.join(r['added']) or '0', admin), who)
                notes.append('New user %s made in Authentik (certificate only)%s.' % (name, '' if dirs else ', with no groups yet'))
            elif mode == 'file':
                _, fp = uaf.cert_info(store.read(ref), tak.cert_password)
                userfile.apply(fp, fn[:-4], dirs, admin)
                notes.append('%s was added to TAK Server\'s user file%s.' % (fn[:-4], '' if dirs else ' with no groups yet'))
        except (access.AccessError, uaf.UafError) as e:
            notes.append('The certificate was made, but the groups were not set: %s' % e)
        row = {'cert': {'ref': ref, 'name': fn}, 'callsign': str(b.get('callsign') or '').strip(),
               'team': str(b.get('team') or '').strip(), 'role': str(b.get('role') or '').strip(), 'password': tak.cert_password}
        c = model.for_batch_row(cfg, row)
        c['packageName'] = row['callsign'] or fn[:-4]
        if b.get('base') == 'tabs' and cfg['packageName'].strip():
            c['packageName'] = cfg['packageName'].strip() + ' - ' + c['packageName']
        problems = _validate(c)
        if problems:
            raise OnboardError(['The certificate %s was made, but the package was not built:' % fn] + problems)
        try:
            tmp, p = _build_one(c)
        except model.PackageError as e:
            raise OnboardError(['The certificate %s was made, but the package was not built:' % fn] + e.args[0])
        meta = store.add_package(tmp, p['name'], who, kind='onboard',
                                 extra={'certs': _package_certs(c), 'incident': incident,
                                        'callsign': row['callsign'], 'team': row['team'], 'role': row['role']})
        audit('built package %s (onboarding%s)' % (meta['name'], ', ' + incident if incident else ''), who)
        lk = b.get('link') or {}
        r = dl.create(meta['id'], meta['fileName'], lk.get('uses') or 1, lk.get('hours') or 24, who)
        store.update_package(meta['id'], keepUntil=r['expiresAt'])
        audit('made a download link for %s (%d use(s))' % (meta['name'], r['maxUses']), who)
        return {'package': meta, 'link': _link_view(dict(r, active=True)), 'cert': fn, 'notes': notes, 'user': name}

    @app.post('/api/onboard')
    def onboard():
        try:
            return jsonify(_onboard_one(body()))
        except OnboardError as e:
            return jsonify({'errors': e.args[0] if isinstance(e.args[0], list) else [str(e.args[0])]}), 400


    # ---------------- TAK Server status strip ----------------

    status_cache = {'at': 0, 'data': None}

    @app.get('/api/tak/status')
    def tak_status():
        if status_cache['data'] and time.time() - status_cache['at'] < 20:
            return jsonify(status_cache['data'])
        info = tak.info() if tak.available else {}
        d = {'available': tak.available, 'up': None, 'version': '', 'connected': None, 'ca': None,
             'pending': len(revocations.pending())}
        if tak.available:
            if info.get('canPublish'):
                try:
                    st, resp = tak._call('GET', '/Marti/api/version', timeout=8)
                    d['up'] = st < 500
                    d['version'] = resp.decode('utf-8', 'replace').strip()[:60] if st < 300 else ''
                except Exception:
                    d['up'] = False
                if d['up']:
                    try:
                        d['connected'] = len(tak.sessions())
                    except Exception:
                        pass
            else:
                import socket
                try:
                    with socket.create_connection((tak.api_host, (info.get('ports') or {}).get('ssl') or 8089), timeout=4):
                        d['up'] = True
                except OSError:
                    d['up'] = False
            try:
                with open(certmaker.ca_paths(tak.files_dir)[0], 'rb') as f:
                    ca = x509.load_pem_x509_certificate(f.read())
                d['ca'] = {'name': tak.ca_name(), 'expires': ca.not_valid_after_utc.date().isoformat(),
                           'days': (ca.not_valid_after_utc.date() - datetime.date.today()).days}
            except Exception:
                pass
        status_cache.update(at=time.time(), data=d)
        return jsonify(d)

    # ---------------- incidents ----------------

    def _incidents():
        """The incidents of the signed-in admin: the certificates they (or their kiosks) issued and the
        packages they built. Each admin sees and closes only their own."""
        me = user()
        present = {c['name'] for c in tak.client_certs()} if tak.available else set()
        revoked = {r['serial']: r for r in revocations.all()}
        out = {}

        def inc(name):
            k = name.lower()
            if k not in out:
                out[k] = {'name': name, 'certs': [], 'packages': [], 'links': 0, 'activeLinks': 0}
            return out[k]
        for x in _issued():
            if not x.get('incident') or x.get('by') != me:
                continue
            rv = revoked.get(str(int(x['serial'], 16))) if x.get('serial') else None
            state = ('revoked' if rv.get('applied') else 'revoked, waiting for a restart') if rv else \
                    ('on the server' if x['file'] in present else 'not on the server (renewed or removed)')
            if x.get('expires') and x['expires'] < time.strftime('%Y-%m-%d') and not rv:
                state = 'expired'
            inc(x['incident'])['certs'].append(dict(x, state=state, present=x['file'] in present and not rv))
        for m in store.all_packages():
            if m.get('incident') and m.get('builtBy') == me:
                ls = dl.for_package(m['id'])
                i = inc(m['incident'])
                i['packages'].append({'id': m['id'], 'name': m['name'], 'builtBy': m.get('builtBy'), 'builtAt': m.get('builtAt'),
                                      'links': len(ls), 'activeLinks': sum(1 for x in ls if x['active'])})
                i['links'] += len(ls)
                i['activeLinks'] += sum(1 for x in ls if x['active'])
        return sorted(out.values(), key=lambda i: -max([c.get('at', 0) for c in i['certs']] + [0]))

    @app.get('/api/incidents')
    def incidents_get():
        out = _incidents()
        if request.args.get('checkin') and tak.info().get('canPublish'):
            # who is on: connected now (by certificate name), or last seen (by user name / callsign)
            try:
                live = {}
                for x in tak.sessions():
                    live[x['cn'].lower()] = live.get(x['cn'].lower(), 0) + 1
            except Exception:
                live = None
            try:
                seen = tak.endpoints()
            except Exception:
                seen = []
            by_user, by_cs = {}, {}
            for e in seen:
                for key, d in ((e['username'].lower(), by_user), (e['callsign'].lower(), by_cs)):
                    if key and (key not in d or e['last'] > d[key]['last']):
                        d[key] = e
            for i in out:
                css = {}
                for p in store.all_packages():
                    if p.get('incident') == i['name'] and p.get('builtBy') == user():
                        for c in p.get('certs') or []:
                            css[c.get('file')] = (p.get('callsign') or '').lower()
                n_on = 0
                for c in i['certs']:
                    cn = (c.get('cn') or '').lower()
                    e = by_user.get(cn) or by_cs.get(css.get(c['file']) or '\0')
                    c['connected'] = (live or {}).get(cn, 0) if live is not None else None
                    c['lastSeen'] = e['last'] if e else ''
                    c['callsign'] = (e or {}).get('callsign') or ''
                    n_on += 1 if c['connected'] else 0
                i['connectedNow'] = n_on
            for i in out:
                i['checkin'] = True
        return jsonify(out)

    @app.post('/api/certs/test')
    def cert_test():
        ref = body().get('ref') or ''
        if not (isinstance(ref, str) and ref.startswith('tak:') and store.exists(ref)):
            return jsonify({'errors': ['Pick a certificate file on the TAK Server.']}), 400
        if not tak.available:
            return jsonify({'errors': ['TAK Server was not found.']}), 400
        ok, groups, msg = tak.test_cert(store.read(ref), tak.cert_password)
        audit('tested certificate %s: %s' % (ref[4:], 'accepted, %d group(s)' % len(groups) if ok else msg))
        return jsonify({'ok': ok, 'groups': groups, 'message': msg})

    @app.post('/api/incidents/close')
    def incident_close():
        b = body()
        name = str(b.get('name') or '').strip().lower()
        i = next((x for x in _incidents() if x['name'].lower() == name), None)
        if not i:
            return jsonify({'errors': ['No incident by that name.']}), 404
        done = {'linksCancelled': 0, 'revoked': [], 'packagesDeleted': 0, 'problems': []}
        if b.get('cancelLinks') or b.get('deletePackages'):
            for p in i['packages']:
                for r in dl.for_package(p['id']):
                    if r['active'] and dl.cancel(r['code'], p['id']):
                        done['linksCancelled'] += 1
        if b.get('revoke'):
            for c in i['certs']:
                if c['present']:
                    try:
                        _revoke('tak:' + c['file'])
                        done['revoked'].append(c['file'])
                    except revoke.RevokeError as e:
                        done['problems'].append('%s: %s' % (c['file'], e))
        if b.get('deletePackages'):
            for p in i['packages']:
                if store.delete_package(p['id'], user()):
                    dl.drop_package(p['id'])
                    done['packagesDeleted'] += 1
        audit('closed incident %s: %d link(s) cancelled, %d certificate(s) revoked, %d package(s) deleted'
              % (i['name'], done['linksCancelled'], len(done['revoked']), done['packagesDeleted']))
        return jsonify(done)

    # ---------------- onboarding presets, roster, kiosk ----------------

    presets_path = os.path.join(data_dir, 'presets.json')
    kiosks_path = os.path.join(data_dir, 'kiosks.json')
    json_lock = threading.Lock()

    def _jload(path):
        try:
            with open(path) as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def _jsave(path, rows):
        tmp = path + '.new'
        with open(tmp, 'w') as f:
            json.dump(rows, f, indent=1)
        os.replace(tmp, path)

    PRESET_KEYS = ('name', 'dirs', 'team', 'role', 'days', 'incident', 'uses', 'hours', 'base')

    def _clean_preset(b):
        p = {k: b.get(k) for k in PRESET_KEYS}
        p['name'] = re.sub(r'\s+', ' ', _one_line(p['name'] or '')).strip()[:60]
        p['dirs'] = {str(k): v for k, v in (p['dirs'] or {}).items() if v in ('both', 'in', 'out')} if isinstance(p['dirs'], dict) else {}
        p['days'] = certmaker.lifetime(p['days'] or 30)
        p['uses'] = _int(p['uses'], 1, 1, links.MAX_USES)
        p['hours'] = _int(p['hours'], 24, 1, 10 ** 6)
        if p['hours'] not in links.HOURS:
            p['hours'] = 24
        p['base'] = 'tabs' if p['base'] == 'tabs' else 'tak'
        for k in ('team', 'role', 'incident'):
            p[k] = re.sub(r'\s+', ' ', _one_line(p[k] or '')).strip()[:80]
        return p

    @app.get('/api/presets')
    def presets_get():
        return jsonify(_jload(presets_path))

    @app.post('/api/presets')
    def presets_save():
        b = body()
        p = _clean_preset(b)
        if not p['name']:
            return jsonify({'errors': ['Give the preset a name.']}), 400
        if any(access.is_admin_channel(g) for g in p['dirs']):
            return jsonify({'errors': ['A preset cannot make people TAK Server admins (ROLE_ADMIN is not a channel).']}), 400
        with json_lock:
            rows = [x for x in _jload(presets_path) if x['name'].lower() != p['name'].lower()]
            p.update({'id': secrets.token_hex(6), 'by': user(), 'at': time.time()})
            rows.append(p)
            _jsave(presets_path, sorted(rows, key=lambda x: x['name'].lower()))
        audit('saved onboarding preset %s' % p['name'])
        return jsonify(p)

    @app.delete('/api/presets/<pid>')
    def presets_delete(pid):
        with json_lock:
            rows = _jload(presets_path)
            keep = [x for x in rows if x.get('id') != pid]
            _jsave(presets_path, keep)
        audit('deleted an onboarding preset')
        return jsonify({'ok': len(keep) != len(rows)})

    def _preset(ref):
        ref = str(ref or '').strip().lower()
        return next((x for x in _jload(presets_path) if x.get('id') == ref or x['name'].lower() == ref), None) if ref else None

    def _slug(name):
        s = re.sub(r'[^a-z0-9._-]+', '.', (name or '').strip().lower()).strip('.-_')
        return re.sub(r'\.{2,}', '.', s)[:40]

    def _from_preset(p, row):
        """An onboarding request from a preset plus one person's row (the row wins where it has a value)."""
        b = {'dirs': p.get('dirs') or {}, 'team': p.get('team'), 'role': p.get('role'), 'days': p.get('days'),
             'incident': p.get('incident'), 'base': p.get('base') or 'tak',
             'link': {'uses': p.get('uses') or 1, 'hours': p.get('hours') or 24}} if p else {'link': {}}
        for k in ('user', 'device', 'callsign', 'team', 'role', 'incident'):
            if str(row.get(k) or '').strip():
                b[k] = str(row[k]).strip()
        if str(row.get('days') or '').strip():
            b['days'] = row['days']
        if not b.get('user'):
            b['user'] = _slug(row.get('name') or row.get('callsign') or '')
        return b

    @app.post('/api/roster/csv')
    def roster_csv():
        return _list_upload(model.read_roster_csv)

    @app.post('/api/roster')
    def roster_run():
        b = body()
        rows = b.get('rows') or []
        if not isinstance(rows, list) or not rows or len(rows) > 300:
            return jsonify({'errors': ['The roster is empty (or longer than 300 rows).']}), 400
        default = _preset(b.get('preset'))
        out = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            p = _preset(row.get('preset')) or default
            if row.get('preset') and not _preset(row.get('preset')):
                out.append({'who': row.get('name') or row.get('user') or '?', 'ok': False, 'errors': ['No preset named %s.' % row['preset']]})
                continue
            req = _from_preset(p, row)
            if b.get('config') and req.get('base') == 'tabs':
                req['config'] = b['config']
            try:
                r = _onboard_one(req, new_only=not bool(row.get('user')))
                out.append({'who': row.get('name') or req['user'], 'ok': True, 'result': r})
            except OnboardError as e:
                out.append({'who': row.get('name') or req.get('user') or '?', 'ok': False,
                            'errors': e.args[0] if isinstance(e.args[0], list) else [str(e.args[0])]})
        audit('ran a roster of %d row(s): %d onboarded' % (len(rows), sum(1 for x in out if x['ok'])))
        return jsonify(out)

    # kiosk: a tablet on the check-in table where responders type their own name. It opens on its
    # own secret link (/kiosk#<id>) with no admin signed in, so the tablet can do nothing but check
    # people in with the kiosk's preset; the server counts the people and stops it at its limit or time.
    KIOSK_ID_LEN = 32
    KIOSK_MAX, KIOSK_HOURS = 200, 24   # the most people and hours one kiosk may be started for
    KIOSK_ASSETS = {'kiosk.js', 'kiosk.css', 'app.css', 'theme.js', 'patch-160.png', 'favicon.png',
                    'dejavu-sans-mono-bold.ttf'}

    def _kiosk(kid):
        if not isinstance(kid, str) or len(kid) != KIOSK_ID_LEN:
            return None
        return next((k for k in _jload(kiosks_path) if secrets.compare_digest(str(k.get('id')), kid)), None)

    def _kiosk_live(k):
        return bool(k and not k.get('stopped') and k['used'] < k['max'] and k['until'] > time.time()
                    and _preset(k['preset']))

    def _kiosk_near(k):
        """Four fifths of its places are used: the admin who started it is told on the Onboard tab."""
        return k['used'] * 5 >= k['max'] * 4

    def _kiosk_count(kid, step, stop=False):
        with json_lock:
            rows = _jload(kiosks_path)
            for x in rows:
                if x['id'] == kid:
                    x['used'] = max(0, x['used'] + step)
                    if stop:
                        x['stopped'] = True
            _jsave(kiosks_path, rows)

    def _kiosk_view(k):
        v = dict(k, live=_kiosk_live(k), near=_kiosk_near(k))
        if v['live']:
            v['url'] = request.url_root.rstrip('/') + '/kiosk#' + k['id']
            v['qr'] = _svg(v['url'])
        return v

    @app.get('/api/kiosks')
    def kiosks_get():
        return jsonify([_kiosk_view(k) for k in _jload(kiosks_path) if k.get('by') == user()][-50:])

    @app.post('/api/kiosks')
    def kiosk_new():
        b = body()
        p = _preset(b.get('preset'))
        if not p:
            return jsonify({'errors': ['Pick a preset for the kiosk (it decides groups, team, lifetime and the incident).']}), 400
        k = {'id': secrets.token_urlsafe(24), 'preset': p['id'], 'presetName': p['name'],
             'max': _int(b.get('max'), 20, 1, KIOSK_MAX), 'used': 0,
             'until': time.time() + 3600 * _int(b.get('hours'), 8, 1, KIOSK_HOURS), 'by': user(), 'at': time.time(), 'stopped': False}
        with json_lock:
            rows = _jload(kiosks_path)
            rows.append(k)
            _jsave(kiosks_path, rows[-200:])
        audit('started a kiosk (preset %s, up to %d people)' % (p['name'], k['max']))
        return jsonify(_kiosk_view(k))

    @app.post('/api/kiosks/<kid>/stop')
    def kiosk_stop(kid):
        with json_lock:
            rows = _jload(kiosks_path)
            mine = [k for k in rows if k['id'] == kid and k.get('by') == user()]
            for k in mine:
                k['stopped'] = True
            _jsave(kiosks_path, rows)
        if not mine:
            return jsonify({'errors': ['Only the admin who started a kiosk can stop it.']}), 403
        audit('stopped a kiosk')
        return jsonify({'ok': True})

    @app.get('/kiosk')
    def kiosk_page():
        return send_from_directory(os.path.join(HERE, 'static'), 'kiosk.html', max_age=0)

    @app.get('/kiosk/a/<name>')
    def kiosk_asset(name):
        if name not in KIOSK_ASSETS:
            abort(404)
        return send_from_directory(os.path.join(HERE, 'static'), name, max_age=300)

    def _kiosk_for_request():
        """The kiosk the request's secret opens, or an error response. Wrong secrets count against
        the address like wrong download codes."""
        addr = request.remote_addr or '?'
        if dl.blocked(addr, 'kiosk'):
            return None, (jsonify({'errors': ['Too many wrong kiosk links. Try again later.']}), 429)
        k = _kiosk(body().get('kiosk'))
        if not k:
            dl.wrong(addr, 'kiosk')
            return None, (jsonify({'errors': ['This kiosk link is not valid. Ask the TAK staff for a new one.']}), 404)
        return k, None

    @app.post('/kiosk/api/info')
    def kiosk_info():
        k, err = _kiosk_for_request()
        if err:
            return err
        return jsonify({'live': _kiosk_live(k), 'left': max(0, k['max'] - k['used']), 'until': k['until'],
                        'presetName': k['presetName']})

    @app.post('/kiosk/api/onboard')
    def kiosk_onboard():
        b = body()
        k, err = _kiosk_for_request()
        if err:
            return err
        kid = k['id']
        with json_lock:
            rows = _jload(kiosks_path)
            k = next((x for x in rows if x['id'] == kid), None)
            if not _kiosk_live(k):
                return jsonify({'errors': ['Check-in here has stopped (used up, timed out or stopped by the TAK staff).']}), 400
            was_near = _kiosk_near(k)
            k['used'] += 1   # counted before the work, so two tablets cannot go over the limit
            now_near, used, most = _kiosk_near(k), k['used'], k['max']
            _jsave(kiosks_path, rows)
        p = _preset(k['preset'])
        if not p:   # the preset was deleted while the kiosk ran: stop rather than issue a default certificate
            _kiosk_count(kid, -1, stop=True)
            audit('stopped a kiosk: its preset was deleted', k.get('by'))
            return jsonify({'errors': ['Check-in here has stopped. Ask the TAK staff for help.']}), 400
        name = str(b.get('name') or '').strip()[:60]
        callsign = re.sub(r'[^A-Za-z0-9 ._-]', '', str(b.get('callsign') or '')).strip()[:30]
        if not _slug(name) or not callsign:
            _kiosk_count(kid, -1)
            return jsonify({'errors': ['Type your name and your callsign.']}), 400
        req = _from_preset(p, {'name': name, 'callsign': callsign})
        req['base'] = 'tak'   # a kiosk has no Servers tab: always a package for this TAK Server
        try:
            r = _onboard_one(req, new_only=True, who=k.get('by'))
        except Exception as e:
            _kiosk_count(kid, -1)   # nothing was handed out: give the place back
            # the details (server names, accounts, file names) are for the staff, not the walk-up
            why = e.args[0] if isinstance(e, OnboardError) and e.args else repr(e)
            audit('kiosk check-in failed for %s: %s' % (name, ' '.join(why) if isinstance(why, list) else why), k.get('by'))
            if not isinstance(e, OnboardError):
                app.logger.exception('kiosk check-in')
            return jsonify({'errors': ['Your connection could not be made here. Ask the TAK staff for help.']}), 400
        audit('kiosk onboarded %s (%s)' % (r['user'], callsign), k.get('by'))
        if now_near and not was_near:
            audit('kiosk near its limit: %d of %d people (preset %s)' % (used, most, k['presetName']), k.get('by'))
        lk = r['link']   # only what the screen shows: the two QR codes and the short address
        return jsonify({'link': {'qrAtak': lk['qrAtak'], 'qrUrl': lk['qrUrl'], 'short': lk['short']}, 'callsign': callsign})

    # ---------------- activity log ----------------

    def _audit_lines(limit):
        path = os.path.join(data_dir, 'audit.log')
        try:
            with open(path, 'rb') as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 4 * 1024 * 1024))   # the newest 4 MiB is plenty to show
                lines = f.read().decode('utf-8', 'replace').splitlines()
        except OSError:
            return []
        out = []
        for line in reversed(lines[-limit:]):
            parts = line.split(' ', 2)
            if len(parts) == 3:
                out.append({'at': parts[0], 'who': parts[1], 'what': parts[2]})
        return out

    @app.get('/api/audit')
    def audit_get():
        try:
            limit = max(1, min(20000, int(request.args.get('limit') or 2000)))
        except ValueError:
            limit = 2000
        return jsonify(_audit_lines(limit))

    @app.get('/api/audit.txt')
    def audit_txt():
        path = os.path.join(data_dir, 'audit.log')
        if not os.path.exists(path):
            return Response('', mimetype='text/plain')
        return send_file(path, mimetype='text/plain', as_attachment=True,
                         download_name='tdcpc-web-activity-%s.log' % time.strftime('%Y%m%d'), max_age=0)

    # ---------------- backup and restore ----------------

    @app.post('/api/backup')
    def make_backup():
        b = body()
        try:
            path = backup.make(data_dir, b.get('password') or '', bool(b.get('packages')), __version__)
        except backup.BackupError as e:
            return jsonify({'errors': [str(e)]}), 400
        audit('downloaded a backup%s' % (' with packages' if b.get('packages') else ''))
        name = 'tdcpc-web-backup-%s.tdcpc-backup' % time.strftime('%Y%m%d-%H%M')
        f = open(path, 'rb')
        os.unlink(path)   # the open file stays readable; nothing is left on disk
        return send_file(f, mimetype='application/octet-stream', as_attachment=True, download_name=name, max_age=0)

    @app.post('/api/restore')
    def do_restore():
        f = request.files.get('file')
        pw = request.form.get('password') or ''
        if not f:
            return jsonify({'errors': ['Choose a backup file.']}), 400
        fd, tmp = tempfile.mkstemp(dir=os.path.join(data_dir, 'tmp'), suffix='.tdcpc-backup')
        try:
            with os.fdopen(fd, 'wb') as out:
                shutil.copyfileobj(f.stream, out, 1024 * 1024)
            info = backup.restore(data_dir, tmp, pw)
        except backup.BackupError as e:
            return jsonify({'errors': [str(e)]}), 400
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        audit('restored a backup made %s (what was here is in %s)' % (info.get('made'), info.get('keptIn')))
        return jsonify(info)

    # ---------------- settings ----------------

    @app.get('/api/settings')
    def get_settings():
        return jsonify(store.settings())

    @app.post('/api/settings')
    def set_settings():
        s = store.save_settings(body())
        store.cleanup()
        return jsonify(s)

    return app


app = None


def main():
    create_app().run(host='127.0.0.1', port=int(os.environ.get('TDCPC_PORT', '8096')))
