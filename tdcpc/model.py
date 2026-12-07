# SPDX-License-Identifier: AGPL-3.0-or-later
"""Package building, ported from TDCPC for Windows 2.0.0 (Model.cs).

A package config is plain JSON (what the web page sends). Files are not paths but
references {"ref": ..., "name": ...}; a FileSource turns a ref into bytes.

Layout (same as TAK Server's own connection packages):
    MANIFEST/manifest.xml
    certs/<SafeName>.pref
    certs/<file>.p12
    <files>
"""
import copy
import io
import json
import os
import re
import shutil
import uuid
import xml.etree.ElementTree as ET
import zipfile

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, 'atak_prefs.json'), encoding='utf-8') as _f:
    ATAK_PREFS = json.load(_f)
PREFS_BY_KEY = {}
for _p in ATAK_PREFS:
    PREFS_BY_KEY.setdefault(_p['key'], _p)

TEAMS = ['White', 'Yellow', 'Orange', 'Magenta', 'Red', 'Maroon', 'Purple', 'Dark Blue',
         'Blue', 'Cyan', 'Teal', 'Green', 'Dark Green', 'Brown']
ROLES = ['Team Member', 'Team Lead', 'HQ', 'Sniper', 'Medic', 'Forward Observer', 'RTO', 'K9']
PROTOCOLS = {'ssl': 8089, 'tcp': 8087, 'quic': 8090}
JAVA_CLASSES = ('String', 'Boolean', 'Integer', 'Long', 'Float')
MAX_SERVERS = 32   # servers read from an opened package
# Keys the Servers tab writes itself; not offered as free settings.
MANAGED_KEYS = {'caLocation', 'caPassword', 'certificateLocation', 'clientPassword',
                'displayServerConnectionWidget'}


class PackageError(Exception):
    pass


# ---------------- config helpers ----------------

def new_config():
    return {'packageName': '', 'deleteAfterImport': True, 'showConnectionWidget': True,
            'servers': [], 'files': [], 'settings': [], 'batch': []}


def normalize(cfg):
    """Fill in missing fields so the rest of the code can trust the shape."""
    base = new_config()
    base.update({k: v for k, v in (cfg if isinstance(cfg, dict) else {}).items() if k in base})
    for k in ('servers', 'files', 'settings', 'batch'):
        base[k] = [x for x in base[k] if isinstance(x, dict)] if isinstance(base[k], list) else []
    servers = []
    for s in base['servers'] or []:
        d = {'description': '', 'host': '', 'port': 8089, 'protocol': 'ssl', 'auth': 'cert',
             'ca': None, 'caPassword': '', 'client': None, 'clientPassword': '',
             'username': '', 'enrollPassword': ''}
        d.update({k: v for k, v in s.items() if k in d})
        d['protocol'] = d['protocol'] if d['protocol'] in PROTOCOLS else 'ssl'
        try:
            d['port'] = int(d['port'])
        except (TypeError, ValueError):
            d['port'] = 0
        for k in ('description', 'host', 'caPassword', 'clientPassword', 'username', 'enrollPassword'):
            d[k] = '' if d[k] is None else str(d[k])
        for k in ('ca', 'client'):
            if not (isinstance(d[k], dict) and isinstance(d[k].get('ref'), str)):
                d[k] = None
        if not uses_tls(d):
            d['auth'] = 'none'
        elif d['auth'] not in ('cert', 'enroll'):
            d['auth'] = 'cert'
        servers.append(d)
    base['servers'] = servers
    base['files'] = [f for f in (base['files'] or []) if isinstance(f.get('ref'), str) and f.get('ref')]
    for f in base['files']:
        f['name'] = f.get('name') if isinstance(f.get('name'), str) else ''
    settings = []
    for st in base['settings'] or []:
        if not st or not st.get('key'):
            continue
        v = st.get('value')
        jc = str(st.get('javaClass') or '')
        settings.append({'key': str(st['key']), 'value': None if v is None else str(v),
                         # goes into the .pref file's class attribute: only real ATAK value types
                         'javaClass': jc if jc in JAVA_CLASSES else '', 'lock': bool(st.get('lock')),
                         'hide': bool(st.get('hide'))})
    base['settings'] = [s for s in settings if s['value'] is not None or s['lock'] or s['hide']]
    rows = []
    for r in base['batch'] or []:
        d = {'cert': None, 'callsign': '', 'team': '', 'role': '', 'password': ''}
        d.update({k: v for k, v in (r or {}).items() if k in d})
        if not (isinstance(d['cert'], dict) and isinstance(d['cert'].get('ref'), str)):
            d['cert'] = None
        for k in ('callsign', 'team', 'role', 'password'):
            d[k] = d[k] if isinstance(d[k], str) else ''
        rows.append(d)
    base['batch'] = rows
    base['packageName'] = str(base['packageName'] or '')
    base['deleteAfterImport'] = bool(base['deleteAfterImport'])
    base['showConnectionWidget'] = bool(base['showConnectionWidget'])
    return base


def uses_tls(s):
    return s.get('protocol') in ('ssl', 'quic')


def connect_string(s):
    return '%s:%s:%s' % (s['host'].strip(), s['port'], s['protocol'])


def get_setting(cfg, key):
    return next((s for s in cfg['settings'] if s['key'] == key), None)


def set_value(cfg, key, value):
    st = get_setting(cfg, key)
    if st is None:
        st = {'key': key, 'value': None, 'javaClass': '', 'lock': False, 'hide': False}
        cfg['settings'].append(st)
    st['value'] = value


def safe_name(s):
    r = re.sub(r'[^0-9A-Za-z_\-]+', '_', s or '').strip('_')
    return r or 'DataPackage'


def package_name(cfg):
    if cfg['packageName'].strip():
        return cfg['packageName'].strip()
    if cfg['servers']:
        return cfg['servers'][0]['description'].strip()
    return 'Data Package'


def _has_prefs(cfg):
    return any(s['value'] is not None or s['lock'] or s['hide'] for s in cfg['settings'])


# ---------------- validation ----------------

def validate(cfg, files):
    """files: a FileSource. Returns a list of problems (empty = OK to build)."""
    errors = []
    if not cfg['servers'] and not cfg['files'] and not _has_prefs(cfg):
        errors.append('The package is empty. Add a server, some files or some settings.')
    for n, s in enumerate(cfg['servers'], 1):
        who = 'Server %d%s' % (n, ' (%s)' % s['description'].strip() if s['description'].strip() else '')
        if not s['description'].strip():
            errors.append(who + ': enter a connection name.')
        host = s['host'].strip()
        if not host:
            errors.append(who + ': enter the server address.')
        elif ' ' in host or '/' in host or (':' in host and not host.startswith('[')):
            errors.append(who + ': the address should be just a host name or IP (no spaces, slashes or ports).')
        if not 1 <= s['port'] <= 65535:
            errors.append(who + ': the port must be 1 to 65535.')
        if uses_tls(s):
            if not s['ca']:
                errors.append(who + ': choose the CA (trust store) certificate.')
            elif not files.exists(s['ca']['ref']):
                errors.append(who + ': the CA certificate is no longer available: ' + s['ca'].get('name', ''))
            if s['auth'] == 'cert':
                if not s['client']:
                    errors.append(who + ': choose the client certificate (or switch to enrollment).')
                elif not files.exists(s['client']['ref']):
                    errors.append(who + ': the client certificate is no longer available: ' + s['client'].get('name', ''))
    for f in cfg['files']:
        if not files.exists(f['ref']):
            errors.append('File no longer available: ' + f.get('name', ''))
    return errors


def cert_warnings(cfg, files):
    """Certificates to check before handing the package out: wrong password, expired or
    expiring within 30 days (same check as TDCPC for Windows before it builds)."""
    from . import pkcs12
    warnings, seen = [], set()

    def check(item, pw, label):
        if not item or (item['ref'], pw) in seen or not files.exists(item['ref']):
            return
        seen.add((item['ref'], pw))
        r = pkcs12.check(files.read(item['ref']), pw, untrusted=not item['ref'].startswith('tak:'))
        if r['problem']:
            warnings.append(label + ': ' + r['summary'])
    for s in cfg['servers']:
        if not uses_tls(s):
            continue
        check(s['ca'], s['caPassword'], s['description'] + ' - CA trust store')
        if s['auth'] == 'cert':
            check(s['client'], s['clientPassword'], s['description'] + ' - client certificate')
    return warnings


# ---------------- building ----------------

def _esc(s):
    out = []
    for c in s or '':
        if c == '&':
            out.append('&amp;')
        elif c == '<':
            out.append('&lt;')
        elif c == '>':
            out.append('&gt;')
        elif c == '"':
            out.append('&quot;')
        elif c == "'":
            out.append('&apos;')
        elif ord(c) < 0x20 and c not in '\t\n\r':
            continue  # not allowed in XML
        else:
            out.append(c)
    return ''.join(out)


def _entry(out, key, cls, value):
    out.append('    <entry key="%s" class="class java.lang.%s">%s</entry>\n' % (_esc(key), cls, _esc(value)))


def _class_for(st):
    if st['javaClass']:
        return st['javaClass']
    p = PREFS_BY_KEY.get(st['key'])
    if p and p['kind'] == 'bool':
        return 'Boolean'
    if st['value'] in ('true', 'false'):
        return 'Boolean' if p is None else 'String'
    return 'String'


def plan(cfg):
    """What goes into the zip. Returns dict: manifest, pref, prefEntry, entries [(zipName, fileItem)]."""
    used = set()
    cert_entry = {}
    entries = []
    name = package_name(cfg)

    def uniq(folder, filename):
        # names inside a package a device unpacks: letters, digits, spaces, . _ - only, never '..'
        # or a hidden (dot) file
        filename = os.path.basename(str(filename or 'file').replace('\\', '/'))
        filename = re.sub(r'[^\w .\-]+', '_', filename, flags=re.UNICODE).strip(' .')[:120] or 'file'
        base, ext = os.path.splitext(filename)
        cand = folder + filename
        i = 2
        while cand.lower() in used:
            cand = '%s%s_%d%s' % (folder, base, i, ext)
            i += 1
        used.add(cand.lower())
        return cand

    def cert_for(item):
        e = cert_entry.get(item['ref'])
        if e is None:
            e = uniq('certs/', item.get('name') or 'cert.p12')
            cert_entry[item['ref']] = e
            entries.append((e, item))
        return 'cert/' + e[len('certs/'):]

    need_pref = bool(cfg['servers']) or _has_prefs(cfg)
    pref_entry = uniq('certs/', safe_name(name) + '.pref') if need_pref else None
    pref = None
    if need_pref:
        o = ["<?xml version='1.0' encoding='UTF-8' standalone='yes'?>\n<preferences>\n"]
        if cfg['servers']:
            o.append('  <preference version="1" name="cot_streams">\n')
            _entry(o, 'count', 'Integer', str(len(cfg['servers'])))
            for i, s in enumerate(cfg['servers']):
                _entry(o, 'description%d' % i, 'String', s['description'].strip())
                _entry(o, 'enabled%d' % i, 'Boolean', 'true')
                _entry(o, 'connectString%d' % i, 'String', connect_string(s))
                if uses_tls(s):
                    _entry(o, 'caLocation%d' % i, 'String', cert_for(s['ca']))
                    _entry(o, 'caPassword%d' % i, 'String', s['caPassword'])
                    if s['auth'] == 'cert':
                        _entry(o, 'certificateLocation%d' % i, 'String', cert_for(s['client']))
                        _entry(o, 'clientPassword%d' % i, 'String', s['clientPassword'])
                    elif s['auth'] == 'enroll':
                        _entry(o, 'enrollForCertificateWithTrust%d' % i, 'Boolean', 'true')
                        _entry(o, 'useAuth%d' % i, 'Boolean', 'true')
                        _entry(o, 'cacheCreds%d' % i, 'String', 'Cache credentials')
                        if s['username'].strip():
                            _entry(o, 'username%d' % i, 'String', s['username'].strip())
                        if s['enrollPassword']:
                            _entry(o, 'password%d' % i, 'String', s['enrollPassword'])
            o.append('  </preference>\n')
        o.append('  <preference version="1" name="com.atakmap.app_preferences">\n')
        if cfg['servers']:
            _entry(o, 'displayServerConnectionWidget', 'Boolean', 'true' if cfg['showConnectionWidget'] else 'false')
            # app-wide defaults from the first TLS server, as TAK Server's own packages do
            first = next((x for x in cfg['servers'] if uses_tls(x)), None)
            if first:
                _entry(o, 'caLocation', 'String', cert_for(first['ca']))
                _entry(o, 'caPassword', 'String', first['caPassword'])
                if first['auth'] == 'cert':
                    _entry(o, 'certificateLocation', 'String', cert_for(first['client']))
                    _entry(o, 'clientPassword', 'String', first['clientPassword'])
        for st in cfg['settings']:
            if st['value'] is not None and st['key'] not in MANAGED_KEYS:
                _entry(o, st['key'], _class_for(st), st['value'])
        for st in cfg['settings']:
            if st['hide']:
                _entry(o, 'hidePreferenceItem_' + st['key'], 'Boolean', 'true')
            if st['lock']:
                _entry(o, 'disablePreferenceItem_' + st['key'], 'Boolean', 'true')
        o.append('  </preference>\n</preferences>\n')
        pref = ''.join(o)

    for f in cfg['files']:
        entries.append((uniq('', f.get('name')), f))

    m = ['<MissionPackageManifest version="2">\n  <Configuration>\n',
         '    <Parameter name="uid" value="%s"/>\n' % uuid.uuid4(),
         '    <Parameter name="name" value="%s"/>\n' % _esc(name),
         '    <Parameter name="onReceiveDelete" value="%s"/>\n' % ('true' if cfg['deleteAfterImport'] else 'false'),
         '  </Configuration>\n  <Contents>\n']
    if pref_entry:
        m.append('    <Content ignore="false" zipEntry="%s"/>\n' % _esc(pref_entry))
    for e, _ in entries:
        m.append('    <Content ignore="false" zipEntry="%s"/>\n' % _esc(e))
    m.append('  </Contents>\n</MissionPackageManifest>\n')
    return {'name': name, 'manifest': ''.join(m), 'pref': pref, 'prefEntry': pref_entry, 'entries': entries}


def build(cfg, files, out=None):
    """Writes the zip to `out` (a binary file object), or returns the bytes when out is None.
    Returns (bytes or None, plan). Raises PackageError with the problems when invalid."""
    errors = validate(cfg, files)
    if errors:
        raise PackageError(errors)
    p = plan(cfg)
    buf = out if out is not None else io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        z.writestr('MANIFEST/manifest.xml', p['manifest'].encode('utf-8'))
        if p['pref'] is not None:
            z.writestr(p['prefEntry'], p['pref'].encode('utf-8'))
        for e, item in p['entries']:
            with files.open(item['ref']) as src, z.open(e, 'w', force_zip64=True) as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
    return (buf.getvalue() if out is None else None), p


# ---------------- batch ----------------

def batch_name(row):
    if (row.get('callsign') or '').strip():
        return row['callsign'].strip()
    if row.get('cert'):
        return os.path.splitext(row['cert'].get('name') or 'user')[0]
    return 'user'


def for_batch_row(cfg, row):
    c = copy.deepcopy(cfg)
    for s in c['servers']:
        if uses_tls(s) and s['auth'] == 'cert' and row.get('cert'):
            s['client'] = row['cert']
            if row.get('password'):
                s['clientPassword'] = row['password']
    for key, field in (('locationCallsign', 'callsign'), ('locationTeam', 'team'), ('atakRoleType', 'role')):
        if (row.get(field) or '').strip():
            set_value(c, key, row[field].strip())
    base = cfg['packageName'].strip() or (cfg['servers'][0]['description'].strip() if cfg['servers'] else 'Package')
    c['packageName'] = base + ' - ' + batch_name(row)
    c['batch'] = []
    return c


def split_csv(line):
    if line.lstrip().startswith('#'):
        return []
    out, cur, q, i = [], [], False, 0
    while i < len(line):
        c = line[i]
        if q:
            if c == '"' and i + 1 < len(line) and line[i + 1] == '"':
                cur.append('"')
                i += 1
            elif c == '"':
                q = False
            else:
                cur.append(c)
        elif c == '"':
            q = True
        elif c == ',':
            out.append(''.join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append(''.join(cur))
    return out


def _lines(src):
    """The rows of a list: already split rows (from sheets.read_rows), or CSV text."""
    if isinstance(src, str):
        for line in src.lstrip('\ufeff').splitlines():
            if line.strip():
                f = split_csv(line)
                if f:
                    yield f
    else:
        for f in src:
            f = [str(x) for x in f]
            if f and not f[0].lstrip().startswith('#'):
                yield f


def read_csv(src):
    """Rows of the batch list: cert_file,callsign,team,role,cert_password. cert_file is a file name."""
    rows, first = [], True
    for f in _lines(src):
        if first:
            first = False
            h = ','.join(f).lower()
            if 'callsign' in h or 'cert' in h:
                continue  # header row
        rows.append({'certFile': f[0].strip() if f else '',
                     'callsign': f[1].strip() if len(f) > 1 else '',
                     'team': f[2].strip() if len(f) > 2 else '',
                     'role': f[3].strip() if len(f) > 3 else '',
                     'password': f[4] if len(f) > 4 else ''})
    return rows


def read_device_csv(src):
    """Rows of the device certificate list: user,device,callsign,team,role."""
    rows, first = [], True
    for f in _lines(src):
        if first:
            first = False
            if 'user' in ','.join(f).lower() and 'device' in ','.join(f).lower():
                continue  # header row
        g = lambda i: f[i].strip() if len(f) > i else ''
        rows.append({'user': g(0), 'device': g(1), 'callsign': g(2), 'team': g(3), 'role': g(4), 'days': g(5), 'incident': g(6)})
    return rows


def read_roster_csv(src):
    """Rows of the roster: name,callsign,team,role,preset,device,user,days,incident."""
    keys = ('name', 'callsign', 'team', 'role', 'preset', 'device', 'user', 'days', 'incident')
    rows, first = [], True
    for f in _lines(src):
        if first:
            first = False
            if 'name' in ','.join(f).lower() and 'callsign' in ','.join(f).lower():
                continue
        rows.append({k: (f[i].strip() if len(f) > i else '') for i, k in enumerate(keys)})
    return rows


# ---------------- opening an existing package ----------------

def open_package(src, store_file, zip_name='package.zip'):
    """Reads a data package zip (a path, bytes or binary file object).
    store_file(name, fileobj) -> file item {"ref","name"}. Returns (config, notes)."""
    notes = []
    try:
        z = zipfile.ZipFile(io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else src)
    except zipfile.BadZipFile:
        raise PackageError(['This is not a zip file.'])
    infos = [i for i in z.infolist() if not i.is_dir()]
    if sum(i.file_size for i in infos) > 8 * 1024 ** 3:
        raise PackageError(['The package is too large to open (over 8 GB unpacked).'])
    # only the manifest and .pref files are read into memory; everything else is streamed
    entries = [(i.filename, z.read(i) if (i.filename.lower().endswith(('.pref', '.xml'))
                                         and i.file_size < 16 * 1024 ** 2) else None) for i in infos]
    cfg = new_config()
    cfg['deleteAfterImport'] = False
    extracted = {}

    def extract(entry_name):
        if entry_name in extracted:
            return extracted[entry_name]
        if not any(n == entry_name for n, _ in entries):
            return None
        with z.open(entry_name) as fo:
            item = store_file(os.path.basename(entry_name), fo)
        extracted[entry_name] = item
        return item

    def find_by_file(loc):
        if not loc:
            return None
        fn = os.path.basename(loc.replace('\\', '/')).lower()
        return next((n for n, _ in entries if os.path.basename(n).lower() == fn), None)

    used = set()
    for n, b in entries:
        if n.lower() == 'manifest/manifest.xml':
            used.add(n)
            try:
                root = ET.fromstring(b.decode('utf-8-sig'))
                for p in root.iter('Parameter'):
                    if p.get('name') == 'name':
                        cfg['packageName'] = p.get('value') or ''
                    if p.get('name') == 'onReceiveDelete':
                        cfg['deleteAfterImport'] = p.get('value') == 'true'
            except Exception as ex:
                notes.append('Could not read the manifest: %s' % ex)

    for n, b in entries:
        if not n.lower().endswith('.pref'):
            continue
        used.add(n)
        try:
            root = ET.fromstring(b.decode('utf-8-sig').lstrip('﻿'))
        except Exception as ex:
            notes.append('Could not read %s: %s' % (n, ex))
            continue
        streams, app = {}, []
        for pref in root.iter('preference'):
            pname = pref.get('name')
            for en in pref.iter('entry'):
                k, v = en.get('key') or '', en.text or ''
                cls = (en.get('class') or '').replace('class java.lang.', '')
                if pname == 'cot_streams':
                    streams[k] = v
                else:
                    app.append((k, cls, v))
        app_map = {k: v for k, _, v in app}
        try:
            count = int(streams.get('count', '0'))
        except ValueError:
            count = 0
        if count > MAX_SERVERS:
            notes.append('The package says it has %d servers; only the first %d were read.' % (count, MAX_SERVERS))
        count = max(0, min(count, MAX_SERVERS))
        for i in range(count):
            s = {'description': streams.get('description%d' % i, 'Server %d' % (i + 1)), 'host': '',
                 'port': 8089, 'protocol': 'ssl', 'auth': 'cert', 'ca': None, 'caPassword': '',
                 'client': None, 'clientPassword': '', 'username': '', 'enrollPassword': ''}
            conn = streams.get('connectString%d' % i, '')
            parts = conn.split(':')
            if len(parts) >= 3:
                s['protocol'] = parts[-1].lower()
                try:
                    s['port'] = int(parts[-2])
                except ValueError:
                    s['port'] = 0
                s['host'] = ':'.join(parts[:-2])
            else:
                s['host'] = conn
            tls = uses_tls(s)
            # Packages made by TAK Server keep the certs only in the app-wide defaults;
            # use those only when this connection has no certificate keys of its own.
            own = ('caLocation%d' % i) in streams or ('certificateLocation%d' % i) in streams
            use_def = tls and not own
            enroll = streams.get('enrollForCertificateWithTrust%d' % i) == 'true'

            def pick(k, default_key):
                v = streams.get(k % i)
                if v is None and use_def:
                    v = app_map.get(default_key)
                return v
            ca = pick('caLocation%d', 'caLocation') if tls else None
            s['caPassword'] = (pick('caPassword%d', 'caPassword') or '') if tls else ''
            client = pick('certificateLocation%d', 'certificateLocation') if tls and not enroll else None
            s['clientPassword'] = (pick('clientPassword%d', 'clientPassword') or '') if client is not None else ''
            s['username'] = streams.get('username%d' % i, '')
            s['enrollPassword'] = streams.get('password%d' % i, '')
            ca_e, cl_e = find_by_file(ca), find_by_file(client)
            if ca_e:
                s['ca'] = extract(ca_e)
                used.add(ca_e)
            elif ca:
                notes.append('%s: the CA certificate %s is not in the package.' % (s['description'], ca))
            if cl_e:
                s['client'] = extract(cl_e)
                used.add(cl_e)
            elif client:
                notes.append('%s: the client certificate %s is not in the package.' % (s['description'], client))
            s['auth'] = 'none' if not uses_tls(s) else ('enroll' if enroll or not cl_e else 'cert')
            cfg['servers'].append(s)

        for k, cls, v in app:
            if k == 'displayServerConnectionWidget':
                cfg['showConnectionWidget'] = v == 'true'
                continue
            if k in MANAGED_KEYS:
                continue
            if k.startswith('hidePreferenceItem_') and v == 'true':
                _ensure(cfg, k[19:])['hide'] = True
                continue
            if k.startswith('disablePreferenceItem_') and v == 'true':
                _ensure(cfg, k[22:])['lock'] = True
                continue
            st = _ensure(cfg, k)
            st['value'] = v
            known = PREFS_BY_KEY.get(k)
            if known is None or cls not in ('String', 'Boolean'):
                st['javaClass'] = cls if cls in JAVA_CLASSES else ''

    for n, _ in entries:
        if n in used:
            continue
        item = extract(n)
        if item:
            cfg['files'].append(item)
    if not cfg['packageName']:
        cfg['packageName'] = os.path.splitext(os.path.basename(zip_name))[0]
    return normalize(cfg), notes


def _ensure(cfg, key):
    st = get_setting(cfg, key)
    if st is None:
        st = {'key': key, 'value': None, 'javaClass': '', 'lock': False, 'hide': False}
        cfg['settings'].append(st)
    return st


# ---------------- QR codes ----------------

def qr_itak(s):
    """iTAK quick connect: description,host,port,protocol (ssl or tcp only; no commas)."""
    proto = 'tcp' if s['protocol'] == 'tcp' else 'ssl'
    return '%s,%s,%s,%s' % (s['description'].replace(',', ' ').strip(), s['host'].strip(), s['port'], proto)


def qr_atak(s, user, password):
    from urllib.parse import quote
    return 'tak://com.atakmap.app/enroll?host=%s&username=%s&token=%s' % (
        quote(s['host'].strip(), safe=''), quote(user, safe=''), quote(password, safe=''))
