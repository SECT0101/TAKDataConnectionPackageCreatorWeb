# SPDX-License-Identifier: AGPL-3.0-or-later
"""The local TAK Server: auto-fill (name, address, ports, certificates) and publishing.

Reads, never writes:
    /tak/CoreConfig.xml        TAK Server's config (inputs = streaming ports, connectors = web ports)
    /tak/certs/files/          trust stores (truststore-*.p12) and client certificates (*.p12)

Publishing uses TAK Server's Marti API on the admin web port (8443) with admin.p12:
    POST /Marti/sync/missionupload?hash=&filename=&creatorUid=   (multipart "assetfile")
    PUT  /Marti/api/sync/metadata/<hash>/tool                    body "public"
The second call is what makes the package show in ATAK's list of server data packages.
"""
import glob
import re
import hashlib
import json
import os
import ssl
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12 as _p12

from . import pkcs12


def _cert_cn(text):
    """(common name, SHA-256 hex) of a certificate given as PEM or base64 DER, or ('', '')."""
    if not text or not isinstance(text, str):
        return '', ''
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    import base64
    try:
        if 'BEGIN CERTIFICATE' in text:
            cert = x509.load_pem_x509_certificate(text.encode())
        else:
            cert = x509.load_der_x509_certificate(base64.b64decode(re.sub(r'\s+', '', text)))
        names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        der = cert.public_bytes(serialization.Encoding.DER)
        return (names[0].value.strip() if names else ''), hashlib.sha256(der).hexdigest()
    except Exception:
        return '', ''

CREATOR_UID = 'TDCPC-Web'


class TakServer:
    def __init__(self, base='/tak', name='', host='', cert_password='', api_host='127.0.0.1',
                 admin_cert='admin.p12'):
        self.base = base
        self.files_dir = os.path.join(base, 'certs', 'files')
        self.coreconfig = os.path.join(base, 'CoreConfig.xml')
        self.name = name
        self.host = host
        self.cert_password = cert_password or ''
        self.api_host = api_host
        self.admin_cert = admin_cert

    # ---------------- reading the box ----------------

    @property
    def available(self):
        return os.path.isdir(self.files_dir)

    def ports(self):
        """{'ssl': 8089, 'tcp': 8087, 'quic': 8090, 'https': 8443, 'enroll': 8446} for what CoreConfig has."""
        out = {}
        try:
            root = ET.parse(self.coreconfig).getroot()
        except (OSError, ET.ParseError):
            return out
        for el in root.iter():
            tag = el.tag.rsplit('}', 1)[-1]
            port = el.get('port')
            if not port or not port.isdigit():
                continue
            port = int(port)
            if tag == 'input':
                proto = (el.get('protocol') or '').lower()
                if proto in ('tls', 'ssl'):
                    out.setdefault('ssl', port)
                elif proto == 'tcp':
                    out.setdefault('tcp', port)
                elif proto == 'quic':
                    out.setdefault('quic', port)
            elif tag == 'connector':
                if (el.get('clientAuth') or '').lower() == 'false':
                    out.setdefault('enroll', port)
                elif (el.get('useFederationTruststore') or '').lower() != 'true':
                    out.setdefault('https', port)
        return out

    def _p12_files(self):
        if not self.available:
            return []
        return sorted(os.path.basename(p) for p in glob.glob(os.path.join(self.files_dir, '*.p12')))

    def ca_name(self):
        """Common name of the CA TAK Server signs with now (ca.pem), or ''."""
        try:
            from cryptography import x509
            from cryptography.x509.oid import NameOID
            with open(os.path.join(self.files_dir, 'ca.pem'), 'rb') as f:
                n = x509.load_pem_x509_certificate(f.read()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            return n[0].value if n else ''
        except Exception:
            return ''

    def truststores(self):
        """The trust stores, the one of the CA in use first (a CA rotation leaves older ones behind)."""
        live = ('truststore-%s.p12' % self.ca_name()).lower()
        out = []
        for fn in self._p12_files():
            if fn.lower().startswith('truststore-'):
                d = self._describe(fn)
                d['live'] = fn.lower() == live
                out.append(d)
        return sorted(out, key=lambda d: not d['live'])

    def _client_names(self):
        out = []
        files = self._p12_files()
        # a CA's own files sit next to its truststore-<CA>.p12 (EXAMPLE-CA.p12, EXAMPLE-CA-signing.p12)
        cas = {f.lower()[len('truststore-'):-4] for f in files if f.lower().startswith('truststore-')}
        for fn in files:
            low = fn.lower()
            stem = low[:-4]
            if stem in cas:
                continue
            if low.startswith('truststore-') or low.startswith('fed-') or stem in ('admin', 'ca', 'root-ca') \
                    or stem.startswith('takserver') or stem.endswith('-signing') or 'do-not-share' in stem \
                    or low == self.admin_cert.lower():
                continue
            out.append(fn)
        return out

    def client_certs(self):
        return [self._describe(fn) for fn in self._client_names()]

    def package_files(self):
        """The certificate-folder files a package may hold: trust stores and user certificate files."""
        return {fn for fn in self._p12_files() if fn.lower().startswith('truststore-')} | set(self._client_names())

    def _describe(self, fn):
        p = os.path.join(self.files_dir, fn)
        try:
            with open(p, 'rb') as f:
                r = pkcs12.check(f.read(), self.cert_password)
        except OSError:
            r = {'summary': 'cannot read the file', 'problem': True, 'password': 'unknown'}
        return {'ref': 'tak:' + fn, 'name': fn, 'check': r}

    def info(self):
        ports = self.ports()
        return {'available': self.available, 'name': self.name, 'host': self.host,
                'ports': ports, 'passwordSet': bool(self.cert_password),
                'canPublish': self.available and os.path.isfile(os.path.join(self.files_dir, self.admin_cert))
                              and bool(self.cert_password)}

    # ---------------- Marti API ----------------

    def _context(self, p12=None, password=None):
        """TLS context with admin.p12 (or the given .p12) as client cert. The server cert is checked
        against TAK Server's own CA; the host name is not (we talk to 127.0.0.1)."""
        if p12 is None:
            with open(os.path.join(self.files_dir, self.admin_cert), 'rb') as f:
                p12 = f.read()
        key, cert, extra = _p12.load_key_and_certificates(p12, (password if password is not None else self.cert_password).encode())
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        cas = []
        for ts in glob.glob(os.path.join(self.files_dir, 'truststore-*.p12')):
            try:
                with open(ts, 'rb') as f:
                    _, c, more = _p12.load_key_and_certificates(f.read(), self.cert_password.encode())
                cas += ([c] if c else []) + list(more or [])
            except Exception:
                pass
        cas += list(extra or [])
        if cas:
            ctx.load_verify_locations(cadata=''.join(
                c.public_bytes(serialization.Encoding.PEM).decode() for c in cas))
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
        # load_cert_chain needs files: write them to a private temp folder and remove at once
        with tempfile.TemporaryDirectory() as d:
            cp, kp = os.path.join(d, 'c.pem'), os.path.join(d, 'k.pem')
            with open(cp, 'wb') as f:
                f.write(cert.public_bytes(serialization.Encoding.PEM))
            with open(kp, 'wb') as f:
                f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
            ctx.load_cert_chain(cp, kp)
        return ctx

    def _url(self, path):
        port = self.ports().get('https', 8443)
        return 'https://%s:%d%s' % (self.api_host, port, path)

    def _call(self, method, path, data=None, headers=None, timeout=120):
        req = urllib.request.Request(self._url(path), data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(req, context=self._context(), timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def publish(self, zip_path, file_name):
        """Uploads a package so users can download it in ATAK. Returns {'hash','status','tool'}."""
        h = hashlib.sha256()
        with open(zip_path, 'rb') as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b''):
                h.update(chunk)
        sha = h.hexdigest()
        boundary = uuid.uuid4().hex
        head = ('--%s\r\nContent-Disposition: form-data; name="assetfile"; filename="%s"\r\n'
                'Content-Type: application/x-zip-compressed\r\n\r\n' % (boundary, file_name.replace('"', ''))).encode()
        tail = ('\r\n--%s--\r\n' % boundary).encode()
        length = len(head) + os.path.getsize(zip_path) + len(tail)

        def stream():  # big map packages are sent from disk, not held in memory
            yield head
            with open(zip_path, 'rb') as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    yield chunk
            yield tail
        q = urllib.parse.urlencode({'hash': sha, 'filename': file_name, 'creatorUid': CREATOR_UID})
        status, resp = self._call('POST', '/Marti/sync/missionupload?' + q, stream(),
                                  {'Content-Type': 'multipart/form-data; boundary=' + boundary,
                                   'Content-Length': str(length)}, timeout=600)
        if status >= 300:
            raise RuntimeError('TAK Server refused the upload (HTTP %d): %s' % (status, resp[:300].decode('utf-8', 'replace')))
        tstatus, tresp = self._call('PUT', '/Marti/api/sync/metadata/%s/tool' % sha, b'public',
                                    {'Content-Type': 'text/plain'})
        return {'hash': sha, 'status': status, 'toolStatus': tstatus,
                'url': resp.decode('utf-8', 'replace').strip()[:300]}

    def published(self):
        """Packages on TAK Server (public data packages list), newest first."""
        status, resp = self._call('GET', '/Marti/sync/search?tool=public', timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server answered HTTP %d' % status)
        data = json.loads(resp.decode('utf-8') or '{}')
        rows = []
        for r in data.get('results') or []:
            rows.append({'hash': r.get('Hash') or r.get('hash'), 'name': r.get('Name') or r.get('name'),
                         'size': r.get('Size') or r.get('size'),
                         'when': r.get('SubmissionDateTime') or r.get('submissionDateTime'),
                         'by': r.get('SubmissionUser') or r.get('CreatorUid') or '',
                         'creatorUid': r.get('CreatorUid') or '',
                         'mime': r.get('MIMEType') or ''})
        rows.sort(key=lambda r: r['when'] or '', reverse=True)
        return rows

    def unpublish(self, sha):
        if not sha or not all(c in '0123456789abcdefABCDEF' for c in sha):
            raise ValueError('bad hash')
        status, resp = self._call('DELETE', '/Marti/api/files/' + sha, timeout=30)
        if status >= 300:
            status, resp = self._call('DELETE', '/Marti/sync/delete?hash=' + sha, timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server refused the delete (HTTP %d)' % status)
        return True

    # ---------------- groups ----------------

    def auth_mode(self):
        """'ldap' when CoreConfig signs users in with LDAP (infra-TAK + Authentik), else 'file'."""
        try:
            root = ET.parse(self.coreconfig).getroot()
        except (OSError, ET.ParseError):
            return 'file'
        for el in root.iter():
            if el.tag.rsplit('}', 1)[-1] == 'auth':
                has_ldap = any(c.tag.rsplit('}', 1)[-1] == 'ldap' for c in el)
                return 'ldap' if has_ldap and (el.get('default') or '').lower() == 'ldap' else 'file'
        return 'file'

    def all_groups(self):
        """Group names TAK Server knows (GET /Marti/api/groups/all)."""
        status, resp = self._call('GET', '/Marti/api/groups/all', timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server answered HTTP %d' % status)
        data = json.loads(resp.decode('utf-8') or '{}')
        return sorted({g.get('name') for g in data.get('data') or [] if g.get('name')}, key=str.lower)

    def reauth(self, names):
        """Ask TAK Server to look these users up again on their live connections
        (POST /Marti/api/groups/update, as TAK Portal does after a group edit)."""
        status, _ = self._call('POST', '/Marti/api/groups/update', json.dumps(list(names)).encode(),
                               {'Content-Type': 'application/json'}, timeout=60)
        return status < 300

    def test_cert(self, p12, password):
        """Signs in to TAK Server's API with this certificate, as a device would. Returns
        (ok, groups or None, message)."""
        req = urllib.request.Request(self._url('/Marti/api/groups/all'), method='GET')
        try:
            ctx = self._context(p12, password)
        except Exception as e:
            return False, None, 'The certificate file cannot be opened: %s' % e
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
                data = json.loads(r.read().decode('utf-8') or '{}')
        except urllib.error.HTTPError as e:
            return False, None, 'TAK Server refused it (HTTP %d)' % e.code
        except (ssl.SSLError, urllib.error.URLError, OSError) as e:
            return False, None, 'TAK Server did not accept the connection: %s' % getattr(e, 'reason', e)
        groups = {}
        for g in data.get('data') or []:
            n = g.get('name')
            if n and n != '__ANON__':
                d = (g.get('direction') or '').upper()
                groups[n] = 'both' if n in groups and groups[n] != d.lower() else {'IN': 'in', 'OUT': 'out'}.get(d, 'both')
        return True, groups, ''

    def endpoints(self):
        """Devices TAK Server has seen (GET /Marti/api/clientEndPoints): [{'callsign', 'uid', 'username',
        'last', 'connected'}]."""
        status, resp = self._call('GET', '/Marti/api/clientEndPoints', timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server answered HTTP %d' % status)
        data = json.loads(resp.decode('utf-8') or '{}')
        out = []
        for e in (data.get('data') if isinstance(data, dict) else data) or []:
            if isinstance(e, dict):
                out.append({'callsign': e.get('callsign') or '', 'uid': e.get('uid') or '',
                            'username': e.get('username') or '', 'last': e.get('lastEventTime') or '',
                            'connected': (e.get('lastStatus') or '').lower() == 'connected'})
        return out

    def sessions(self):
        """Devices connected right now, with the groups TAK Server gave them
        (GET /Marti/api/subscriptions/all): [{'cn', 'callsign', 'groups'}]."""
        status, resp = self._call('GET', '/Marti/api/subscriptions/all', timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server answered HTTP %d' % status)
        data = json.loads(resp.decode('utf-8') or '{}')
        out = []
        for s in (data.get('data') if isinstance(data, dict) else data) or []:
            if not isinstance(s, dict) or not str(s.get('subscriptionUid') or '').startswith(('tls:', 'ssl:')):
                continue
            m = re.search(r'(?:^|,)\s*CN=([^,]+)', s.get('dn') or '', re.I)
            cn = (m.group(1) if m else (s.get('username') or '')).strip()
            if not cn:
                continue
            groups = sorted({g.get('name') for g in s.get('groups') or [] if isinstance(g, dict)} - {'__ANON__', None, ''},
                            key=str.lower)
            out.append({'cn': cn, 'callsign': s.get('callsign') or '', 'groups': groups})
        return out

    def issued_certs(self):
        """Client certificates TAK Server issued itself (enrollment, TAK Portal), from its
        certificate admin API: [{'cn', 'expires', 'hash', 'serial'}]. Their private keys are on
        the devices, so they can be managed (groups, role) but not put into a package."""
        status, resp = self._call('GET', '/Marti/api/certadmin/cert/active', timeout=30)
        if status >= 300:
            status, resp = self._call('GET', '/Marti/api/certadmin/cert', timeout=30)
        if status >= 300:
            raise RuntimeError('TAK Server answered HTTP %d' % status)
        data = json.loads(resp.decode('utf-8') or '[]')
        rows = data.get('data') if isinstance(data, dict) else data
        self.issued_debug = {'http': status, 'rows': len(rows or []) if isinstance(rows, list) else None,
                             'keys': sorted(rows[0].keys())[:20] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None}
        out = []
        for c in rows or []:
            if not isinstance(c, dict) or c.get('revocationDate'):
                continue
            # the certificate itself says whose it is; userDn / subjectDn are often empty, and
            # clientUid is the device (ANDROID-..., a payload's UID), not the user
            cn, sha = _cert_cn(c.get('certificate'))
            if not cn:
                for dn in (c.get('subjectDn'), c.get('userDn'), c.get('subjectDN'), c.get('dn')):
                    m = re.search(r'(?:^|,|/)\s*CN=([^,/]+)', dn or '', re.I)
                    if m:
                        cn = m.group(1).strip()
                        break
            cn = cn or c.get('username') or ''
            if not cn:
                continue
            out.append({'cn': cn, 'expires': (c.get('expirationDate') or '')[:10], 'device': c.get('clientUid') or '',
                        'hash': sha or c.get('hash') or '', 'serial': c.get('serialNumber') or ''})
        return out
