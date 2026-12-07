# SPDX-License-Identifier: AGPL-3.0-or-later
"""PKCS#12 (.p12) checks: is the password right, whose certificate is it, when does it expire.

The MAC check is done by hand (as in TDCPC for Windows) so a wrong password can be told
apart from a file we cannot read. Certificate details come from the cryptography package,
which reads both the old RC2/3DES files TAK Server makes and the newer AES (PBES2) ones.
"""
import base64
import datetime
import hashlib
import hmac
import json
import os
import select
import struct
import subprocess
import sys
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

OK, WRONG, UNKNOWN = 'ok', 'wrong', 'unknown'

# Key stretching: TAK Server, makeCert.sh, OpenSSL and Windows use 2,000 - 10,000 rounds; Java up to
# 100,000. A file asking for more is refused rather than tying the app up for minutes or hours.
MAX_ITERATIONS = 200000
UNTRUSTED_TIMEOUT = 15   # seconds an uploaded file may take to open

_MAC_ALGS = {
    '1.3.14.3.2.26': ('sha1', 20, 64),
    '2.16.840.1.101.3.4.2.1': ('sha256', 32, 64),
    '2.16.840.1.101.3.4.2.2': ('sha384', 48, 128),
    '2.16.840.1.101.3.4.2.3': ('sha512', 64, 128),
}


# ---------------- tiny DER reader ----------------

class _Der:
    __slots__ = ('tag', 'start', 'length', 'hdr')

    def __init__(self, tag, start, length, hdr):
        self.tag, self.start, self.length, self.hdr = tag, start, length, hdr

    @property
    def body(self):
        return self.start + self.hdr

    @property
    def end(self):
        return self.start + self.hdr + self.length

    def children(self, b):
        out, pos = [], self.body
        while pos < self.end:
            n = _parse(b, pos)
            out.append(n)
            pos = n.end
        return out


def _parse(b, pos):
    tag = b[pos]
    ln = b[pos + 1]
    hdr = 2
    if ln & 0x80:
        cnt = ln & 0x7F
        if cnt == 0 or cnt > 4:
            raise ValueError('bad DER length')
        ln = int.from_bytes(b[pos + 2:pos + 2 + cnt], 'big')
        hdr += cnt
    if pos + hdr + ln > len(b):
        raise ValueError('DER past end')
    return _Der(tag, pos, ln, hdr)


def _octets(b, n):
    if n.tag == 0x04:
        return bytes(b[n.body:n.end])
    if n.tag == 0x24:  # constructed OCTET STRING (BER)
        return b''.join(_octets(b, c) for c in n.children(b))
    raise ValueError('not an OCTET STRING')


def _oid(b, n):
    data = b[n.body:n.end]
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    val = 0
    for x in data[1:]:
        val = (val << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(str(val))
            val = 0
    return '.'.join(parts)


def _int(b, n):
    return int.from_bytes(b[n.body:n.end], 'big')


def _kdf(hname, u, v, pw, salt, iterations, ident, n):
    D = bytes([ident]) * v
    def rep(src):
        if not src:
            return b''
        length = v * ((len(src) + v - 1) // v)
        return (src * (length // len(src) + 1))[:length]
    I = bytearray(rep(salt) + rep(pw))
    out = b''
    c = (n + u - 1) // u
    for i in range(c):
        A = hashlib.new(hname, D + bytes(I)).digest()
        for _ in range(1, iterations):
            A = hashlib.new(hname, A).digest()
        out += A
        if i == c - 1:
            break
        B = (A * (v // len(A) + 1))[:v]
        for j in range(len(I) // v):
            carry = 1
            for k in range(v - 1, -1, -1):
                s = I[j * v + k] + B[k] + carry
                I[j * v + k] = s & 0xFF
                carry = s >> 8
    return out[:n]


def verify_mac(pfx, password):
    """OK / WRONG / UNKNOWN (no MAC, public-key integrity, PBMAC1...). Raises ValueError on junk."""
    root = _parse(pfx, 0)
    kids = root.children(pfx)
    if len(kids) < 2:
        raise ValueError('not a PKCS#12 file')
    if len(kids) < 3:
        return UNKNOWN
    ci = kids[1].children(pfx)
    if _oid(pfx, ci[0]) != '1.2.840.113549.1.7.1':
        return UNKNOWN
    auth_safe = _octets(pfx, ci[1].children(pfx)[0])
    mac_data = kids[2].children(pfx)
    digest_info = mac_data[0].children(pfx)
    alg = _oid(pfx, digest_info[0].children(pfx)[0])
    expected = _octets(pfx, digest_info[1])
    salt = _octets(pfx, mac_data[1])
    iterations = _int(pfx, mac_data[2]) if len(mac_data) > 2 else 1
    if iterations > MAX_ITERATIONS:
        raise TooHard('asks for %d key-stretching rounds' % iterations)
    if alg not in _MAC_ALGS:
        return UNKNOWN
    hname, u, v = _MAC_ALGS[alg]
    forms = [password.encode('utf-16-be') + b'\x00\x00']
    if password == '':
        forms.append(b'')
    for pw in forms:
        key = _kdf(hname, u, v, pw, salt, iterations, 3, u)
        if hmac.compare_digest(hmac.new(key, auth_safe, hname).digest(), expected):
            return OK
    return WRONG


# ---------------- the check ----------------

def _is_ca(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return cert.subject == cert.issuer


def _cn(cert):
    try:
        attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return attrs[0].value if attrs else cert.subject.rfc4514_string()
    except Exception:
        return ''


class TooHard(ValueError):
    pass


class _Worker:
    """One helper process (python -m tdcpc.pkcs12) that opens uploaded files. Requests and answers
    go over its stdin/stdout as length-prefixed JSON; if an answer does not come in time the process
    is killed and a new one is started for the next file."""

    def __init__(self):
        self.proc = None
        self.lock = threading.Lock()

    def _start(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.proc = subprocess.Popen([sys.executable, '-E', '-s', '-m', 'tdcpc.pkcs12'], cwd=here,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def kill(self):
        if self.proc is not None:
            try:
                self.proc.kill()
                self.proc.wait(timeout=5)
            except Exception:
                pass
            self.proc = None

    def _read(self, n, deadline):
        out = b''
        fd = self.proc.stdout.fileno()
        while len(out) < n:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise TimeoutError
            chunk = os.read(fd, n - len(out))
            if not chunk:
                raise EOFError
            out += chunk
        return out

    def call(self, data, password, timeout):
        with self.lock:   # one file at a time
            if self.proc is None or self.proc.poll() is not None:
                self._start()
            msg = json.dumps({'password': password, 'data': base64.b64encode(data).decode()}).encode()
            try:
                self.proc.stdin.write(struct.pack('>I', len(msg)) + msg)
                self.proc.stdin.flush()
                deadline = time.monotonic() + timeout
                (n,) = struct.unpack('>I', self._read(4, deadline))
                return json.loads(self._read(n, deadline))
            except BaseException:
                self.kill()
                raise


_worker = _Worker()


def _serve():
    """The helper process: answers check requests until its stdin closes."""
    rd, wr = sys.stdin.buffer, sys.stdout.buffer
    while True:
        head = rd.read(4)
        if len(head) < 4:
            return
        req = json.loads(rd.read(struct.unpack('>I', head)[0]))
        out = json.dumps(_check(base64.b64decode(req['data']), req.get('password') or '')).encode()
        wr.write(struct.pack('>I', len(out)) + out)
        wr.flush()


def check(data, password, untrusted=False):
    """Returns a dict the web page shows next to a certificate:
    password: ok|wrong|unknown, subject, expires (ISO date), days, problem (bool), summary (text).
    untrusted: a file someone uploaded (not one from TAK Server's own folder). It is opened in a
    separate helper process that is stopped if it takes longer than UNTRUSTED_TIMEOUT seconds, so a
    file built to take hours to open cannot tie the app up."""
    if not untrusted:
        return _check(data, password)
    try:
        return _worker.call(bytes(data), password or '', UNTRUSTED_TIMEOUT)
    except TimeoutError:
        note = 'took too long to open (built to be slow?); not used'
    except Exception:
        note = 'could not be checked'
    return dict(_finish({'password': UNKNOWN, 'subject': '', 'expires': None, 'days': None, 'note': note}), problem=True)


def _check(data, password):
    password = password or ''
    r = {'password': UNKNOWN, 'subject': '', 'expires': None, 'days': None, 'note': ''}
    try:
        r['password'] = verify_mac(data, password)
    except TooHard as e:
        r['note'] = 'not opened: it %s (normal files use a few thousand)' % e
        return dict(_finish(r), problem=True)
    except Exception:
        r['note'] = 'not a valid .p12 file'
        return _finish(r)
    if r['password'] == WRONG:
        return _finish(r)
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, password.encode('utf-8'))
        certs = ([cert] if cert else []) + list(extra or [])
        if not certs:
            r['note'] = 'no certificates in the file'
            return _finish(r)
        main = cert or next((c for c in certs if not _is_ca(c)), certs[0])
        r['subject'] = _cn(main)
        r['serial'] = '%x' % main.serial_number
        r['certExpires'] = main.not_valid_after_utc.date().isoformat()
        earliest = min(c.not_valid_after_utc for c in certs)
        r['expires'] = earliest.date().isoformat()
        r['days'] = (earliest - datetime.datetime.now(datetime.timezone.utc)).days
        if r['password'] == UNKNOWN:
            r['password'] = OK
    except ValueError:
        if r['password'] == UNKNOWN:
            r['password'] = WRONG
        else:
            r['note'] = 'could not read the certificate details'
    except Exception:
        r['note'] = 'could not read the certificate details'
    return _finish(r)


def _finish(r):
    parts = [{'ok': 'Password OK', 'wrong': 'WRONG PASSWORD'}.get(r['password'], 'Password not checked')]
    if r['expires']:
        parts.append('expires ' + r['expires'] + (
            ' - EXPIRED' if r['days'] < 0 else
            ' - expires in %d day%s' % (r['days'], '' if r['days'] == 1 else 's') if r['days'] <= 30 else ''))
    if r['note']:
        parts.append(r['note'])
    r['summary'] = ' | '.join(parts) + ('  (' + r['subject'] + ')' if r['subject'] else '')
    r['problem'] = r['password'] == WRONG or (r['days'] is not None and r['days'] < 30)
    return r


if __name__ == '__main__':
    _serve()
