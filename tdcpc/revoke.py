# SPDX-License-Identifier: AGPL-3.0-or-later
"""Revoking the certificate files on the TAK Server (the ones makeCert.sh or TDCPC Web made).

TAK Server checks a client certificate against the certificate revocation list (CRL) of the CA that
signed it, named in CoreConfig.xml (<crl crlFile=...> in <tls>), and reads that list when it starts.
So a revoke goes in two steps: the certificate is put on the list right away (its files leave the
certificate folder), and it takes effect when TAK Server restarts ("Apply revocations").

The list is signed with TAK Server's CA, keeps every entry an earlier list had, and is valid until
the CA itself expires, so it never goes stale and locks every device out."""

import datetime
import json
import os
import re
import shutil
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from . import certmaker


class RevokeError(Exception):
    pass


# One change at a time to the revocation list and the revoke records (the app runs several threads):
# two revokes at once must never leave one serial out of the list.
LOCK = threading.RLock()


def ca_name(files_dir):
    with open(certmaker.ca_paths(files_dir)[0], 'rb') as f:
        ca = x509.load_pem_x509_certificate(f.read())
    names = ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    name = names[0].value if names else 'ca'
    # it becomes a file name here and in CoreConfig.xml (the host helper checks the same way)
    if not re.match(r'^[A-Za-z0-9][A-Za-z0-9._ -]{0,99}$', name):
        raise RevokeError('The CA name in ca.pem (%r) has characters that cannot be used in a file name.' % name[:40])
    return name


def crl_path(files_dir):
    """<CA name>.crl next to the CA, where makeCert.sh ca puts it."""
    return os.path.join(files_dir, ca_name(files_dir) + '.crl')


def read_crl(path, ca_cert):
    """The revoked entries of an existing list for this CA: {serial: revocation date}, and its number."""
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except FileNotFoundError:
        return {}, 0
    try:
        crl = x509.load_pem_x509_crl(data) if b'-----BEGIN' in data else x509.load_der_x509_crl(data)
    except ValueError as e:
        raise RevokeError('%s is not a revocation list TDCPC Web can read: %s' % (os.path.basename(path), e))
    if crl.issuer != ca_cert.subject:
        raise RevokeError('%s belongs to another CA; nothing was changed.' % os.path.basename(path))
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        number = 0
    return {r.serial_number: r.revocation_date_utc for r in crl}, number


def write_crl(files_dir, password, add=(), remove=()):
    """Rewrites the CA's revocation list with serials added / removed. Returns its path."""
    with LOCK:
        return _write_crl(files_dir, password, add, remove)


def _write_crl(files_dir, password, add=(), remove=()):
    ca_cert, ca_key = certmaker._load_ca(files_dir, password)
    path = crl_path(files_dir)
    entries, number = read_crl(path, ca_cert)
    now = datetime.datetime.now(datetime.timezone.utc)
    for s in add:
        entries.setdefault(int(s), now)
    for s in remove:
        entries.pop(int(s), None)
    b = (x509.CertificateRevocationListBuilder()
         .issuer_name(ca_cert.subject)
         .last_update(now - datetime.timedelta(minutes=5))
         .next_update(ca_cert.not_valid_after_utc)
         .add_extension(x509.CRLNumber(number + 1), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))
    for serial, when in sorted(entries.items()):
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(serial)
                                      .revocation_date(when).build())
    crl = b.sign(ca_key, hashes.SHA256())
    if not crl.is_signature_valid(ca_key.public_key()):
        raise RevokeError('The new revocation list did not verify; nothing was changed.')
    data = crl.public_bytes(serialization.Encoding.PEM)
    if os.path.exists(path):
        backups = os.path.join(files_dir, 'revoked')
        os.makedirs(backups, mode=0o700, exist_ok=True)
        shutil.copy2(path, os.path.join(backups, os.path.basename(path) + '.%d.bak' % int(time.time())))
    tmp = path + '.tdcpc-new'
    try:
        if os.path.lexists(tmp):   # left behind by a failed try: it may belong to TAK's account
            os.unlink(tmp)
        with open(tmp, 'wb') as f:
            f.write(data)
        # mode first: once the file belongs to TAK Server's account, the container (no CAP_FOWNER)
        # may not change its mode anymore
        os.chmod(tmp, 0o644)
        st = os.stat(certmaker.ca_paths(files_dir)[0])
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
        os.replace(tmp, path)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise RevokeError('Could not write the revocation list %s: %s' % (os.path.basename(path), e))
    return path


def cert_of(p12_bytes, password):
    try:
        _, cert, _ = pkcs12.load_key_and_certificates(p12_bytes, (password or '').encode() or None)
    except ValueError as e:
        raise RevokeError('Cannot open the certificate file: %s' % e)
    if cert is None:
        raise RevokeError('The file holds no certificate.')
    return cert


class Revocations:
    """data/revocations.json: [{serial, cn, file, fingerprint, revokedAt, by, applied, fileEntry}]."""

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, 'revocations.json')

    def all(self):
        try:
            with open(self.path) as f:
                return json.load(f)
        except (FileNotFoundError, ValueError):
            return []

    def save(self, rows):
        tmp = self.path + '.new'
        with open(tmp, 'w') as f:
            json.dump(rows, f, indent=1)
        os.replace(tmp, self.path)

    def pending(self):
        return [r for r in self.all() if not r.get('applied')]

    def mark_applied(self, since):
        with LOCK:
            self._mark_applied(since)

    def _mark_applied(self, since):
        rows = self.all()
        changed = False
        for r in rows:
            if not r.get('applied') and r.get('revokedAt', 0) <= since:
                r['applied'] = since
                changed = True
        if changed:
            self.save(rows)


def move_files(files_dir, stem, back=False, names=None, tag=''):
    """Moves <stem>.p12/.pem/.key into files/revoked, or back (names: what the revoke moved them to).
    A name used again after an earlier revoke (a person onboarded again) is never blocked: the files
    then go to revoked/<stem>.<tag><ext>. Returns the names in revoked/ (or the names moved back)."""
    rdir = os.path.join(files_dir, 'revoked')
    moved = []
    if back:
        for n in names or [stem + ext for ext in ('.p12', '.pem', '.key', '.csr')]:
            n = os.path.basename(n)
            ext = os.path.splitext(n)[1]
            src, dst = os.path.join(rdir, n), os.path.join(files_dir, stem + ext)
            if not (n.startswith(stem + '.') and ext in ('.p12', '.pem', '.key', '.csr')):
                continue
            if os.path.isfile(src) and not os.path.islink(src):
                if os.path.exists(dst):
                    raise RevokeError('%s is already on the TAK Server again; it cannot be put back.' % (stem + ext))
                os.replace(src, dst)
                moved.append(stem + ext)
        return moved
    os.makedirs(rdir, mode=0o700, exist_ok=True)
    tag = tag or time.strftime('%Y%m%d-%H%M%S')
    for ext in ('.p12', '.pem', '.key', '.csr'):
        src = os.path.join(files_dir, stem + ext)
        if os.path.isfile(src) and not os.path.islink(src):
            dst = os.path.join(rdir, stem + ext)
            i = 1
            while os.path.lexists(dst):
                dst = os.path.join(rdir, '%s.%s%s%s' % (stem, tag, '' if i == 1 else '-%d' % i, ext))
                i += 1
            os.replace(src, dst)
            moved.append(os.path.basename(dst))
    return moved
