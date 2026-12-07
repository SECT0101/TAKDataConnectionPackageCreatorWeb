# SPDX-License-Identifier: AGPL-3.0-or-later
"""Makes a TAK user (client) certificate the way TAK Server's `makeCert.sh client <name>` does:

    a new 2048-bit RSA key, a certificate for CN=<name> signed by the CA in certs/files
    (ca.pem + ca-do-not-share.key, the CA makeCert uses), clientAuth, and in certs/files:
        <name>.pem   the certificate
        <name>.key   the private key (encrypted with the certificate password, as makeCert does)
        <name>.p12   key + certificate + CA, with the certificate password
The subject's other fields (C, ST, L, O, OU) are copied from the CA, as cert-metadata.sh gives
both the same values. New files get the owner and group of ca.pem so TAK's own tools can use them.
"""
import datetime
import os
import re
import secrets

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
RESERVED = re.compile(r'^(admin|webadmin|akadmin|ca|root-ca|takserver.*|truststore.*|fed-.*|adm_.*|ak-outpost-.*|infratak.*|cloudtak-svc.*)$', re.I)
DEFAULT_DAYS = 730
LIFETIMES = (7, 30, 90, 365, 730)   # days a new certificate can be made for (never past the CA)


def lifetime(v):
    try:
        v = int(v)
    except (TypeError, ValueError):
        return DEFAULT_DAYS
    return v if v in LIFETIMES else DEFAULT_DAYS


class CertError(Exception):
    pass


def ca_paths(files_dir):
    return os.path.join(files_dir, 'ca.pem'), os.path.join(files_dir, 'ca-do-not-share.key')


def available(files_dir, password):
    """(True, '') or (False, why)."""
    ca, key = ca_paths(files_dir)
    if not (os.path.isfile(ca) and os.path.isfile(key)):
        return False, 'TAK Server\'s CA files (ca.pem, ca-do-not-share.key) were not found.'
    if not os.access(files_dir, os.W_OK):
        return False, 'TDCPC Web cannot write to TAK Server\'s certificate folder (run the newer installer).'
    try:
        _load_ca(files_dir, password)
    except CertError as e:
        return False, str(e)
    return True, ''


def _load_ca(files_dir, password):
    ca, key = ca_paths(files_dir)
    try:
        with open(ca, 'rb') as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        with open(key, 'rb') as f:
            raw = f.read()
    except OSError as e:
        raise CertError('Cannot read the CA: %s' % e)
    ca_key = None
    for pw in ((password or '').encode(), None):
        try:
            ca_key = serialization.load_pem_private_key(raw, pw)
            break
        except (TypeError, ValueError):
            continue
    if ca_key is None:
        raise CertError('The TAK certificate password does not open the CA key.')
    return ca_cert, ca_key


DEVICE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$')


def file_stem(name, device=''):
    """The file name (without extension) of a certificate: <name>, or <name>-<device> when one user
    has several certificate files (a Fire Stick, a drone controller). The certificate's CN stays
    <name>, so TAK Server still gives it that user's groups."""
    return name + '-' + device if device else name


def check_name(name, device=''):
    """Raises CertError when name / device cannot be a user certificate file made or used here
    (bad characters, or a name TAK Server or infra-TAK uses itself). Returns the file stem."""
    if not NAME_RE.match(name or ''):
        raise CertError('A certificate name is 1-64 letters, digits, dots, dashes or underscores, starting with a letter or digit.')
    if RESERVED.match(name):
        raise CertError('%s is a name TAK Server or infra-TAK uses itself.' % name)
    if device and not DEVICE_RE.match(device):
        raise CertError('A device name is 1-32 letters, digits, dots, dashes or underscores, starting with a letter or digit.')
    stem = file_stem(name, device)
    if device and RESERVED.match(stem):
        raise CertError('%s is a name TAK Server or infra-TAK uses itself.' % stem)
    return stem


def make(files_dir, name, password, days=DEFAULT_DAYS, device=''):
    """Creates <stem>.pem/.key/.p12 with CN=name. Returns the .p12 file name. Raises CertError."""
    stem = check_name(name, device)
    for ext in ('.p12', '.pem', '.key'):
        if os.path.exists(os.path.join(files_dir, stem + ext)):
            raise CertError('A certificate file named %s already exists on the TAK Server%s.' % (
                stem, '' if device else '; give this one a device name (for example firestick)'))
    ca_cert, ca_key = _load_ca(files_dir, password)

    now = datetime.datetime.now(datetime.timezone.utc)
    not_after = min(now + datetime.timedelta(days=days), ca_cert.not_valid_after_utc)
    if not_after <= now + datetime.timedelta(days=1):
        raise CertError('TAK Server\'s CA expires too soon to sign a new certificate.')
    attrs = [a for a in ca_cert.subject if a.oid != NameOID.COMMON_NAME] + [x509.NameAttribute(NameOID.COMMON_NAME, name)]
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name(attrs))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(int.from_bytes(secrets.token_bytes(16), 'big') >> 1)
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=True, key_encipherment=True,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))

    pw = (password or '').encode()
    # 3DES/SHA1 PKCS#12: what older ATAK, iTAK, WinTAK and Windows XP can all open
    enc = (serialization.PrivateFormat.PKCS12.encryption_builder()
           .kdf_rounds(2048).key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
           .hmac_hash(hashes.SHA1()).build(pw)) if pw else serialization.NoEncryption()
    p12 = pkcs12.serialize_key_and_certificates(stem.encode(), key, cert, [ca_cert], enc)
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption())

    ca_stat = os.stat(ca_paths(files_dir)[0])
    written = []
    try:
        for ext, data in (('.pem', cert.public_bytes(serialization.Encoding.PEM)), ('.key', key_pem), ('.p12', p12)):
            path = os.path.join(files_dir, stem + ext)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            written.append(path)
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
            try:
                os.chown(path, ca_stat.st_uid, ca_stat.st_gid)
            except OSError:
                pass
    except OSError as e:
        for path in written:
            try:
                os.unlink(path)
            except OSError:
                pass
        raise CertError('Could not save the certificate: %s' % e)
    return stem + '.p12'
