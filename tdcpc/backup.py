# SPDX-License-Identifier: AGPL-3.0-or-later
"""Backup and restore of TDCPC Web's own data: saved profiles and the files they use, settings,
admin accounts (own sign-in), revocation records, download links, the audit log and, if wanted,
the built packages. TAK Server's certificate files and user file are not in it (they belong to
TAK Server's own backup).

A backup holds certificates and package passwords, so it is always encrypted with a password:
scrypt makes the key, the zip is sealed in 1 MiB AES-256-GCM chunks (each chunk's number and
whether it is the last one are authenticated, so chunks cannot be cut off, swapped or reordered)."""

import io
import json
import os
import shutil
import struct
import tempfile
import time
import zipfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b'TDCPCBK1'
CHUNK = 1024 * 1024
ITEMS = ('profiles', 'files', 'settings.json', 'admins.json', 'users.json', 'revocations.json', 'links.json', 'audit.log',
         'issued.json', 'presets.json', 'kiosks.json')
# not in backups made before these were added: a restore of such a backup leaves the ones here alone
LATER_ITEMS = ('issued.json', 'presets.json', 'kiosks.json')
PACKAGES = 'packages'


class BackupError(Exception):
    pass


def _key(password, salt):
    if len(password or '') < 12:
        raise BackupError('The backup password needs at least 12 characters.')
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(password.encode('utf-8'))


def _aad(i, last):
    return MAGIC + struct.pack('>IB', i, 1 if last else 0)


def make(data_dir, password, with_packages, version):
    """Writes an encrypted backup to a temporary file and returns its path."""
    salt = os.urandom(16)
    key = AESGCM(_key(password, salt))
    tmpd = os.path.join(data_dir, 'tmp')
    fd, zpath = tempfile.mkstemp(dir=tmpd, suffix='.zip')
    with os.fdopen(fd, 'wb') as f, zipfile.ZipFile(f, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as z:
        z.writestr('tdcpc-backup.json', json.dumps({'version': version, 'made': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                                                   'packages': bool(with_packages), 'hasLaterItems': True}))
        for item in ITEMS + ((PACKAGES,) if with_packages else ()):
            p = os.path.join(data_dir, item)
            if os.path.isfile(p):
                z.write(p, item)
            elif os.path.isdir(p):
                for root, _, names in os.walk(p):
                    for n in sorted(names):
                        full = os.path.join(root, n)
                        if os.path.isfile(full) and not os.path.islink(full):
                            z.write(full, os.path.relpath(full, data_dir).replace(os.sep, '/'))
    fd, out = tempfile.mkstemp(dir=tmpd, suffix='.tdcpc-backup')
    try:
        with open(zpath, 'rb') as src, os.fdopen(fd, 'wb') as dst:
            dst.write(MAGIC + salt)
            prefix = os.urandom(8)
            i, chunk = 0, src.read(CHUNK)
            while True:
                nxt = src.read(CHUNK)
                last = not nxt
                ct = key.encrypt(prefix + struct.pack('>I', i), chunk, _aad(i, last))
                dst.write(struct.pack('>I', len(ct)) + ct)
                if last:
                    break
                i, chunk = i + 1, nxt
            dst.write(prefix)   # the nonce prefix goes last: it is read before decrypting
    finally:
        os.unlink(zpath)
    return out


def _decrypt(path, password, out_path):
    with open(path, 'rb') as f:
        head = f.read(24)
        if len(head) < 24 or head[:8] != MAGIC:
            raise BackupError('This is not a TDCPC Web backup.')
        key = AESGCM(_key(password, head[8:24]))
        f.seek(-8, os.SEEK_END)
        end = f.tell()
        prefix = f.read(8)
        f.seek(24)
        i = 0
        with open(out_path, 'wb') as out:
            while True:
                if f.tell() >= end:
                    raise BackupError('The backup file is cut off.')
                (n,) = struct.unpack('>I', f.read(4))
                ct = f.read(n)
                last = f.tell() == end
                try:
                    out.write(key.decrypt(prefix + struct.pack('>I', i), ct, _aad(i, last)))
                except Exception:
                    raise BackupError('Wrong password, or the backup file is damaged.')
                if last:
                    return
                i += 1


def restore(data_dir, upload_path, password):
    """Replaces TDCPC Web's data with the backup's. What was there goes to data/pre-restore-<time>.
    Returns the backup's details."""
    tmpd = os.path.join(data_dir, 'tmp')
    fd, zpath = tempfile.mkstemp(dir=tmpd, suffix='.zip')
    os.close(fd)
    try:
        _decrypt(upload_path, password, zpath)
        with zipfile.ZipFile(zpath) as z:
            names = z.namelist()
            if 'tdcpc-backup.json' not in names:
                raise BackupError('This backup has no description file.')
            info = json.loads(z.read('tdcpc-backup.json'))
            top = set(ITEMS) | {PACKAGES}
            for n in names:
                parts = n.split('/')
                if n == 'tdcpc-backup.json':
                    continue
                if n.startswith('/') or '..' in parts or '\\' in n or parts[0] not in top:
                    raise BackupError('The backup holds an unexpected file: %s' % n)
            keep = os.path.join(data_dir, 'pre-restore-' + time.strftime('%Y%m%d-%H%M%S'))
            os.makedirs(keep, mode=0o700)
            in_backup = {n.split('/')[0] for n in names}
            for item in ITEMS + ((PACKAGES,) if info.get('packages') else ()):
                if item in LATER_ITEMS and item not in in_backup and not info.get('hasLaterItems'):
                    continue
                p = os.path.join(data_dir, item)
                if os.path.exists(p):
                    shutil.move(p, os.path.join(keep, item))
            for n in names:
                if n == 'tdcpc-backup.json' or n.endswith('/'):
                    continue
                dest = os.path.join(data_dir, *n.split('/'))
                os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
                with z.open(n) as src, open(dest, 'wb') as dst:
                    shutil.copyfileobj(src, dst, 1024 * 1024)
                os.chmod(dest, 0o600)
            for d in ('files', 'profiles', 'packages'):
                os.makedirs(os.path.join(data_dir, d), mode=0o700, exist_ok=True)
            info['keptIn'] = os.path.basename(keep)
            return info
    except zipfile.BadZipFile:
        raise BackupError('The backup is damaged.')
    finally:
        if os.path.exists(zpath):
            os.unlink(zpath)
