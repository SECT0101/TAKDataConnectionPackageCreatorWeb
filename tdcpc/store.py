# SPDX-License-Identifier: AGPL-3.0-or-later
"""Everything TDCPC Web keeps on disk, under one data folder (/data in the container):

    files/<sha256>          uploaded certificates and files (content-addressed)
    profiles/<id>.json      saved setups (passwords are never saved)
    packages/<id>.zip       built packages, plus <id>.json with who/when/published
    settings.json           app settings (how long to keep packages)
    tmp/                    uploads in progress and packages being built
"""
import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import zipfile
import tempfile
import threading
import time

_ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,64}$')
_SHA_RE = re.compile(r'^[0-9a-f]{64}$')
_lock = threading.Lock()

DEFAULT_SETTINGS = {
    'retention': 'days',      # 'none' = don't keep, 'days' = keep N days, 'forever' = until deleted
    'retentionDays': 30,
}


def now_iso():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def new_id():
    return secrets.token_urlsafe(12)


def _write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _read_json(path, default=None):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


class Store:
    def __init__(self, root, tak_files_dir=None):
        self.root = root
        self.tak_files_dir = tak_files_dir
        for d in ('files', 'profiles', 'packages', 'tmp'):
            os.makedirs(os.path.join(root, d), mode=0o700, exist_ok=True)

    # ---------------- file references ----------------
    # "u:<sha256>"  an uploaded file
    # "tak:<name>"  a certificate in TAK Server's certs/files folder (read live, never copied)

    def _path(self, ref):
        if not isinstance(ref, str):
            return None
        if ref.startswith('u:') and _SHA_RE.match(ref[2:]):
            return os.path.join(self.root, 'files', ref[2:])
        if ref.startswith('tak:') and self.tak_files_dir:
            name = ref[4:]
            if '/' in name or '\\' in name or name.startswith('.') or not name:
                return None
            return os.path.join(self.tak_files_dir, name)
        return None

    def exists(self, ref):
        p = self._path(ref)
        return bool(p) and os.path.isfile(p)

    def open(self, ref):
        p = self._path(ref)
        if not p:
            raise FileNotFoundError(ref)
        return open(p, 'rb')

    def read(self, ref, limit=64 * 1024 ** 2):
        with self.open(ref) as f:
            return f.read(limit)

    def size(self, ref):
        p = self._path(ref)
        return os.path.getsize(p) if p and os.path.isfile(p) else None

    def put(self, name, fileobj):
        """Stores an upload. Returns {"ref","name","size"}."""
        h = hashlib.sha256()
        fd, tmp = tempfile.mkstemp(dir=os.path.join(self.root, 'tmp'))
        size = 0
        with os.fdopen(fd, 'wb') as out:
            while True:
                chunk = fileobj.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
                size += len(chunk)
        sha = h.hexdigest()
        dest = os.path.join(self.root, 'files', sha)
        if os.path.exists(dest):
            os.unlink(tmp)
            os.utime(dest)
        else:
            os.chmod(tmp, 0o600)
            os.replace(tmp, dest)
        return {'ref': 'u:' + sha, 'name': clean_name(name), 'size': size}

    # ---------------- settings ----------------

    def settings(self):
        s = dict(DEFAULT_SETTINGS)
        s.update(_read_json(os.path.join(self.root, 'settings.json'), {}) or {})
        return s

    def save_settings(self, new):
        s = self.settings()
        if new.get('retention') in ('none', 'days', 'forever'):
            s['retention'] = new['retention']
        if 'retentionDays' in new:
            try:
                s['retentionDays'] = max(1, min(3650, int(new['retentionDays'])))
            except (TypeError, ValueError):
                pass
        _write_json(os.path.join(self.root, 'settings.json'), s)
        return s

    # ---------------- profiles ----------------

    def _all_profiles(self):
        out = []
        for fn in os.listdir(os.path.join(self.root, 'profiles')):
            if fn.endswith('.json'):
                p = _read_json(os.path.join(self.root, 'profiles', fn))
                if p:
                    out.append(p)
        return out

    def list_profiles(self, user):
        """The user's own profiles plus those other admins shared with them."""
        out = []
        for p in self._all_profiles():
            mine = p.get('savedBy') == user
            if mine or user in (p.get('sharedWith') or []):
                out.append({'id': p['id'], 'name': p.get('name'), 'savedBy': p.get('savedBy'), 'savedAt': p.get('savedAt'),
                            'mine': mine, 'sharedWith': (p.get('sharedWith') or []) if mine else []})
        return sorted(out, key=lambda p: (not p['mine'], (p['name'] or '').lower()))

    def get_profile(self, pid, user):
        if not _ID_RE.match(pid or ''):
            return None
        p = _read_json(os.path.join(self.root, 'profiles', pid + '.json'))
        if not p or (p.get('savedBy') != user and user not in (p.get('sharedWith') or [])):
            return None
        return p

    def save_profile(self, name, config, user):
        with _lock:
            # the same name replaces the user's own profile of that name (never someone else's)
            old = next((p for p in self._all_profiles()
                        if p.get('savedBy') == user and (p.get('name') or '').lower() == name.lower()), None)
            pid = old['id'] if old else new_id()
            prof = {'id': pid, 'name': name, 'savedBy': user, 'savedAt': now_iso(),
                    'sharedWith': (old or {}).get('sharedWith') or [], 'config': strip_passwords(config)}
            _write_json(os.path.join(self.root, 'profiles', pid + '.json'), prof)
            return prof

    def share_profile(self, pid, user, users):
        with _lock:
            p = self.get_profile(pid, user)
            if not p or p.get('savedBy') != user:
                return None
            p['sharedWith'] = clean_users(users, user)
            _write_json(os.path.join(self.root, 'profiles', pid + '.json'), p)
            return p

    def delete_profile(self, pid, user):
        p = self.get_profile(pid, user)
        if p and p.get('savedBy') == user:
            try:
                os.unlink(os.path.join(self.root, 'profiles', pid + '.json'))
            except FileNotFoundError:
                pass
            return True
        return False

    # ---------------- people who have used TDCPC Web ----------------

    def seen(self, user):
        """Remembers who has signed in, so they can be offered when sharing."""
        path = os.path.join(self.root, 'users.json')
        users = _read_json(path, {}) or {}
        last = users.get(user)
        if last and time.time() - last < 3600:
            return
        with _lock:
            users = _read_json(path, {}) or {}
            users[user] = time.time()
            _write_json(path, users)

    def known_users(self):
        return sorted((_read_json(os.path.join(self.root, 'users.json'), {}) or {}).keys(), key=str.lower)

    # ---------------- packages ----------------

    def new_package_file(self):
        fd, tmp = tempfile.mkstemp(dir=os.path.join(self.root, 'tmp'), suffix='.zip')
        return fd, tmp

    def add_package(self, tmp_path, name, user, kind='package', extra=None, file_name=None):
        pid = new_id()
        dest = os.path.join(self.root, 'packages', pid + '.zip')
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
        meta = {'id': pid, 'name': name, 'fileName': file_name or (safe_file_name(name) + '.zip'), 'builtBy': user,
                'builtAt': now_iso(), 'size': os.path.getsize(dest), 'kind': kind,
                'temporary': self.settings()['retention'] == 'none', 'published': None, 'sharedWith': []}
        meta.update(extra or {})
        _write_json(os.path.join(self.root, 'packages', pid + '.json'), meta)
        return meta

    def package_meta(self, pid, user=None):
        """The package's details; with a user, only if that user built it or it was shared with them."""
        if not _ID_RE.match(pid or ''):
            return None
        m = _read_json(os.path.join(self.root, 'packages', pid + '.json'))
        if m and user is not None and m.get('builtBy') != user and user not in (m.get('sharedWith') or []):
            return None
        return m

    def update_package(self, pid, **changes):
        with _lock:
            meta = self.package_meta(pid)
            if meta:
                meta.update(changes)
                _write_json(os.path.join(self.root, 'packages', pid + '.json'), meta)
            return meta

    def share_package(self, pid, user, users):
        m = self.package_meta(pid, user)
        if not m or m.get('builtBy') != user:
            return None
        return self.update_package(pid, sharedWith=clean_users(users, user))

    def package_path(self, pid):
        if not _ID_RE.match(pid or ''):
            return None
        p = os.path.join(self.root, 'packages', pid + '.zip')
        return p if os.path.isfile(p) else None

    def list_packages(self, user):
        """The user's own kept packages plus those other admins shared with them."""
        out = []
        for fn in os.listdir(os.path.join(self.root, 'packages')):
            if fn.endswith('.json'):
                m = _read_json(os.path.join(self.root, 'packages', fn))
                if not m or (m.get('temporary') and (m.get('keepUntil') or 0) < time.time()) or not self.package_path(m['id']):
                    continue
                mine = m.get('builtBy') == user
                if mine or user in (m.get('sharedWith') or []):
                    m['mine'] = mine
                    if not mine:
                        m['sharedWith'] = []
                    out.append(m)
        return sorted(out, key=lambda m: m.get('builtAt') or '', reverse=True)

    def all_packages(self):
        """Every kept package of every admin (for certificate use; not for showing contents)."""
        out = []
        for fn in os.listdir(os.path.join(self.root, 'packages')):
            if fn.endswith('.json'):
                m = _read_json(os.path.join(self.root, 'packages', fn))
                if m and not m.get('temporary') and self.package_path(m['id']):
                    out.append(m)
        return out

    def swap_file_in_package(self, pid, old_bytes, new_bytes):
        """Puts new_bytes in place of every file in the package zip that holds exactly old_bytes
        (a renewed certificate). Returns True when something was replaced."""
        src = self.package_path(pid)
        if not src:
            return False
        fd, tmp = self.new_package_file()
        found = False
        try:
            with os.fdopen(fd, 'wb') as out, zipfile.ZipFile(src) as zin, \
                    zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
                for info in zin.infolist():
                    with zin.open(info) as f:
                        data = f.read() if info.file_size <= 64 * 1024 ** 2 else None
                    if data is not None and data == old_bytes:
                        data, found = new_bytes, True
                    if data is None:
                        with zin.open(info) as f, zout.open(info, 'w') as w:
                            shutil.copyfileobj(f, w, 1024 * 1024)
                    else:
                        zout.writestr(info, data)
            if found:
                os.chmod(tmp, 0o600)
                os.replace(tmp, src)
                self.update_package(pid, size=os.path.getsize(src))
            return found
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def delete_package(self, pid, user=None):
        if not _ID_RE.match(pid or ''):
            return False
        if user is not None:
            m = self.package_meta(pid, user)
            if not m or m.get('builtBy') != user:
                return False
        for ext in ('.zip', '.json'):
            try:
                os.unlink(os.path.join(self.root, 'packages', pid + ext))
            except FileNotFoundError:
                pass
        return True

    # ---------------- clean-up ----------------

    def cleanup(self):
        """Deletes packages past the retention time, temporary packages after an hour,
        uploads nothing refers to after 7 days, and stale temp files."""
        s = self.settings()
        now = time.time()
        for fn in os.listdir(os.path.join(self.root, 'packages')):
            if not fn.endswith('.json'):
                continue
            pid = fn[:-5]
            meta = _read_json(os.path.join(self.root, 'packages', fn)) or {}
            p = os.path.join(self.root, 'packages', fn)
            age_days = (now - os.path.getmtime(p)) / 86400.0
            if (meta.get('keepUntil') or 0) > now:
                continue   # a download link still points at it
            if meta.get('temporary') or s['retention'] == 'none':
                if age_days > 1 / 24.0:
                    self.delete_package(pid)
            elif s['retention'] == 'days' and age_days > s['retentionDays']:
                self.delete_package(pid)
        used = set()
        for fn in os.listdir(os.path.join(self.root, 'profiles')):
            prof = _read_json(os.path.join(self.root, 'profiles', fn)) or {}
            used.update(re.findall(r'"u:([0-9a-f]{64})"', json.dumps(prof)))
        for fn in os.listdir(os.path.join(self.root, 'files')):
            p = os.path.join(self.root, 'files', fn)
            if fn not in used and now - os.path.getmtime(p) > 7 * 86400:
                os.unlink(p)
        # what a restore set aside (old packages with certificates and passwords, the old admin
        # list): kept 14 days to undo a restore, then removed like everything else
        for fn in os.listdir(self.root):
            p = os.path.join(self.root, fn)
            if fn.startswith('pre-restore-') and os.path.isdir(p) and not os.path.islink(p) \
                    and now - os.path.getmtime(p) > 14 * 86400:
                shutil.rmtree(p, ignore_errors=True)
        tmpd = os.path.join(self.root, 'tmp')
        for fn in os.listdir(tmpd):
            p = os.path.join(tmpd, fn)
            if now - os.path.getmtime(p) > 6 * 3600:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    os.unlink(p)


def clean_users(users, owner):
    """Share list: known-looking user names, not the owner, no duplicates."""
    out = []
    for u in users or []:
        u = str(u).strip()[:150]
        if u and u != owner and u not in out and all(c >= ' ' for c in u):
            out.append(u)
    return out


def clean_name(name):
    name = os.path.basename((name or '').replace('\\', '/')).strip()
    name = ''.join(c for c in name if c >= ' ' and c not in '<>:"|?*')
    return name[:200] or 'file'


def safe_file_name(name):
    """A download file name: letters, digits, spaces, . _ - only."""
    s = re.sub(r'[^\w .\-]+', '_', name or '', flags=re.UNICODE).strip(' ._')
    return s[:150] or 'DataPackage'


def strip_passwords(config):
    """Profiles never keep passwords (same rule as TDCPC for Windows)."""
    import copy
    c = copy.deepcopy(config or {})
    # TAK_PASSWORD is a marker for "the TAK Server certificate password", not a password,
    # so it is kept: a profile that uses the server's certificates still works after loading.
    for s in c.get('servers') or []:
        for k in ('caPassword', 'clientPassword', 'enrollPassword'):
            if k in s and s[k] != TAK_PASSWORD:
                s[k] = ''
    for r in c.get('batch') or []:
        if 'password' in r and r['password'] != TAK_PASSWORD:
            r['password'] = ''
    return c


TAK_PASSWORD = '@@TAKSERVER@@'
