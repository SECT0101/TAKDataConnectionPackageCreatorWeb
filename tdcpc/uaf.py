# SPDX-License-Identifier: AGPL-3.0-or-later
"""TAK Server groups and role of a certificate, kept in TAK Server's own user file.

On a TAK Server without LDAP, a client certificate's groups and role live in
/opt/tak/UserAuthenticationFile.xml, the file `java -jar UserManager.jar certmod` edits:

    <UserAuthenticationFile xmlns="http://bbn.com/marti/xml/bindings">
      <User identifier="ALPHA-1" fingerprint="AB:CD:..." role="ROLE_ANONYMOUS" passwordHashed="false">
        <groupList>Blue</groupList>
        <groupListIN>Read-only channel</groupListIN>     (optional, in-only)
        <groupListOUT>Send-only channel</groupListOUT>   (optional, out-only)
      </User>
    </UserAuthenticationFile>

Entries are matched by certificate fingerprint (SHA-256, upper-case hex with colons, as certmod
writes it). This module changes only <groupList> and role of that one entry (it adds the entry if
the certificate has none), keeps everything else as it is, and saves a backup copy first.
"""
import hashlib
import os
import re
import shutil
import threading
import time
import xml.etree.ElementTree as ET

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

NS = 'http://bbn.com/marti/xml/bindings'
ADMIN, USER = 'ROLE_ADMIN', 'ROLE_ANONYMOUS'
_LOCK = threading.RLock()
_GROUP_RE = re.compile(r'^[^<>&"\x00-\x1f]{1,100}$')


class UafError(Exception):
    pass


def cert_info(p12_bytes, password):
    """(CN, fingerprint) of the client certificate in a .p12."""
    try:
        _, cert, _ = pkcs12.load_key_and_certificates(p12_bytes, (password or '').encode())
    except Exception:
        raise UafError('Cannot open the certificate with the TAK Server certificate password.')
    if cert is None:
        raise UafError('The file holds no client certificate.')
    attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    cn = attrs[0].value if attrs else ''
    digest = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest().upper()
    return cn, ':'.join(digest[i:i + 2] for i in range(0, len(digest), 2))


class UserFile:
    def __init__(self, path, backup_dir):
        self.path = path
        self.backup_dir = backup_dir

    @property
    def available(self):
        return os.path.isfile(self.path) and os.access(self.path, os.W_OK)

    @property
    def readable(self):
        return os.path.isfile(self.path) and os.access(self.path, os.R_OK)

    def _load(self):
        try:
            tree = ET.parse(self.path)
        except (OSError, ET.ParseError) as e:
            raise UafError('Cannot read UserAuthenticationFile.xml: %s' % e)
        return tree

    @staticmethod
    def _tag(el):
        return el.tag.rsplit('}', 1)[-1]

    def _find(self, root, fingerprint, cn):
        users = [u for u in root if self._tag(u) == 'User']
        hit = next((u for u in users if (u.get('fingerprint') or '').upper() == fingerprint), None)
        return hit

    def state(self, fingerprint, cn, all_groups=()):
        root = self._load().getroot()
        u = self._find(root, fingerprint, cn)
        known = set(all_groups)
        for x in root.iter():
            if self._tag(x) in ('groupList', 'groupListIN', 'groupListOUT') and x.text:
                known.add(x.text.strip())
        known -= {'__ANON__', 'ROLE_ADMIN'}
        st = {'cn': cn, 'user': u is not None, 'protected': False, 'groups': [], 'admin': False,
              'inOnly': [], 'outOnly': [], 'channels': sorted(known, key=str.lower)}
        if u is not None:
            st['dirs'] = {}
            for g in u:
                t = self._tag(g)
                if t in ('groupList', 'groupListIN', 'groupListOUT') and g.text and g.text.strip():
                    st['dirs'][g.text.strip()] = {'groupList': 'both', 'groupListIN': 'in', 'groupListOUT': 'out'}[t]
            st['groups'] = sorted(st['dirs'], key=str.lower)
            st['inOnly'] = sorted({g.text.strip() for g in u if self._tag(g) == 'groupListIN' and g.text}, key=str.lower)
            st['outOnly'] = sorted({g.text.strip() for g in u if self._tag(g) == 'groupListOUT' and g.text}, key=str.lower)
            st['admin'] = u.get('role') == ADMIN
        return st

    def apply(self, fingerprint, cn, groups, admin):
        """groups: list of names (both directions) or {name: 'both'|'in'|'out'}."""
        with _LOCK:   # read, change and write as one step: two edits at once must not lose one
            return self._apply(fingerprint, cn, groups, admin)

    def _apply(self, fingerprint, cn, groups, admin):
        if isinstance(groups, dict):
            dirs = {k.strip(): v for k, v in groups.items() if k and k.strip() and v in ('both', 'in', 'out')}
        else:
            dirs = {g.strip(): None for g in groups or [] if g and g.strip()}   # None: keep its direction
        dirs = {k: v for k, v in dirs.items() if k.upper() != ADMIN}   # the role is given with admin, never as a group
        groups = sorted(dirs, key=str.lower)
        bad = [g for g in groups if not _GROUP_RE.match(g)]
        if bad:
            raise UafError('Group names cannot hold < > & " or control characters: ' + ', '.join(bad))
        tree = self._load()
        root = tree.getroot()
        ns = root.tag[1:].split('}')[0] if root.tag.startswith('{') else ''
        q = (lambda t: '{%s}%s' % (ns, t)) if ns else (lambda t: t)
        u = self._find(root, fingerprint, cn)
        before = {}
        tagdir = {'groupList': 'both', 'groupListIN': 'in', 'groupListOUT': 'out'}
        if u is None:
            u = ET.SubElement(root, q('User'), {'identifier': cn, 'fingerprint': fingerprint,
                                                'passwordHashed': 'false', 'role': USER})
        else:
            for g in [g for g in u if self._tag(g) in tagdir]:
                if g.text and g.text.strip():
                    before[g.text.strip()] = tagdir[self._tag(g)]
                u.remove(g)
        dirs = {g: d or before.get(g, 'both') for g, d in dirs.items()}
        was_admin = u.get('role') == ADMIN
        u.set('role', ADMIN if admin else USER)
        # the order UserManager certmod writes: groupList, then groupListIN, then groupListOUT
        for tag, d in (('groupList', 'both'), ('groupListIN', 'in'), ('groupListOUT', 'out')):
            for name in groups:
                if dirs[name] == d:
                    el = ET.SubElement(u, q(tag))
                    el.text = name
        self._save(tree, ns)
        return {'added': sorted(g for g in groups if before.get(g) != dirs[g]),
                'removed': sorted(g for g in before if g not in dirs),
                'role': None if was_admin == bool(admin) else ('admin' if admin else 'user')}

    def remove(self, fingerprint):
        """Takes a certificate's entry out of the file (its groups then come from LDAP only).
        Returns True when there was one."""
        with _LOCK:
            return self._remove(fingerprint)

    def _remove(self, fingerprint):
        tree = self._load()
        root = tree.getroot()
        ns = root.tag[1:].split('}')[0] if root.tag.startswith('{') else ''
        u = self._find(root, (fingerprint or '').upper(), None)
        if u is None:
            return False
        root.remove(u)
        self._save(tree, ns)
        return True

    def _save(self, tree, ns):
        os.makedirs(self.backup_dir, mode=0o700, exist_ok=True)
        stamp = time.strftime('%Y%m%d-%H%M%S') + '-%06d' % (int(time.time() * 1e6) % 1000000)
        shutil.copy2(self.path, os.path.join(self.backup_dir, 'UserAuthenticationFile.xml.%s' % stamp))
        olds = sorted(f for f in os.listdir(self.backup_dir) if f.startswith('UserAuthenticationFile.xml.'))
        for f in olds[:-20]:   # keep the last 20 copies
            os.unlink(os.path.join(self.backup_dir, f))
        if ns:
            ET.register_namespace('', ns)
        ET.indent(tree, '    ')
        data = ET.tostring(tree.getroot(), encoding='UTF-8', xml_declaration=True)
        # written in place: the file is bind-mounted, and TAK Server watches this exact file
        with open(self.path, 'r+b') as f:
            f.seek(0)
            f.write(data + b'\n')
            f.truncate()


def fingerprint_from_hash(h):
    """TAK Server's certificate hash (SHA-256 hex) in UserManager's fingerprint form."""
    h = re.sub(r'[^0-9A-Fa-f]', '', h or '').upper()
    return ':'.join(h[i:i + 2] for i in range(0, len(h), 2)) if len(h) == 64 else ''


def find_entry(userfile, fingerprint=None, name=None):
    """The file's entry for a certificate fingerprint (preferred) or user name, or None."""
    es = entries(userfile)
    if fingerprint:
        hit = next((e for e in es if e['fingerprint'] == fingerprint.upper()), None)
        if hit:
            return hit
    if name:
        return next((e for e in es if e['name'].lower() == name.lower()), None)
    return None


def entries(userfile):
    """Certificate users in the file: [{'name', 'fingerprint', 'groups', 'admin'}]."""
    try:
        root = userfile._load().getroot()
    except UafError:
        return []
    out = []
    for u in root:
        if UserFile._tag(u) != 'User' or not u.get('fingerprint'):
            continue
        dirs = {}
        for g in u:
            t = UserFile._tag(g)
            if t in ('groupList', 'groupListIN', 'groupListOUT') and g.text and g.text.strip():
                dirs[g.text.strip()] = {'groupList': 'both', 'groupListIN': 'in', 'groupListOUT': 'out'}[t]
        out.append({'name': u.get('identifier') or '', 'fingerprint': u.get('fingerprint').upper(),
                    'groups': sorted(dirs, key=str.lower), 'dirs': dirs, 'admin': u.get('role') == ADMIN})
    return out
