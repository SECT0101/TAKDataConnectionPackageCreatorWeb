# SPDX-License-Identifier: AGPL-3.0-or-later
"""Download links for packages: a short random code that works for a set number of downloads
(1 to 5) and a set time, then stops. Made for onboarding: a QR code ATAK scans to import the
package, or a short address typed into a device with no camera.

The code is the only key, so it is random (10 characters from 31, about 50 bits), a wrong code
counts against the address that tried it, and nothing about the package shows until a code fits."""

import ipaddress
import json
import os
import secrets
import threading
import time

ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789'   # no 0/o, 1/l/i: easy to type on a TV remote
CODE_LEN = 10
MAX_USES = 5
HOURS = (1, 24, 168)
WINDOW = 600        # wrong tries count for 10 minutes
MAX_WRONG = 200     # wrong tries an address (or IPv6 /64 network) may make in that time: high enough that
                    # phones sharing one address (incident Wi-Fi, carrier CGNAT) are not locked out by a few
                    # typos, and still far too few to guess one of 31^10 codes

_lock = threading.Lock()


def client_key(addr):
    """Who a wrong try counts against: the IPv4 address, or the IPv6 /64 network (one home or phone
    gets a whole /64, so counting single IPv6 addresses would be easy to dodge)."""
    try:
        ip = ipaddress.ip_address((addr or '').split('%')[0])
    except ValueError:
        return addr or '?'
    if ip.version == 6 and ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    if ip.version == 6:
        return str(ipaddress.ip_network('%s/64' % ip, strict=False))
    return str(ip)


def new_code():
    return ''.join(secrets.choice(ALPHABET) for _ in range(CODE_LEN))


class Links:
    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, 'links.json')
        self._bad = {}   # address -> [times of wrong codes]

    def _load(self):
        try:
            with open(self.path) as f:
                return json.load(f)
        except (FileNotFoundError, ValueError):
            return []

    def _save(self, rows):
        tmp = self.path + '.new'
        with open(tmp, 'w') as f:
            json.dump(rows, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def create(self, pid, file_name, uses, hours, user):
        try:
            uses = max(1, min(MAX_USES, int(float(uses or 1))))
        except (TypeError, ValueError, OverflowError):
            uses = 1
        try:
            hours = int(float(hours or 24))
        except (TypeError, ValueError, OverflowError):
            hours = 24
        if hours not in HOURS:
            hours = 24
        with _lock:
            rows = [r for r in self._load() if not self._dead(r, time.time() - 7 * 86400)]
            have = {r['code'] for r in rows}
            code = new_code()
            while code in have:
                code = new_code()
            row = {'code': code, 'pid': pid, 'fileName': file_name, 'maxUses': uses, 'uses': 0,
                   'createdAt': time.time(), 'expiresAt': time.time() + hours * 3600, 'createdBy': user,
                   'cancelled': False, 'downloads': []}
            rows.append(row)
            self._save(rows)
        return row

    @staticmethod
    def _dead(r, now=None):
        now = now or time.time()
        return r.get('cancelled') or r['uses'] >= r['maxUses'] or r['expiresAt'] < now

    def for_package(self, pid):
        return [dict(r, active=not self._dead(r)) for r in self._load() if r['pid'] == pid]

    def cancel(self, code, pid):
        with _lock:
            rows = self._load()
            for r in rows:
                if r['code'] == code and r['pid'] == pid:
                    r['cancelled'] = True
                    self._save(rows)
                    return True
        return False

    def drop_package(self, pid):
        with _lock:
            rows = self._load()
            keep = [r for r in rows if r['pid'] != pid]
            if len(keep) != len(rows):
                self._save(keep)

    def wrong(self, addr, kind='dl'):
        """Counts a wrong key against an address; download codes and kiosk links count apart."""
        with _lock:
            self._note_bad(addr, kind)

    def _note_bad(self, addr, kind='dl'):
        now = time.time()
        if len(self._bad) > 20000:   # keep the table small: drop addresses with no recent wrong tries
            self._bad = {k: v for k, v in self._bad.items() if v and now - v[-1] < WINDOW}
        k = (kind, client_key(addr))
        self._bad[k] = [t for t in self._bad.get(k, []) if now - t < WINDOW][-(MAX_WRONG + 10):] + [now]

    def blocked(self, addr, kind='dl'):
        now = time.time()
        k = (kind, client_key(addr))
        with _lock:
            hits = [t for t in self._bad.get(k, []) if now - t < WINDOW]
            if hits:
                self._bad[k] = hits
            else:
                self._bad.pop(k, None)
        return len(hits) >= MAX_WRONG

    def take(self, code, addr, agent, count=True):
        """Uses one download of a live code (count=False only checks it, for HEAD). Returns the
        link, or None (and counts a wrong try)."""
        with _lock:
            rows = self._load()
            r = next((x for x in rows if secrets.compare_digest(x['code'], code or '')), None) \
                if code and len(code) == CODE_LEN else None
            if not r or self._dead(r):
                self._note_bad(addr)
                return None
            if not count:
                return r
            r['uses'] += 1
            r['downloads'].append({'at': time.time(), 'from': addr, 'agent': (agent or '')[:120]})
            self._save(rows)
            return r
