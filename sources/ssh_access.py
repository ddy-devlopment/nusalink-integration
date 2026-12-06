"""Password-lock ownership checks; suspend must not falsify vendor expiry."""
import hashlib
import hmac
from pathlib import Path


def shadow_hash(username, root=Path('/')):
    rows = [line.split(':') for line in (root / 'etc/shadow').read_text().splitlines() if line.split(':')[0] == username]
    if len(rows) != 1:
        raise ValueError('SSH_IDENTITY_UNCONFIRMED')
    return rows[0][1]


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()


def owned_lock(account, root=Path('/')):
    expected = account.get('sshLockFingerprint')
    if not expected:
        return False
    value = shadow_hash(account['username'], root)
    lockdb = root / 'etc/xray/.lock.db'
    if lockdb.exists() and any(len(row.split()) >= 2 and row.split()[1] == account['username'] for row in lockdb.read_text().splitlines()):
        return False
    return value.startswith('!') and hmac.compare_digest(fingerprint(value), expected)
