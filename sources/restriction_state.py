"""Generation-safe restriction decisions; wall-clock cooldown never overrides a newer lock."""
import datetime as dt
import uuid

REASONS = {'admin', 'expiry', 'quota', 'ip_limit', 'revoke'}
PRIORITY = {'ip_limit': 0, 'quota': 1, 'admin': 2, 'expiry': 3, 'revoke': 4}


def terminal(current):
    # Includes interrupted intent and older bridge records, whose revoke reason
    # was incorrectly expiry. Neither may be converted into a renewable lock.
    return bool(current and (current.get('transition') == 'revoke' or
                             current.get('reason') == 'revoke' or
                             'revoke' in current.get('reasons', [])))


def restrict(previous, reason, now, expires_at):
    if reason not in REASONS or now.tzinfo is None or expires_at.tzinfo is None:
        raise ValueError('INVALID_RESTRICTION')
    if terminal(previous):
        return previous
    reasons = active_reasons(previous)
    if reason in reasons:
        return previous  # Repeated scans must not extend an existing cooldown.
    result = dict(previous or {})
    if reason == 'ip_limit':
        result['ipUnlockAt'] = (now + dt.timedelta(minutes=20)).isoformat()
    elif 'ip_limit' in reasons and not result.get('ipUnlockAt'):
        result['ipUnlockAt'] = result.get('unlockAt')
    reasons.add(reason)
    primary = max(reasons, key=PRIORITY.get)
    result.update(generation=str(uuid.uuid4()), status='locked', reason=primary,
                  reasons=sorted(reasons), lockedAt=now.isoformat(),
                  unlockAt=result.get('ipUnlockAt') if primary == 'ip_limit' else None,
                  expiresAt=expires_at.isoformat())
    return result


def active_reasons(current):
    if not current or current.get('status') != 'locked':
        return set()
    reasons = set(current.get('reasons', [current.get('reason')]))
    if not reasons or not reasons <= REASONS:
        raise ValueError('INVALID_RESTRICTION')
    return reasons


def clear_reasons(current, reasons, expires_at=None):
    """Remove only authorized reasons; remaining holds retain their cooldown."""
    if terminal(current):
        raise ValueError('ENTITLEMENT_REVOKED')
    remaining = active_reasons(current) - set(reasons)
    result = dict(current or {})
    primary = max(remaining, key=PRIORITY.get) if remaining else None
    ip_unlock = result.get('ipUnlockAt') or result.get('unlockAt')
    result.update(generation=str(uuid.uuid4()), reasons=sorted(remaining), reason=primary,
                  status='locked' if remaining else 'unlocked',
                  ipUnlockAt=ip_unlock if 'ip_limit' in remaining else None,
                  unlockAt=ip_unlock if primary == 'ip_limit' else None)
    if expires_at is not None:
        result['expiresAt'] = expires_at.isoformat()
    return result


def may_unlock(current, expected_generation, now, active, identity_matches, vendor_locked=False):
    if terminal(current):
        return False
    if not current or current['generation'] != expected_generation or current['status'] != 'locked' or current.get('phase', 'confirmed') != 'confirmed':
        return False
    unlock_at = current.get('ipUnlockAt') or current.get('unlockAt')
    if 'ip_limit' not in active_reasons(current) or not unlock_at:
        return False
    return bool(active and identity_matches and not vendor_locked and
                dt.datetime.fromisoformat(unlock_at) <= now < dt.datetime.fromisoformat(current['expiresAt']))


def authorize_resume(current, now, expected_generation=None, automatic=False):
    """Manual admin resume and automatic cooldown are distinct authorities."""
    if terminal(current):
        raise ValueError('ENTITLEMENT_REVOKED')
    if not current:
        if automatic:
            raise ValueError('RESTRICTION_GENERATION_REQUIRED')
        return  # Legacy bridge records still require the exact identity guard.
    if current.get('phase') != 'confirmed':
        raise ValueError('RESTRICTION_UNCONFIRMED')
    if expected_generation is not None and current['generation'] != expected_generation:
        raise ValueError('RESTRICTION_GENERATION_CHANGED')
    if current['status'] != 'locked':
        if automatic:
            raise ValueError('RESTRICTION_NOT_LOCKED')
        return
    if automatic:
        if not may_unlock(current, expected_generation, now, True, True):
            raise ValueError('AUTOMATIC_UNLOCK_NOT_ALLOWED')
    elif 'admin' not in active_reasons(current) and active_reasons(current) & {'quota', 'expiry'}:
        raise ValueError('RESTRICTION_REQUIRES_RENEWAL')
