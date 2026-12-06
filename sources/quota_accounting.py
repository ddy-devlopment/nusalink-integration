"""Pure accumulated quota checkpoints for one non-resetting counter collector.

This ledger must be used by an exclusive enrolled writer. It does not coexist
with vendor cron_quota, which resets the same Xray counters each minute.
An ordinary process restart retains usedBytes and adds the new epoch's counters.
Traffic after the last durable checkpoint in the old epoch may be lost. Missing
state, identity/period changes and same-epoch regression are not restarts.
"""
import copy
import datetime as dt
import hashlib
import json


def _digest(epoch, uplink, downlink):
    return hashlib.sha256(json.dumps([epoch, uplink, downlink]).encode()).hexdigest()


def valid_timestamp(value):
    if not isinstance(value, str):
        return False
    try:
        return dt.datetime.fromisoformat(value.replace('Z', '+00:00')).tzinfo is not None
    except ValueError:
        return False


def checkpoint_identity(identity, account):
    """Stable entitlement/protocol/username/credential binding, not expiry."""
    if not isinstance(account, dict) or not isinstance(account.get('data'), dict):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    secret = account['data'].get('uuid')
    if (not isinstance(identity, str) or not identity.strip()
            or account.get('protocol') not in ('vmess', 'vless', 'trojan')
            or not isinstance(account.get('username'), str) or not account['username'].strip()
            or not isinstance(secret, str) or not secret.strip()):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    return hashlib.sha256(json.dumps([identity, account['protocol'], account['username'], secret],
                                     separators=(',', ':')).encode()).hexdigest()


def validate_checkpoint(ledger, *, identity=None, period_id=None):
    """Validate durable state; never interpret an empty/corrupt object as fresh.

    Identity is an opaque nonempty string chosen by enrollment (the writer uses
    checkpoint_identity). Binding is optional only for legacy pure API callers;
    the collector always supplies both identity and period_id. This hash detects
    malformed checkpoints, not malicious edits or whole-state rollback.
    """
    if (not isinstance(ledger, dict) or type(ledger.get('version')) is not int
            or ledger['version'] != 1
            or ledger.get('status') not in ('confirmed', 'needs_reconciliation')
            or any(not isinstance(ledger.get(key), str) or not ledger[key].strip()
                   for key in ('epoch', 'sampleId', 'sampleHash'))
            or any(type(ledger.get(key)) is not int or ledger[key] < 0
                   for key in ('uplink', 'downlink', 'usedBytes'))):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    # A deliberate period reset may baseline nonzero process counters at zero
    # period usage, so usedBytes need not exceed the current raw counters.
    if ledger['sampleHash'] != _digest(ledger['epoch'], ledger['uplink'], ledger['downlink']):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    if 'checkpointAt' in ledger and not valid_timestamp(ledger['checkpointAt']):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    if 'periodBaselineBytes' in ledger and (type(ledger['periodBaselineBytes']) is not int
                                           or ledger['periodBaselineBytes'] < 0):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    if 'resetCommandId' in ledger and (not isinstance(ledger['resetCommandId'], str)
                                     or not ledger['resetCommandId'].strip()):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    bootstrap = ledger.get('idleBootstrap')
    if 'idleBootstrap' in ledger and (
            not isinstance(bootstrap, dict) or set(bootstrap) != {'epoch', 'commandId'}
            or bootstrap.get('epoch') != ledger['epoch']
            or not isinstance(bootstrap.get('commandId'), str) or not bootstrap['commandId'].strip()
            or any(ledger[key] != 0 for key in ('uplink', 'downlink', 'usedBytes'))):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    for key, expected in (('identity', identity), ('periodId', period_id)):
        if key in ledger and (not isinstance(ledger[key], str) or not ledger[key].strip()):
            raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
        if expected is not None and (not isinstance(expected, str) or not expected.strip()
                                     or ledger.get(key) != expected):
            raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    if ('identity' in ledger) != ('periodId' in ledger):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')


def apply_sample(previous, epoch, uplink, downlink, sample_id, *, identity=None, period_id=None, checkpoint_at=None):
    """Apply a stable named-counter sample; None is explicit fresh enrollment.

    Existing positional callers remain supported. New enrollment must pass both
    binding keywords, persist the result, and store quotaPeriodId on the account.
    Updating a checkpoint never changes or implicitly adds its binding.
    """
    if not isinstance(epoch, str) or not epoch.strip() or not isinstance(sample_id, str) or not sample_id.strip():
        raise ValueError('QUOTA_SAMPLE_INVALID')
    if any(type(value) is not int or value < 0 for value in [uplink, downlink]):
        raise ValueError('QUOTA_SAMPLE_INVALID')
    if checkpoint_at is not None and not valid_timestamp(checkpoint_at):
        raise ValueError('QUOTA_SAMPLE_INVALID')
    if (identity is None) != (period_id is None) or any(
            value is not None and (not isinstance(value, str) or not value.strip())
            for value in (identity, period_id)):
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    digest = _digest(epoch, uplink, downlink)
    if previous is not None:
        validate_checkpoint(previous, identity=identity, period_id=period_id)
        if previous['status'] != 'confirmed':
            raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
        if previous['sampleId'] == sample_id:
            if previous['sampleHash'] != digest:
                raise ValueError('QUOTA_SAMPLE_CONFLICT')
            return previous
        if previous['epoch'] != epoch:
            used = previous['usedBytes'] + uplink + downlink
        else:
            if uplink < previous['uplink'] or downlink < previous['downlink']:
                raise ValueError('QUOTA_COUNTER_REGRESSED')
            used = previous['usedBytes'] + uplink - previous['uplink'] + downlink - previous['downlink']
    else:
        # Initial enrollment must supply real cumulative counters; callers cannot
        # infer that a missing stats response is a zero-valued sample.
        used = uplink + downlink
    updated = copy.deepcopy(previous) if previous is not None else {}
    if previous is not None and (epoch != previous['epoch'] or uplink or downlink):
        updated.pop('idleBootstrap', None)
    if previous is None and identity is not None:
        updated.update(identity=identity, periodId=period_id)
    updated.update(version=1, status='confirmed', epoch=epoch, uplink=uplink,
                   downlink=downlink, usedBytes=used, sampleId=sample_id, sampleHash=digest)
    # This is the VPS sample completion time, never a panel fetch time. Legacy
    # callers with no sample clock cannot relabel new counters with an old clock.
    updated.pop('checkpointAt', None)
    if checkpoint_at is not None:
        updated['checkpointAt'] = checkpoint_at
    return updated


def exhausted(ledger, limit_bytes):
    validate_checkpoint(ledger)
    if type(limit_bytes) is not int or limit_bytes < 0 or ledger['status'] != 'confirmed':
        raise ValueError('QUOTA_RECONCILIATION_REQUIRED')
    return limit_bytes > 0 and ledger['usedBytes'] >= limit_bytes
