"""Pure administrator-selected checkpoint repair; no authority service or I/O.

The caller authenticates the admin and retrieves the selected protected VPS or
panel checkpoint. A source label is provenance supplied by that caller, not proof.
Under the shared node lock, reread the account and existing raw ledger, call this
planner with the fingerprint the admin reviewed, durably archive the returned
plan (including before bytes), then publish checkpoint and its panel copy. Keep
the lock through publication; a plan alone is not a filesystem CAS or receipt.
An interrupted publication needs caller-owned journal recovery, not blind replay.

This restores accounting only: it does not remove restrictions, change allowance,
change period, infer missing counters or sample Xray. Old-epoch traffic beyond a
selected checkpoint can be lost under the ordinary restart policy. A valid local
checkpoint's known usage cannot be reduced by selecting an older panel copy.
"""
import base64
import copy
import hashlib
import json

from quota_accounting import checkpoint_identity, validate_checkpoint


def _fail(code):
    raise ValueError('QUOTA_RECONCILIATION_' + code)


def state_fingerprint(raw):
    """Hash exact bytes; None means missing and differs from an empty file.

    Read errors must be reported by the caller, never converted into None.
    """
    if raw is not None and type(raw) is not bytes:
        _fail('RAW_STATE_INVALID')
    return hashlib.sha256(b'missing\x00' if raw is None else b'present\x00' + raw).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result


def plan_reconciliation(entitlement_id, account, *, existing_raw,
                        expected_fingerprint, chosen_checkpoint, chosen_source):
    """Return JSON-safe detached history and checkpoint, without performing writes.

    Both confirmed and needs_reconciliation candidates must be structurally valid
    and bound to this account's credential identity and quotaPeriodId. Explicit
    selection confirms their preserved arithmetic; it does not fix bad counters.
    Zero is accepted only when explicitly present in a valid chosen checkpoint
    and does not reduce a valid local checkpoint's known usage.
    """
    actual = state_fingerprint(existing_raw)
    if not isinstance(expected_fingerprint, str) or expected_fingerprint != actual:
        _fail('STATE_CHANGED')
    if chosen_source not in ('vps', 'panel'):
        _fail('SOURCE_REQUIRED')
    try:
        identity = checkpoint_identity(entitlement_id, account)
        period = account.get('quotaPeriodId')
        if not isinstance(period, str) or not period.strip():
            _fail('ACCOUNT_INVALID')
    except (ValueError, TypeError, AttributeError):
        _fail('ACCOUNT_INVALID')
    try:
        validate_checkpoint(chosen_checkpoint, identity=identity, period_id=period)
        # The history and candidate must be persistable as ordinary JSON.
        json.dumps(chosen_checkpoint, allow_nan=False)
    except (ValueError, TypeError, OverflowError):
        _fail('CHECKPOINT_INVALID')

    previous = None
    if existing_raw is not None:
        try:
            previous = json.loads(existing_raw, object_pairs_hook=_pairs)
            validate_checkpoint(previous)
        except (ValueError, TypeError, UnicodeError):
            previous = None
    if previous is not None:
        # A known foreign identity/period requires the separate reset/enrollment
        # path, even if the candidate happens to match the current account.
        if previous.get('identity') != identity or previous.get('periodId') != period:
            _fail('EXISTING_BINDING_MISMATCH')
        if chosen_checkpoint['usedBytes'] < previous['usedBytes']:
            _fail('USAGE_REGRESSED')
        if (chosen_checkpoint['epoch'] == previous['epoch']
                and any(chosen_checkpoint[key] < previous[key] for key in ('uplink', 'downlink'))):
            _fail('COUNTER_REGRESSED')
    if chosen_source == 'vps' and (previous is None or chosen_checkpoint != previous):
        _fail('VPS_CHECKPOINT_CHANGED')

    checkpoint = copy.deepcopy(chosen_checkpoint)
    checkpoint['status'] = 'confirmed'
    checkpoint.pop('reason', None)
    return {
        'version': 1,
        'entitlementId': entitlement_id,
        'identity': identity,
        'periodId': period,
        'expectedFingerprint': actual,
        'chosenSource': chosen_source,
        'chosenCheckpoint': copy.deepcopy(chosen_checkpoint),
        'previousState': {
            'exists': existing_raw is not None,
            'rawBase64': None if existing_raw is None else base64.b64encode(existing_raw).decode('ascii'),
        },
        'checkpoint': checkpoint,
    }
