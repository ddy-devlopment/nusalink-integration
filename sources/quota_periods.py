"""Pure quota-v2 authority and append-only recovery history (not a live writer).

All functions return detached state; callers MUST durably CAS the complete record
under the shared node lock. In particular, persist prepare_transition's result
BEFORE any side effects. A failed/unknown side effect requires
mark_needs_reconciliation, never an automatic redispatch. There is deliberately
no pruning, automatic recovery, projection import, or reset capability flag.

Trust boundary: ``verify(kind, claims, evidence) -> durable_evidence_reference``
is an injected TRUSTED coordinator, not a boolean from a request. It must verify
the exact claims against protected identity/recovery records, exclusive writer
ownership, node fencing, authoritative observations, and durable evidence. For
commit it must additionally establish actual expiry, projections, restrictions
and access; for a reset, quiescence/final counters and (if changed) node-wide epoch
handoff/explicit initialization. The module checks arithmetic and bindings, not
those external facts. A nonempty reference returned by an untrustworthy verifier
is NOT proof. No production verifier or persistence adapter is provided here.

Timestamps are UTC Unix seconds supplied by the trusted coordinator. Checkpoints
must come from exact named directional stats, with a stable process epoch across
the query; an absent counter may never be supplied as zero. Credential hashes
are identity bindings, not credentials; secrets belong in protected recovery
storage. Historical enrollment totals need independent evidence, not an assumed
fresh account. Uncertain lifetime usage is explicitly a lower bound.
"""

import copy
import hashlib
import json
import re


VERSION = 2
IDENTITY_KEYS = {'version', 'nodeId', 'entitlementId', 'protocol', 'username',
                 'credentialIdentityHash', 'recoverySnapshotId'}
UNCERTAINTY_REASONS = {'counter_epoch_changed', 'counter_regressed',
                       'missing_counter', 'ambiguous_epoch', 'lost_tail',
                       'checkpoint_unverified', 'transition_outcome_unknown'}
OPERATIONS = {'topup', 'reset_expired', 'reset_unlimited', 'set_unlimited'}
REQUEST_KEYS = {'version', 'commandId', 'identity', 'expectedRevision',
                'expectedPeriodId', 'expectedRestrictionGeneration', 'operation',
                'allowanceBytes', 'expiresAt', 'releaseReasons'}


def _fail(code):
    raise ValueError('QUOTA_V2_' + code)


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _integer(value):
    return type(value) is int and value >= 0


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                    separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _identity(identity):
    if (not isinstance(identity, dict) or set(identity) != IDENTITY_KEYS
            or type(identity['version']) is not int or identity['version'] != VERSION
            or any(not _text(identity[key]) for key in IDENTITY_KEYS - {'version'})
            or not re.fullmatch('[0-9a-f]{64}', identity['credentialIdentityHash'])):
        _fail('IDENTITY_INVALID')


def _checkpoint(checkpoint):
    if (not isinstance(checkpoint, dict)
            or set(checkpoint) != {'epoch', 'uplink', 'downlink', 'sampleId'}
            or not _text(checkpoint['epoch']) or not _text(checkpoint['sampleId'])
            or not _integer(checkpoint['uplink']) or not _integer(checkpoint['downlink'])):
        _fail('CHECKPOINT_INVALID')


def _allowance(mode, allowance):
    if (mode not in {'finite', 'unlimited'}
            or (mode == 'finite' and not _integer(allowance))
            or (mode == 'unlimited' and allowance is not None)):
        _fail('ALLOWANCE_INVALID')


def _restrictions(restrictions):
    if (not isinstance(restrictions, dict)
            or set(restrictions) != {'generation', 'reasons', 'access', 'phase'}
            or not _text(restrictions['generation'])
            or restrictions['phase'] != 'confirmed'
            or not isinstance(restrictions['reasons'], list)
            or any(not _text(reason) for reason in restrictions['reasons'])
            or len(set(restrictions['reasons'])) != len(restrictions['reasons'])
            or restrictions['access'] not in {'active', 'suspended', 'revoked'}
            or (restrictions['access'] == 'active' and restrictions['reasons'])
            or (restrictions['access'] == 'suspended' and not restrictions['reasons'])):
        _fail('RESTRICTIONS_INVALID')


def _verified(verify, kind, claims, evidence):
    if not callable(verify):
        _fail('TRUSTED_VERIFIER_REQUIRED')
    # Copies prevent even a verifier from changing the proposed transition.
    reference = verify(kind, copy.deepcopy(claims), copy.deepcopy(evidence))
    if not _text(reference):
        _fail('EVIDENCE_REFERENCE_REQUIRED')
    return reference


def _state(ledger):
    if (not isinstance(ledger, dict) or ledger.get('version') != VERSION
            or not _integer(ledger.get('revision')) or ledger['revision'] < 1):
        _fail('LEDGER_INVALID')
    _identity(ledger['identity'])
    _checkpoint(ledger['checkpoint'])
    _restrictions(ledger['restrictions'])
    period = ledger['currentPeriod']
    _allowance(period['mode'], period['allowanceBytes'])
    if (not _integer(period['usedBytes']) or not _integer(ledger['lifetimeUsedBytes'])
            or ledger['lifetimeUsedBytes'] < period['usedBytes']
            or ledger['lifetimeConfidence'] not in {'exact', 'lower_bound'}
            or ledger['accountingConfidence'] not in {'exact', 'uncertain'}
            or (ledger['accountingConfidence'] == 'uncertain'
                and (ledger['uncertaintyReason'] not in UNCERTAINTY_REASONS
                     or ledger['lifetimeConfidence'] != 'lower_bound'))
            or (ledger['accountingConfidence'] == 'exact' and ledger['uncertaintyReason'] is not None)):
        _fail('LEDGER_INVALID')


def _binding(ledger, identity, revision):
    _state(ledger)
    _identity(identity)
    if identity != ledger['identity']:
        _fail('IDENTITY_MISMATCH')
    if not _integer(revision) or revision != ledger['revision']:
        _fail('STALE_REVISION')


def _exact(ledger):
    if ledger['accountingConfidence'] != 'exact':
        _fail('RECONCILIATION_REQUIRED')


def _delta(old, new):
    _checkpoint(new)
    if new['epoch'] != old['epoch']:
        _fail('AMBIGUOUS_EPOCH')
    if new['uplink'] < old['uplink'] or new['downlink'] < old['downlink']:
        _fail('COUNTER_REGRESSED')
    return new['uplink'] - old['uplink'] + new['downlink'] - old['downlink']


def _remember_sample(ledger, checkpoint):
    old = ledger['samples'].get(checkpoint['sampleId'])
    if old is not None and old != checkpoint:
        _fail('SAMPLE_CONFLICT')
    ledger['samples'][checkpoint['sampleId']] = copy.deepcopy(checkpoint)


def create_ledger(identity, *, period_id, command_id, mode, allowance_bytes,
                  checkpoint, lifetime_used_bytes, period_used_bytes, expires_at,
                  restrictions, evidence, verify, confidence='exact',
                  uncertainty_reason=None):
    """Enroll proven history; no implicit zero totals or checkpoint defaults.

    ``lower_bound`` enrollment is quarantined until future evidence-based
    reconciliation. It cannot authorize a renewal or reset.
    """
    _identity(identity)
    _checkpoint(checkpoint)
    _allowance(mode, allowance_bytes)
    _restrictions(restrictions)
    if (not _text(period_id) or not _text(command_id) or not _integer(expires_at)
            or not _integer(lifetime_used_bytes) or not _integer(period_used_bytes)
            or lifetime_used_bytes < period_used_bytes
            or confidence not in {'exact', 'lower_bound'}
            or (confidence == 'exact' and uncertainty_reason is not None)
            or (confidence == 'lower_bound' and uncertainty_reason not in UNCERTAINTY_REASONS)):
        _fail('ENROLLMENT_INVALID')
    ledger = {
        'version': VERSION, 'identity': copy.deepcopy(identity), 'revision': 1,
        'lifetimeUsedBytes': lifetime_used_bytes, 'lifetimeConfidence': confidence,
        'accountingConfidence': 'exact' if confidence == 'exact' else 'uncertain',
        'uncertaintyReason': uncertainty_reason, 'checkpoint': copy.deepcopy(checkpoint),
        'expiresAt': expires_at, 'restrictions': copy.deepcopy(restrictions),
        'currentPeriod': {'id': period_id, 'generation': 1, 'originCommandId': command_id,
                          'previousPeriodId': None, 'mode': mode, 'allowanceBytes': allowance_bytes,
                          'usedBytes': period_used_bytes,
                          'openingCheckpoint': copy.deepcopy(checkpoint),
                          'openingLifetimeUsedBytes': lifetime_used_bytes - period_used_bytes},
        'periodHistory': [], 'commands': {}, 'samples': {}, 'events': [], 'pendingCommandId': None,
    }
    reference = _verified(verify, 'enrollment', ledger, evidence)
    _remember_sample(ledger, checkpoint)
    ledger['commands'][command_id] = {'kind': 'enrollment', 'phase': 'committed',
                                     'evidenceRef': reference, 'revision': 1}
    ledger['events'].append({'kind': 'enrollment', 'revision': 1, 'evidenceRef': reference})
    return ledger


def apply_sample(ledger, identity, expected_revision, checkpoint):
    """Trusted collector entry point; only same-epoch monotonic samples.

    All sample IDs are retained, including across periods. An exact old replay
    returns current state without rewinding its checkpoint or revision.
    """
    _state(ledger)
    _identity(identity)
    if identity != ledger['identity']:
        _fail('IDENTITY_MISMATCH')
    _checkpoint(checkpoint)
    known = ledger['samples'].get(checkpoint['sampleId'])
    if known is not None:
        if known != checkpoint:
            _fail('SAMPLE_CONFLICT')
        return copy.deepcopy(ledger)
    _binding(ledger, identity, expected_revision)
    _exact(ledger)
    if ledger['pendingCommandId'] is not None:
        _fail('TRANSITION_PENDING')
    delta = _delta(ledger['checkpoint'], checkpoint)
    result = copy.deepcopy(ledger)
    result['revision'] += 1
    result['checkpoint'] = copy.deepcopy(checkpoint)
    result['currentPeriod']['usedBytes'] += delta
    result['lifetimeUsedBytes'] += delta
    _remember_sample(result, checkpoint)
    result['events'].append({'kind': 'sample', 'revision': result['revision'],
                             'checkpoint': copy.deepcopy(checkpoint), 'deltaBytes': delta})
    return result


def _request(request):
    if (not isinstance(request, dict) or set(request) != REQUEST_KEYS
            or type(request['version']) is not int or request['version'] != VERSION
            or not _text(request['commandId']) or not _integer(request['expectedRevision'])
            or not _text(request['expectedPeriodId'])
            or not _text(request['expectedRestrictionGeneration'])
            or request['operation'] not in OPERATIONS or not _integer(request['expiresAt'])
            or not isinstance(request['releaseReasons'], list)
            or any(reason not in {'quota', 'expiry'} for reason in request['releaseReasons'])
            or len(set(request['releaseReasons'])) != len(request['releaseReasons'])):
        _fail('REQUEST_INVALID')
    _identity(request['identity'])
    _allowance('unlimited' if request['operation'] == 'set_unlimited' else 'finite',
               request['allowanceBytes'])


def _existing(ledger, request):
    _state(ledger)
    _request(request)
    if request['identity'] != ledger['identity']:
        _fail('IDENTITY_MISMATCH')
    existing = ledger['commands'].get(request['commandId'])
    if existing is not None and existing.get('request') != request:
        _fail('COMMAND_CONFLICT')
    return existing


def _terms(ledger, request, now):
    if not _integer(now):
        _fail('CLOCK_INVALID')
    if request['expiresAt'] <= now or request['expiresAt'] <= ledger['expiresAt']:
        _fail('EXPIRY_INVALID')
    period = ledger['currentPeriod']
    operation = request['operation']
    if operation == 'topup':
        if period['mode'] != 'finite' or now >= ledger['expiresAt']:
            _fail('TOPUP_NOT_ACTIVE_FINITE')
        if request['allowanceBytes'] <= period['allowanceBytes']:
            _fail('TOPUP_NOT_INCREASED')
    elif operation == 'reset_expired':
        if period['mode'] != 'finite' or now < ledger['expiresAt']:
            _fail('RESET_NOT_EXPIRED_FINITE')
    elif operation == 'reset_unlimited' and period['mode'] != 'unlimited':
        _fail('RESET_NOT_UNLIMITED')


def _result_restrictions(ledger, request, used):
    old = ledger['restrictions']
    reasons = set(old['reasons'])
    releases = set(request['releaseReasons'])
    # Unknown/admin/IP reasons are retained; a revoked identity is never renewed.
    if old['access'] == 'revoked':
        _fail('IDENTITY_REVOKED')
    finite = request['operation'] != 'set_unlimited'
    exhausted = finite and used >= request['allowanceBytes']
    if 'quota' in releases and exhausted:
        _fail('ALLOWANCE_EXHAUSTED')
    reasons -= releases
    if exhausted:
        reasons.add('quota')
    result = copy.deepcopy(old)
    result['reasons'] = sorted(reasons)
    result['access'] = 'suspended' if reasons else 'active'
    if reasons != set(old['reasons']) or result['access'] != old['access']:
        result['generation'] = 'quota-v2-' + _hash([old['generation'], request])
    return result


def prepare_transition(ledger, request, *, now, evidence, verify):
    """Validate and journal frozen absolute terms; persist before side effects.

    Exact replay returns the retained intent/receipt, including an uncertain
    intent. It does not authorize redispatch. Inspect its phase first. The
    trusted precondition verifier must check the current checkpoint under lock,
    identity/recovery consistency, writer ownership, node fence, restrictions,
    and frozen commercial/expiry semantics against these exact claims.
    """
    if _existing(ledger, request) is not None:
        return copy.deepcopy(ledger)
    _binding(ledger, request['identity'], request['expectedRevision'])
    _exact(ledger)
    if ledger['pendingCommandId'] is not None:
        _fail('TRANSITION_PENDING')
    if request['expectedPeriodId'] != ledger['currentPeriod']['id']:
        _fail('STALE_PERIOD')
    if request['expectedRestrictionGeneration'] != ledger['restrictions']['generation']:
        _fail('STALE_RESTRICTION_GENERATION')
    _terms(ledger, request, now)
    reset = request['operation'] in {'reset_expired', 'reset_unlimited'}
    restrictions = _result_restrictions(ledger, request,
                                        0 if reset else ledger['currentPeriod']['usedBytes'])
    target = {'periodId': ('period-' + _hash([ledger['identity'], request['commandId']]))
              if reset else ledger['currentPeriod']['id'],
              'mode': 'unlimited' if request['operation'] == 'set_unlimited' else 'finite',
              'allowanceBytes': request['allowanceBytes'], 'expiresAt': request['expiresAt'],
              'restrictions': restrictions, 'resetApplied': reset}
    if reset and target['periodId'] in {period['id'] for period in ledger['periodHistory']} | {ledger['currentPeriod']['id']}:
        _fail('PERIOD_ID_CONFLICT')
    claims = {'identity': ledger['identity'], 'request': request, 'priorStateHash': _hash(ledger),
              'checkpoint': ledger['checkpoint'], 'restrictions': ledger['restrictions'],
              'target': target, 'observedAt': now}
    reference = _verified(verify, 'preconditions', claims, evidence)
    result = copy.deepcopy(ledger)
    result['revision'] += 1
    result['pendingCommandId'] = request['commandId']
    result['commands'][request['commandId']] = {
        'kind': 'transition', 'request': copy.deepcopy(request), 'phase': 'prepared',
        'priorStateHash': claims['priorStateHash'], 'priorRevision': ledger['revision'],
        'preparedRevision': result['revision'], 'priorPeriod': copy.deepcopy(ledger['currentPeriod']),
        'priorCheckpoint': copy.deepcopy(ledger['checkpoint']),
        'priorRestrictions': copy.deepcopy(ledger['restrictions']),
        'target': target, 'history': [{'phase': 'prepared', 'revision': result['revision'],
                                     'evidenceRef': reference, 'observedAt': now}], 'receipt': None,
    }
    return result


def _close_period(result, journal, boundary):
    if (not isinstance(boundary, dict)
            or set(boundary) != {'closingCheckpoint', 'openingCheckpoint'}):
        _fail('CLOSURE_REQUIRED')
    closing = boundary['closingCheckpoint']
    opening = boundary['openingCheckpoint']
    _checkpoint(closing)
    _checkpoint(opening)
    delta = _delta(result['checkpoint'], closing)
    if opening['epoch'] == closing['epoch']:
        if (opening['uplink'], opening['downlink']) != (closing['uplink'], closing['downlink']):
            _fail('BOUNDARY_GAP')
    elif opening['uplink'] != 0 or opening['downlink'] != 0:
        # New-epoch zero must be EXPLICIT, named, verified initialization, never
        # manufactured. Nonzero initialization needs a separately defined policy.
        _fail('EPOCH_INITIALIZATION_NOT_ZERO')
    elif opening['epoch'] in {sample['epoch'] for sample in result['samples'].values()}:
        _fail('EPOCH_REUSED')
    _remember_sample(result, closing)
    _remember_sample(result, opening)
    result['lifetimeUsedBytes'] += delta
    closed = copy.deepcopy(result['currentPeriod'])
    closed.update({'usedBytes': closed['usedBytes'] + delta,
                   'closingCheckpoint': copy.deepcopy(closing),
                   'closingLifetimeUsedBytes': result['lifetimeUsedBytes'],
                   'closedByCommandId': journal['request']['commandId'],
                   'closedAtRevision': result['revision'] + 1,
                   'accountingConfidence': result['accountingConfidence'],
                   'lifetimeConfidence': result['lifetimeConfidence']})
    result['periodHistory'].append(closed)
    result['currentPeriod'] = {
        'id': journal['target']['periodId'], 'generation': closed['generation'] + 1,
        'originCommandId': journal['request']['commandId'], 'previousPeriodId': closed['id'],
        'mode': journal['target']['mode'], 'allowanceBytes': journal['target']['allowanceBytes'],
        'usedBytes': 0, 'openingCheckpoint': copy.deepcopy(opening),
        'openingLifetimeUsedBytes': result['lifetimeUsedBytes'],
    }
    result['checkpoint'] = copy.deepcopy(opening)


def commit_transition(ledger, request, *, expected_revision, now, evidence, verify,
                      boundary=None):
    """Commit only after trusted verification of exact resulting postconditions.

    Reset boundary is structural input, NOT proof. ``verify`` must validate the
    final old-epoch checkpoint after verified drain/quiescence and preservation
    through the opening checkpoint. Changed epochs require the full durable
    node-wide handoff, every enrolled identity, and explicit initialization.
    Same-epoch resets also require closure: a writer lock alone is insufficient.
    Nonreset commits must prove this checkpoint remained current (e.g. held
    quiescence); unmeasured traffic cannot authorize quota release.

    Persist the returned state before reporting the receipt. Receipts assert
    only this pure contract plus the trusted verifier's referenced evidence.
    """
    journal = _existing(ledger, request)
    if journal is None:
        _fail('PREPARE_REQUIRED')
    if journal['phase'] == 'committed':
        return copy.deepcopy(ledger), copy.deepcopy(journal['receipt'])
    _binding(ledger, request['identity'], expected_revision)
    if journal['phase'] != 'prepared':
        _fail('RECONCILIATION_REQUIRED')
    _exact(ledger)
    if (ledger['pendingCommandId'] != request['commandId']
            or ledger['revision'] != journal['preparedRevision']):
        _fail('PREPARED_STATE_CHANGED')
    _terms(ledger, request, now)
    result = copy.deepcopy(ledger)
    if journal['target']['resetApplied']:
        _close_period(result, journal, boundary)
    else:
        if boundary is not None:
            _fail('UNEXPECTED_BOUNDARY')
        result['currentPeriod']['mode'] = journal['target']['mode']
        result['currentPeriod']['allowanceBytes'] = journal['target']['allowanceBytes']
    result['expiresAt'] = request['expiresAt']
    result['restrictions'] = _result_restrictions(result, request, result['currentPeriod']['usedBytes'])
    result['revision'] += 1
    receipt = {
        'version': VERSION, 'commandId': request['commandId'], 'identity': copy.deepcopy(result['identity']),
        'transitionId': 'transition-' + _hash([result['identity'], request['commandId']]),
        'priorPeriodId': journal['priorPeriod']['id'], 'periodId': result['currentPeriod']['id'],
        'priorRevision': journal['priorRevision'], 'revision': result['revision'],
        'resetApplied': journal['target']['resetApplied'], 'mode': result['currentPeriod']['mode'],
        'allowanceBytes': result['currentPeriod']['allowanceBytes'],
        'periodUsedBytes': result['currentPeriod']['usedBytes'],
        'lifetimeUsedBytes': result['lifetimeUsedBytes'],
        'lifetimeConfidence': result['lifetimeConfidence'],
        'accountingConfidence': result['accountingConfidence'], 'expiresAt': result['expiresAt'],
        'restrictions': copy.deepcopy(result['restrictions']), 'checkpoint': copy.deepcopy(result['checkpoint']),
    }
    claims = {'request': request, 'preparedRevision': ledger['revision'],
              'preparedStateHash': _hash(ledger), 'priorCheckpoint': journal['priorCheckpoint'],
              'boundary': boundary, 'receipt': receipt, 'observedAt': now}
    reference = _verified(verify, 'commit', claims, evidence)
    receipt['evidenceRef'] = reference
    result['pendingCommandId'] = None
    committed = result['commands'][request['commandId']]
    committed['phase'] = 'committed'
    committed['boundary'] = copy.deepcopy(boundary)
    committed['receipt'] = copy.deepcopy(receipt)
    committed['history'].append({'phase': 'committed', 'revision': result['revision'],
                                 'observedAt': now, 'evidenceRef': reference})
    return result, receipt


def mark_uncertain(ledger, identity, expected_revision, *, reason, evidence_ref):
    """Keep confirmed totals as lower bounds; never infer a new epoch or reset."""
    _binding(ledger, identity, expected_revision)
    if reason not in UNCERTAINTY_REASONS or not _text(evidence_ref):
        _fail('UNCERTAINTY_INVALID')
    if ledger['pendingCommandId'] is not None:
        _fail('TRANSITION_PENDING')
    result = copy.deepcopy(ledger)
    result['revision'] += 1
    result['accountingConfidence'] = 'uncertain'
    result['lifetimeConfidence'] = 'lower_bound'
    result['uncertaintyReason'] = reason
    result['events'].append({'kind': 'uncertainty', 'revision': result['revision'],
                             'reason': reason, 'evidenceRef': evidence_ref})
    return result


def mark_needs_reconciliation(ledger, request, *, expected_revision, evidence_ref):
    """Retain interrupted intent indefinitely; only a future reconciler can resolve it."""
    journal = _existing(ledger, request)
    _binding(ledger, request['identity'], expected_revision)
    if journal is None or journal['phase'] != 'prepared' or not _text(evidence_ref):
        _fail('PREPARED_TRANSITION_REQUIRED')
    result = copy.deepcopy(ledger)
    result['revision'] += 1
    result['accountingConfidence'] = 'uncertain'
    result['lifetimeConfidence'] = 'lower_bound'
    result['uncertaintyReason'] = 'transition_outcome_unknown'
    journal = result['commands'][request['commandId']]
    journal['phase'] = 'needs_reconciliation'
    journal['history'].append({'phase': 'needs_reconciliation', 'revision': result['revision'],
                               'evidenceRef': evidence_ref})
    return result


def lookup_receipt(ledger, identity, command_id):
    """Read original committed receipt; an interrupted intent is never success."""
    _state(ledger)
    _identity(identity)
    if identity != ledger['identity']:
        _fail('IDENTITY_MISMATCH')
    journal = ledger['commands'].get(command_id)
    return copy.deepcopy(journal.get('receipt')) if journal and journal['phase'] == 'committed' else None
