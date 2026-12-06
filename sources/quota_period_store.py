"""Linux-only durable quota-v2 coordinator boundary; no bridge integration.

The caller supplies an existing private state root and trusted verifier. Every
operation takes /run/lock/nusalink-vpn.lock (inject a path for isolated tests).
Callbacks run UNDER that lock and must not acquire it recursively. A coordinator
already holding it may pass held_lock_fd; the store never closes/unlocks that FD
and verifies the current process's exclusive flock and named inode on every call.
Locks do not
quiesce traffic: the verifier still owes all quota_periods evidence guarantees.

Immutable, hash-chained, root-level quota-period-v2-*.json records are the store;
there is no independently mutable head. Each publication fsyncs a private temp
file, atomically renames it, then fsyncs the directory. No record is pruned. These
names fit existing root-JSON backup inventory, but backup size limits still need
operational handling as indefinite history grows. Unpublished temporary files
are not authority and are never promoted by recovery.

verify(kind, claims, evidence) -> durable reference is TRUSTED injected code,
never a request boolean. For 'authority' it must independently attest the exact
identity, current caller process, live counter process/writer fencing, and the
record chain's freshness against external durable high-water evidence. Neither
PID/boot identity nor this local chain can prove a restored backup is current.
The challenge is per call; a cached receipt or reference cannot authorize writes.
'cas' must approve the proposed semantic update as well as all external facts.
'reconcile' must prove the recorded operation completed, its effective timestamp,
closure and current postconditions, without performing it again. 'commit' still
validates quota_periods' exact postconditions. No production verifier is supplied.

A persisted pending attempt is UNKNOWN after any interruption, including a kill
before effect dispatch. execute never dispatches an existing attempt. finish is
evidence-only and may complete it; there is deliberately no abort/retry effect
API. Pending ledger checkpoints are historical prepared evidence, NOT permission
to serve traffic. Inspect outcome before consuming the ledger. At-most-once
dispatch is guaranteed for cooperating writers and an authoritative record set;
exactly-once external effects are not promised.
"""

import copy
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

import quota_periods as periods


LOCK = Path('/run/lock/nusalink-vpn.lock')


def _fail(code):
    raise ValueError('QUOTA_STORE_' + code)


def _raw(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_raw(value)).hexdigest()


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail('DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def _directory(path):
    """Walk every component without following links, including the root parent."""
    path = Path(os.path.abspath(path))
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def _regular(fd, private=True):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or info.st_uid != os.geteuid() or (private and info.st_mode & 0o077)):
        _fail('UNSAFE_FILE')
    return info


def _process():
    # /proc/stat comm may contain spaces and parentheses. Fields after the last
    # ')' begin at field 3; starttime is field 22.
    fields = Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()
    return {'pid': os.getpid(), 'startTicks': fields[19],
            'bootId': Path('/proc/sys/kernel/random/boot_id').read_text().strip()}


def _publish_name(fd, temporary, name):
    # Linux renameat2 avoids both replacement and a hard-link publication window
    # where SIGKILL could leave nlink=2 and invalidate private backup inventory.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(fd, os.fsencode(temporary), fd, os.fsencode(name), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), name)


class QuotaPeriodStore:
    def __init__(self, root, *, verify, lock_path=LOCK, held_lock_fd=None, publication=None):
        if not callable(verify):
            _fail('TRUSTED_VERIFIER_REQUIRED')
        self.root = Path(os.path.abspath(root))
        self.lock_path = Path(os.path.abspath(lock_path))
        self.verify = verify
        # Trusted coordinator seam, never a request field. The caller retains
        # ownership; validate its existing flock instead of reacquiring it.
        self.held_lock_fd = held_lock_fd
        # Trusted configuration, never request-selected. Each callback receives
        # detached scope/complete records under flock. It must use independently
        # durable external CAS, not initialize authority from these node bytes.
        # reserve must durably reserve the exact descriptor before returning;
        # acknowledge must independently confirm durability, acknowledge CAS and
        # arrange fresh authority before returning. reconcile additionally fences
        # the previous writer and confirms ONLY its exact existing reservation.
        if publication is not None and not all(callable(getattr(publication, k, None))
                                               for k in ('reserve', 'acknowledge', 'reconcile')):
            _fail('PUBLICATION_COORDINATOR_REQUIRED')
        self.publication = publication
        self._publication_uncertain = False

    def _publication_call(self, kind, fd, identity, previous, record):
        info = os.fstat(fd)
        scope = {'identity': identity, 'root': str(self.root),
                 'directory': {'device': info.st_dev, 'inode': info.st_ino},
                 'process': _process(), 'epoch': record['ledger']['checkpoint']['epoch']}
        getattr(self.publication, kind)(*copy.deepcopy((scope, previous, record)))

    def _inherited_lock(self, parent):
        fd = self.held_lock_fd
        if type(fd) is not int or fd < 0:
            _fail('HELD_LOCK_REQUIRED')
        _regular(fd, private=False)
        held = os.fstat(fd)
        if held.st_mode & 0o022:
            _fail('UNSAFE_LOCK')
        named = os.stat(self.lock_path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(named.st_mode) or (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
            _fail('LOCK_REPLACED')
        identity = f'{os.major(held.st_dev):02x}:{os.minor(held.st_dev):02x}:{held.st_ino}'
        rows = Path(f'/proc/self/fdinfo/{fd}').read_text().splitlines()
        if not any(len(parts) == 9 and parts[0] == 'lock:'
                   and parts[2:6] == ['FLOCK', 'ADVISORY', 'WRITE', str(os.getpid())]
                   and parts[6:] == [identity, '0', 'EOF']
                   for parts in (row.split() for row in rows)):
            _fail('HELD_LOCK_REQUIRED')

    def _verify(self, kind, claims, evidence):
        reference = self.verify(kind, copy.deepcopy(claims), copy.deepcopy(evidence))
        if not isinstance(reference, str) or not reference.strip():
            _fail('EVIDENCE_REFERENCE_REQUIRED')
        return reference

    @contextmanager
    def _locked(self):
        root = _directory(self.root)
        parent = None
        lock = None
        try:
            info = os.fstat(root)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                _fail('UNSAFE_ROOT')
            parent = _directory(self.lock_path.parent)
            if self.held_lock_fd is not None:
                self._inherited_lock(parent)
                yield root
                return
            lock = os.open(self.lock_path.name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                           0o600, dir_fd=parent)
            _regular(lock, private=False)
            fcntl.flock(lock, fcntl.LOCK_EX)
            held = os.fstat(lock)
            named = os.stat(self.lock_path.name, dir_fd=parent, follow_symlinks=False)
            if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
                _fail('LOCK_REPLACED')
            yield root
        finally:
            if lock is not None:
                os.close(lock)
            if parent is not None:
                os.close(parent)
            os.close(root)

    def _prefix(self, identity):
        periods._identity(identity)
        # Credential/username drift must collide with, not bypass, enrollment.
        return 'quota-period-v2-' + _digest([identity['nodeId'], identity['entitlementId']]) + '-'

    def _load(self, fd, identity):
        prefix = self._prefix(identity)
        names = sorted(name for name in os.listdir(fd) if name.startswith(prefix) and name.endswith('.json'))
        previous = None
        for sequence, name in enumerate(names, 1):
            if name != prefix + f'{sequence:020d}.json':
                _fail('CHAIN_GAP')
            stream_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(stream_fd, 'rb') as stream:
                _regular(stream.fileno())
                record = json.load(stream, object_pairs_hook=_pairs)
            if (record.get('version') != 1 or record.get('sequence') != sequence
                    or record.get('previousHash') != (previous['recordHash'] if previous else None)):
                _fail('CHAIN_INVALID')
            digest = record.get('recordHash')
            body = {key: value for key, value in record.items() if key != 'recordHash'}
            if digest != _digest(body):
                _fail('RECORD_HASH_INVALID')
            periods._state(record['ledger'])
            if record['ledger']['identity'] != identity:
                _fail('IDENTITY_MISMATCH')
            if record['outcome'] not in {'settled', 'pending', 'needs_reconciliation'}:
                _fail('OUTCOME_INVALID')
            if previous:
                self._retains(previous['ledger'], record['ledger'])
            previous = record
        return previous

    def _authority(self, identity, record, action, evidence):
        if self._publication_uncertain:
            _fail('PUBLICATION_RECONCILIATION_REQUIRED')
        return self._verify('authority', {
            'identity': identity, 'process': _process(), 'challenge': uuid.uuid4().hex,
            'root': str(self.root), 'action': action,
            'sequence': record['sequence'] if record else 0,
            'recordHash': record['recordHash'] if record else None,
            'ledgerRevision': record['ledger']['revision'] if record else None,
            'checkpoint': record['ledger']['checkpoint'] if record else None,
            'outcome': record['outcome'] if record else None,
        }, evidence)

    @staticmethod
    def _retains(old, new):
        if new['identity'] != old['identity'] or new['revision'] < old['revision']:
            _fail('HISTORY_REWRITE')
        if new['revision'] == old['revision'] and new != old:
            _fail('REVISION_REUSED')
        if new['lifetimeUsedBytes'] < old['lifetimeUsedBytes']:
            _fail('HISTORY_REWRITE')
        for field in ('periodHistory', 'events'):
            if new[field][:len(old[field])] != old[field]:
                _fail('HISTORY_REWRITE')
        for key, value in old['samples'].items():
            if new['samples'].get(key) != value:
                _fail('HISTORY_REWRITE')
        for key, value in old['commands'].items():
            candidate = new['commands'].get(key)
            if candidate is None:
                _fail('HISTORY_REWRITE')
            if value['phase'] == 'committed':
                if candidate != value:
                    _fail('HISTORY_REWRITE')
            elif (candidate.get('request') != value.get('request')
                  or candidate.get('history', [])[:len(value.get('history', []))] != value.get('history', [])):
                _fail('HISTORY_REWRITE')

    def _publish(self, fd, identity, previous, ledger, outcome, event):
        if self._publication_uncertain:
            _fail('PUBLICATION_RECONCILIATION_REQUIRED')
        if self.publication is not None and previous is None:
            # Enrollment has a distinct independent provenance contract. This
            # successor seam must not bootstrap a missing external history.
            _fail('EXTERNAL_ENROLLMENT_REQUIRED')
        # Re-read immediately before publication. A conflicting callback or
        # intervening writer is never overwritten/rolled back. flock is required
        # for atomicity: portable filesystem CAS cannot fence bypassing writers.
        current = self._load(fd, identity)
        if current != previous:
            _fail('CAS_CONFLICT')
        periods._state(ledger)
        if ledger['identity'] != identity:
            _fail('IDENTITY_MISMATCH')
        if previous:
            self._retains(previous['ledger'], ledger)
        record = {'version': 1, 'sequence': previous['sequence'] + 1 if previous else 1,
                  'previousHash': previous['recordHash'] if previous else None,
                  'ledger': copy.deepcopy(ledger), 'outcome': outcome, 'event': copy.deepcopy(event)}
        record['recordHash'] = _digest(record)
        if self.publication is not None:
            # Set BEFORE calling reserve: a lost response may have reserved it.
            # Remains set for every reserve/write/rename/fsync/ack exception.
            self._publication_uncertain = True
            self._publication_call('reserve', fd, identity, previous, record)
            if self._load(fd, identity) != previous:
                _fail('CAS_CONFLICT')
        name = self._prefix(identity) + f"{record['sequence']:020d}.json"
        temporary = '.quota-period-' + uuid.uuid4().hex + '.tmp'
        temporary_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                               0o600, dir_fd=fd)
        try:
            with os.fdopen(temporary_fd, 'wb') as stream:
                stream.write(_raw(record))
                stream.flush()
                os.fsync(stream.fileno())
            _publish_name(fd, temporary, name)
            os.fsync(fd)
        finally:
            if self.publication is None:
                try:
                    os.unlink(temporary, dir_fd=fd)
                except FileNotFoundError:
                    pass
        if self.publication is not None:
            if self._load(fd, identity) != record:
                _fail('PUBLICATION_CHANGED')
            self._publication_call('acknowledge', fd, identity, previous, record)
            if self._load(fd, identity) != record:
                _fail('PUBLICATION_CHANGED')
            self._publication_uncertain = False
        return record

    def reconcile_publication(self, identity, *, expected_hash):
        """Existing exact tip only; no effects, promotion, cancellation or append.

        External coordinator must reject a nonreserved tip, including an old tip
        after reserve-before-rename failure. A fresh process still depends on that
        external fence; the in-memory uncertain flag is only an extra local stop.
        This does not finish a quota operation: pending still requires finish().
        """
        if self.publication is None:
            _fail('PUBLICATION_COORDINATOR_REQUIRED')
        with self._locked() as fd:
            self._publication_uncertain = True
            record = self._load(fd, identity)
            if record is None or record['recordHash'] != expected_hash:
                _fail('CAS_CONFLICT')
            # _load validated the full chain; re-establish file and directory
            # durability before external evidence-only reconciliation.
            prefix = self._prefix(identity)
            previous = None
            for sequence in range(1, record['sequence'] + 1):
                handle = os.open(prefix + f'{sequence:020d}.json',
                                 os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(handle, 'rb') as stream:
                    _regular(stream.fileno())
                    if sequence == record['sequence'] - 1:
                        previous = json.load(stream, object_pairs_hook=_pairs)
                    os.fsync(stream.fileno())
            os.fsync(fd)
            self._publication_call('reconcile', fd, identity, previous, record)
            if self._load(fd, identity) != record:
                _fail('PUBLICATION_CHANGED')
            self._publication_uncertain = False
            return copy.deepcopy(record)

    def read(self, identity, *, authority_evidence):
        """Read requires fresh authority; restored bytes alone are only evidence."""
        with self._locked() as fd:
            record = self._load(fd, identity)
            self._authority(identity, record, 'read', authority_evidence)
            return record

    def initialize(self, ledger, *, authority_evidence):
        ledger = copy.deepcopy(ledger)
        identity = ledger['identity']
        with self._locked() as fd:
            previous = self._load(fd, identity)
            if previous is not None:
                _fail('ALREADY_INITIALIZED')
            periods._state(ledger)
            if ledger['revision'] != 1 or ledger['pendingCommandId'] is not None:
                _fail('ENROLLMENT_REQUIRED')
            reference = self._authority(identity, None, 'initialize', authority_evidence)
            reference2 = self._verify('cas', {'previous': None, 'candidate': ledger}, authority_evidence)
            return self._publish(fd, identity, None, ledger, 'settled',
                                 {'kind': 'enrollment', 'authorityRef': reference, 'evidenceRef': reference2})

    def compare_and_swap(self, identity, expected_hash, candidate, *, authority_evidence, evidence):
        """Collector updates only; transitions must use execute/finish.

        Semantic validation is owed by trusted 'cas' verifier. Hash CAS includes
        all fields and the chain sequence, not merely a caller's revision number.
        """
        candidate = copy.deepcopy(candidate)
        identity = copy.deepcopy(identity)
        with self._locked() as fd:
            previous = self._load(fd, identity)
            if previous is None or previous['recordHash'] != expected_hash:
                _fail('CAS_CONFLICT')
            if previous['outcome'] != 'settled' or previous['ledger']['pendingCommandId'] is not None:
                _fail('RECONCILIATION_REQUIRED')
            old = previous['ledger']
            periods._state(candidate)
            self._retains(old, candidate)
            if (candidate['revision'] != old['revision'] + 1
                    or candidate['commands'] != old['commands']
                    or candidate['pendingCommandId'] is not None
                    or candidate['periodHistory'] != old['periodHistory']):
                _fail('CAS_NOT_COLLECTOR_UPDATE')
            authority = self._authority(identity, previous, 'cas', authority_evidence)
            reference = self._verify('cas', {'previous': previous, 'candidate': candidate}, evidence)
            return self._publish(fd, identity, previous, candidate, 'settled',
                                 {'kind': 'cas', 'authorityRef': authority, 'evidenceRef': reference})

    def execute(self, request, *, now, authority_evidence, prepare_evidence, effect):
        """Fresh command only: durable prepare -> effect -> verify -> commit.

        effect(detached_prepared_record) returns {now, evidence, boundary?} from
        independently collected postconditions. Existing pending attempts block,
        even if the prior caller died before invoking effect. Returned evidence
        is not itself trusted; the verifier must substantiate every claim.
        """
        request = copy.deepcopy(request)
        identity = request['identity']
        with self._locked() as fd:
            previous = self._load(fd, identity)
            if previous is None:
                _fail('ENROLLMENT_REQUIRED')
            journal = periods._existing(previous['ledger'], request)
            authority = self._authority(identity, previous, 'execute', authority_evidence)
            if journal and journal['phase'] == 'committed':
                # A prior caller may have lost the directory-fsync response.
                # Re-establish durability before returning an existing receipt.
                os.fsync(fd)
                return copy.deepcopy(journal['receipt'])
            if journal or previous['outcome'] != 'settled':
                _fail('RECONCILIATION_REQUIRED')
            prepared = periods.prepare_transition(previous['ledger'], request, now=now,
                                                   evidence=prepare_evidence, verify=self.verify)
            pending = self._publish(fd, identity, previous, prepared, 'pending',
                                    {'kind': 'prepared', 'authorityRef': authority})
            try:
                self._authority(identity, pending, 'effect', authority_evidence)
                if self._load(fd, identity) != pending:
                    _fail('CAS_CONFLICT')
                completion = effect(copy.deepcopy(pending))
                return self._finish(fd, pending, request, completion, authority_evidence, reconcile=False)
            except Exception:
                # Coordinated mode retains pending without any secondary write:
                # even a failed authority callback can have an uncertain external
                # outcome. Only evidence-only reconciliation may proceed.
                # Legacy mode retains its existing outcome_unknown behavior.
                if self.publication is None and self._load(fd, identity) == pending:
                    self._publish(fd, identity, pending, prepared, 'needs_reconciliation',
                                  {'kind': 'outcome_unknown', 'commandId': request['commandId']})
                raise

    def _finish(self, fd, pending, request, completion, authority_evidence, *, reconcile):
        if (not isinstance(completion, dict) or not {'now', 'evidence'} <= set(completion)
                or set(completion) - {'now', 'evidence', 'boundary'}):
            _fail('COMPLETION_INVALID')
        identity = request['identity']
        authority = self._authority(identity, pending, 'reconcile' if reconcile else 'commit', authority_evidence)
        reference = None
        if reconcile:
            reference = self._verify('reconcile', {'record': pending, 'request': request,
                                                   'completion': completion}, completion['evidence'])
        ledger, receipt = periods.commit_transition(
            pending['ledger'], request, expected_revision=pending['ledger']['revision'],
            now=completion['now'], evidence=completion['evidence'], verify=self.verify,
            boundary=completion.get('boundary'))
        self._publish(fd, identity, pending, ledger, 'settled',
                      {'kind': 'reconciled_commit' if reconcile else 'committed',
                       'authorityRef': authority, 'reconciliationRef': reference,
                       'commandId': request['commandId'], 'evidenceRef': receipt['evidenceRef']})
        return receipt

    def finish(self, request, *, expected_hash, completion, authority_evidence):
        """Evidence-only recovery of an applied operation. NEVER invokes effects.

        completion.now is the proven effective transition time, not an invented
        current timestamp to bypass the frozen policy. The reconcile verifier
        must also establish current access and accounting postconditions. A
        proven non-applied or unreconstructable outcome remains blocked for a
        future explicit policy; this API does not authorize another attempt.
        """
        request = copy.deepcopy(request)
        completion = copy.deepcopy(completion)
        identity = request['identity']
        with self._locked() as fd:
            current = self._load(fd, identity)
            if current is None:
                _fail('ENROLLMENT_REQUIRED')
            journal = periods._existing(current['ledger'], request)
            if journal and journal['phase'] == 'committed':
                self._authority(identity, current, 'receipt', authority_evidence)
                os.fsync(fd)
                return copy.deepcopy(journal['receipt'])
            if current['recordHash'] != expected_hash:
                _fail('CAS_CONFLICT')
            if not journal or current['outcome'] not in {'pending', 'needs_reconciliation'}:
                _fail('PENDING_REQUIRED')
            return self._finish(fd, current, request, completion, authority_evidence, reconcile=True)
