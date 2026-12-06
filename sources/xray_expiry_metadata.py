"""Offline-ready, restart-free *provider expiry metadata* transaction boundary.

No paid-renewal integration, quota/capability change, service restart or traffic closure.
This updates only four enrolled marker dates, one exact protocol DB expiry field,
and the protected account's expiry/marker snapshot (and data.expired if present).
Entitlement expiry and commercial terms are deliberately outside this contract.

build_plan is pure. Its caller supplies the audited four anchors, not anchors
learned from a request. Runtime JSON (whole-line #/ // comments removed, duplicate
keys rejected) must parse and remain identical. Every non-marker config byte and
every client entry byte stays identical. DB guard inputs include all protocol
DBs, .userall.db and .lock.db, even when empty. Missing is not an empty DB.

Coordinator requires trusted paths and an already-held shared VPN flock FD.
All node writers must respect that lock AND circuit-breaker.json. This is NOT a
multi-file atomic filesystem transaction: it durably fences, stages each file,
journals inode/hash-bound write intents, atomically replaces one file at a time,
and fsyncs each directory. An interruption leaves evidence and blocks redispatch.
Explicit recover('rollback'|'commit') uses recorded exact file ownership, never
blindly replays an operation. Foreign bytes OR an intervening inode are preserved.
Even rollback requires the same live epoch and active service; otherwise the
fence remains for a future node-wide coordinator. This cannot recover lost traffic.

Root-level expiry-metadata-*.json journals retain full before/after bytes forever
and fit root-JSON encrypted backup inventory. They contain customer secrets and
must remain private. Unknown .tmp staging files are evidence, never auto-promoted
or removed. Journal sequence/hash CAS is for cooperating flock writers, not a
claim of kernel-wide multi-file CAS against bypassing writers.

The base Coordinator proves unchanged on-disk runtime JSON and unchanged live
epoch, NOT loaded config attestation or complete writer coverage. The local
xray_loaded_config.ProvenanceCoordinator additionally verifies a sealed-config
launch, and legacy bridge/vendor/collector entrypoints reject its durable lease.
It is not systemd integration or complete writer coverage. Existing reset guards
stay in force. SystemBoundary's only calls are read-only epoch/is-active queries.
"""

import base64
import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import uuid

import quota_period_store as durable
from quota_period_evidence import SystemBoundary, held_lock, read_protected
import recovery_guard


DB_KEYS = {'ssh', 'vmess', 'vless', 'trojan', 'userall', 'locks'}


def fail(code):
    raise ValueError('XRAY_METADATA_' + code)


def raw_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def parse(raw):
    return json.loads(raw, object_pairs_hook=durable._pairs,
                      parse_constant=lambda _: fail('JSON_NONFINITE'))


def runtime(raw):
    text = raw.decode('utf-8')
    return parse('\n'.join(line for line in text.splitlines()
                           if not line.lstrip().startswith(('#', '//'))))


def encoded(raw):
    return {'sha256': sha(raw), 'base64': base64.b64encode(raw).decode()}


def decoded(value):
    if set(value) != {'sha256', 'base64'}:
        fail('PLAN_INVALID')
    raw = base64.b64decode(value['base64'], validate=True)
    if sha(raw) != value['sha256']:
        fail('PLAN_HASH_MISMATCH')
    return raw


def _date(value):
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
        fail('DATE_INVALID')
    return dt.date.fromisoformat(value)


def build_plan(*, command_id, config, account, databases, anchors, new_expiry):
    """Pure exact-byte plan. Validates foreign identities across every DB/config."""
    if not isinstance(command_id, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', command_id):
        fail('COMMAND_INVALID')
    if (not isinstance(anchors, list) or len(anchors) != 4 or len(set(anchors)) != 4
            or any(not isinstance(a, str) or not re.fullmatch(r'#[A-Za-z0-9_-]+', a) for a in anchors)
            or set(databases) != DB_KEYS):
        fail('ENROLLMENT_INVALID')
    snapshot = parse(account)
    protocol, username, secret = recovery_guard.validate_snapshot(snapshot)
    if protocol not in {'vmess', 'vless', 'trojan'} or snapshot.get('access') != 'active':
        fail('IDENTITY_NOT_ACTIVE_XRAY')
    old_expiry = snapshot.get('expiry')
    if _date(new_expiry) <= _date(old_expiry):
        fail('EXPIRY_NOT_EXTENDED')
    blocks = snapshot['blocks']
    if len(blocks) != 4 or {block['anchor'] for block in blocks} != set(anchors):
        fail('FOUR_BLOCKS_REQUIRED')
    marker = recovery_guard.MARKERS[protocol]
    lines = config.decode().splitlines(keepends=True)
    changed = list(lines)
    matched = {}
    for anchor in anchors:
        if sum(line.strip() == anchor for line in lines) != 1:
            fail('ANCHOR_AMBIGUOUS')
    for index, line in enumerate(lines):
        words = line.split()
        if len(words) >= 2 and words[0] in recovery_guard.MARKERS.values() and words[1] == username:
            if (words != [marker, username, old_expiry] or index + 1 >= len(lines)
                    or not line.endswith(('\n', '\r\n'))):
                fail('MARKER_MISMATCH')
            anchor = next((value.strip() for value in reversed(lines[:index])
                           if re.fullmatch(r'#[A-Za-z0-9_-]+', value.strip())), None)
            if anchor not in anchors or anchor in matched:
                fail('BLOCK_AMBIGUOUS')
            block = next(block for block in blocks if block['anchor'] == anchor)
            # Existing bridge snapshots include line endings. Require exact bytes,
            # not merely equality after parsing a client object.
            if block['marker'] != line or block['entry'] != lines[index + 1]:
                fail('SNAPSHOT_BLOCK_MISMATCH')
            changed[index] = line.replace(old_expiry, new_expiry)
            matched[anchor] = index
    if set(matched) != set(anchors):
        fail('FOUR_BLOCKS_REQUIRED')
    parsed = runtime(config)
    clients = []

    def walk(value):
        if isinstance(value, dict):
            if value.get('email') == username or value.get('id') == secret or value.get('password') == secret:
                clients.append(value)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)
    walk(parsed)
    expected_clients = [recovery_guard.fields(block['entry']) for block in blocks]
    if sorted(map(raw_json, clients)) != sorted(map(raw_json, expected_clients)):
        fail('RUNTIME_IDENTITY_CONFLICT')
    new_config = ''.join(changed).encode()
    if runtime(new_config) != parsed:
        fail('RUNTIME_CHANGED')
    target_rows = []
    for name, raw in databases.items():
        for index, line in enumerate(raw.decode().splitlines(keepends=True)):
            words = line.split()
            if username not in words and secret not in words:
                continue
            if name == 'locks':
                fail('VENDOR_LOCK_PRESENT')
            if name == 'userall':
                if words != [marker, username, secret]:
                    fail('IDENTITY_DB_CONFLICT')
            elif name != protocol:
                fail('IDENTITY_DB_CONFLICT')
            elif (len(words) != 6 or words[:4] != ['###', username, old_expiry, secret]
                  or not re.fullmatch(r'[0-9]+', words[4]) or not re.fullmatch(r'[1-9][0-9]*', words[5])):
                fail('IDENTITY_DB_CONFLICT')
            if name == protocol:
                target_rows.append(index)
    userall = [row.split() for row in databases['userall'].decode().splitlines()
               if username in row.split() or secret in row.split()]
    if len(target_rows) != 1 or len(userall) != 1:
        fail('IDENTITY_DB_AMBIGUOUS')
    db_lines = databases[protocol].decode().splitlines(keepends=True)
    row = target_rows[0]
    # Token-position replacement preserves whitespace, quotas, IP limits and all
    # foreign rows. Never replace a matching date inside credentials/other fields.
    fields = list(re.finditer(r'\S+', db_lines[row]))
    start, end = fields[2].span()
    db_lines[row] = db_lines[row][:start] + new_expiry + db_lines[row][end:]
    new_snapshot = copy.deepcopy(snapshot)
    new_snapshot['expiry'] = new_expiry
    for block in new_snapshot['blocks']:
        block['marker'] = changed[matched[block['anchor']]]
    if 'expired' in new_snapshot.get('data', {}):
        if new_snapshot['data']['expired'] != old_expiry:
            fail('SNAPSHOT_EXPIRY_MISMATCH')
        new_snapshot['data']['expired'] = new_expiry
    changes = {
        'config': {'before': encoded(config), 'after': encoded(new_config)},
        'database': {'before': encoded(databases[protocol]), 'after': encoded(''.join(db_lines).encode())},
        'account': {'before': encoded(account), 'after': encoded(raw_json(new_snapshot) + b'\n')},
    }
    return {'version': 1, 'commandId': command_id, 'protocol': protocol, 'username': username,
            'credentialIdentityHash': sha(raw_json([protocol, username, secret])),
            'oldExpiry': old_expiry, 'newExpiry': new_expiry, 'anchors': list(anchors),
            'runtimeHash': sha(raw_json(parsed)), 'changes': changes,
            'databases': {key: encoded(raw) for key, raw in databases.items()}}


def validate_plan(plan):
    """Rebuild rather than trusting hashes or caller supplied candidate bytes."""
    expected = build_plan(command_id=plan['commandId'], config=decoded(plan['changes']['config']['before']),
                          account=decoded(plan['changes']['account']['before']),
                          databases={key: decoded(value) for key, value in plan['databases'].items()},
                          anchors=plan['anchors'], new_expiry=plan['newExpiry'])
    if expected != plan:
        fail('PLAN_MISMATCH')
    return copy.deepcopy(plan)


def signature(path):
    before = os.stat(path, follow_symlinks=False)
    raw = read_protected(path)
    info = os.stat(path, follow_symlinks=False)
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns):
        fail('OBSERVATION_CHANGED')
    return {'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode),
            'uid': info.st_uid, 'gid': info.st_gid, 'size': info.st_size,
            'mtimeNs': info.st_mtime_ns, 'sha256': sha(raw)}


class Coordinator:
    def __init__(self, *, root, state, account_path, anchors, lock_path, lock_fd, system=None):
        self.root, self.state = Path(root).absolute(), Path(state).absolute()
        self.account_path = Path(account_path).absolute()
        self.anchors = list(anchors)
        self.lock_path, self.lock_fd = Path(lock_path).absolute(), lock_fd
        self.system = system or SystemBoundary()
        self.fence = self.state / 'circuit-breaker.json'

    def _lock(self):
        lock = held_lock(self.lock_path)
        fd = os.fstat(self.lock_fd)
        if (fd.st_dev, fd.st_ino) != (lock['device'], lock['inode']):
            fail('INHERITED_LOCK_MISMATCH')
        # An unrelated FD for the same inode is not the inherited flock handle.
        if not re.search(r'lock:\s+\d+: FLOCK\s+ADVISORY\s+WRITE\s+' + str(os.getpid()) + r'\s',
                         Path(f'/proc/self/fdinfo/{self.lock_fd}').read_text()):
            fail('INHERITED_LOCK_NOT_HELD')
        info = os.stat(self.state, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            fail('STATE_NOT_PRIVATE')
        return lock

    def _db_paths(self):
        return {**{p: self.root / f'etc/{p}/.{p}.db' for p in ('ssh', 'vmess', 'vless', 'trojan')},
                'userall': self.root / 'etc/xray/.userall.db', 'locks': self.root / 'etc/xray/.lock.db'}

    def _paths(self, plan):
        return {'config': self.root / 'etc/xray/config.json', 'database': self._db_paths()[plan['protocol']],
                'account': self.account_path}

    def _prefix(self, command):
        return 'expiry-metadata-' + sha(command.encode()) + '-'

    def _load(self, command):
        result = []
        for index, path in enumerate(sorted(self.state.glob(self._prefix(command) + '*.json')), 1):
            if path.name != self._prefix(command) + f'{index:06d}.json':
                fail('JOURNAL_GAP')
            record = parse(read_protected(path))
            body = {key: value for key, value in record.items() if key != 'hash'}
            if (record['hash'] != sha(raw_json(body)) or record['sequence'] != index
                    or record['previousHash'] != (result[-1]['hash'] if result else None)):
                fail('JOURNAL_CORRUPT')
            result.append(record)
        return result

    def _append(self, command, history, event):
        self._lock()
        if self._load(command) != history:
            fail('JOURNAL_CAS_CONFLICT')
        body = {'version': 1, 'sequence': len(history) + 1,
                'previousHash': history[-1]['hash'] if history else None, 'event': event}
        body['hash'] = sha(raw_json(body))
        self._atomic_new(self.state / (self._prefix(command) + f'{len(history) + 1:06d}.json'), raw_json(body))
        return history + [body]

    def _atomic_new(self, path, raw):
        fd = durable._directory(path.parent)
        temp = '.expiry-metadata-' + uuid.uuid4().hex + '.tmp'
        try:
            handle = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            with os.fdopen(handle, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            durable._publish_name(fd, temp, path.name)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _live(self, epoch):
        self._lock()
        if not self.system.active() or self.system.epoch() != epoch:
            fail('RUNNING_EPOCH_UNCONFIRMED')

    def _other_pending(self, command):
        for path in self.state.glob('expiry-metadata-*-000001.json'):
            initial = parse(read_protected(path))
            other = initial['event']['plan']['commandId']
            if other != command:
                history = self._load(other)
                if history[-1]['event']['kind'] not in {'committed', 'rolled_back'}:
                    fail('OTHER_TRANSITION_PENDING')

    def plan(self, *, command_id, new_expiry):
        self._lock()
        if os.path.lexists(self.fence):
            fail('NODE_FENCED')
        self._other_pending(command_id)
        return build_plan(command_id=command_id, new_expiry=new_expiry, anchors=self.anchors,
                          config=read_protected(self.root / 'etc/xray/config.json'),
                          account=read_protected(self.account_path),
                          databases={name: read_protected(path) for name, path in self._db_paths().items()})

    def _initial(self, plan):
        if plan['anchors'] != self.anchors:
            fail('ANCHOR_ENROLLMENT_MISMATCH')
        paths = self._paths(plan)
        for name, path in paths.items():
            if read_protected(path) != decoded(plan['changes'][name]['before']):
                fail('BEFORE_HASH_CAS_CONFLICT')
        for name, path in self._db_paths().items():
            if read_protected(path) != decoded(plan['databases'][name]):
                fail('DB_GUARD_CONFLICT')
        return {name: signature(path) for name, path in paths.items()}

    def _check(self, plan, history):
        """Accept only original or our latest journaled publication inode+hash."""
        self._live(history[0]['event']['epoch'])
        if history[0]['event']['paths'] != {key: str(path) for key, path in self._paths(plan).items()}:
            fail('PATH_BINDING_MISMATCH')
        if read_protected(self.fence) != raw_json(history[0]['event']['fence']):
            fail('FENCE_OWNERSHIP_CONFLICT')
        paths = self._paths(plan)
        allowed = {key: [value] for key, value in history[0]['event']['initial'].items()}
        for record in history:
            event = record['event']
            if event['kind'] == 'write_intent':
                allowed[event['file']] = [event['from'], event['staged']]
            elif event['kind'] == 'published':
                allowed[event['file']] = [event['signature']]
        actual = {key: signature(path) for key, path in paths.items()}
        if any(value not in allowed[key] for key, value in actual.items()):
            fail('INTERVENING_WRITE_CONFLICT')
        for key, path in self._db_paths().items():
            if key != plan['protocol'] and read_protected(path) != decoded(plan['databases'][key]):
                fail('DB_GUARD_CONFLICT')
        return actual

    def _write(self, plan, history, key, direction):
        actual = self._check(plan, history)
        path = self._paths(plan)[key]
        desired = decoded(plan['changes'][key][direction])
        if actual[key]['sha256'] == sha(desired):
            return history
        parent = durable._directory(path.parent)
        temporary = '.expiry-metadata-' + uuid.uuid4().hex + '.tmp'
        try:
            handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=parent)
            with os.fdopen(handle, 'wb') as stream:
                os.fchown(stream.fileno(), actual[key]['uid'], actual[key]['gid'])
                stream.write(desired)
                stream.flush()
                os.fsync(stream.fileno())
            staged = signature(path.parent / temporary)
            history = self._append(plan['commandId'], history, {'kind': 'write_intent', 'file': key,
                'direction': direction, 'from': actual[key], 'staged': staged, 'temporary': temporary})
            if self._check(plan, history)[key] != actual[key]:
                fail('BEFORE_HASH_CAS_CONFLICT')
            # Every participating writer must hold flock. This recheck does not
            # pretend to fence an uncooperative writer in the rename syscall gap.
            os.replace(temporary, path.name, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
            if signature(path) != staged:
                fail('AFTER_HASH_CAS_CONFLICT')
            return self._append(plan['commandId'], history, {'kind': 'published', 'file': key,
                                                            'direction': direction, 'signature': staged})
        finally:
            os.close(parent)

    def _complete(self, plan, history, direction):
        actual = self._check(plan, history)
        if any(actual[key]['sha256'] != plan['changes'][key][direction]['sha256'] for key in actual):
            fail('POSTCONDITIONS_INCOMPLETE')
        if sha(raw_json(runtime(read_protected(self._paths(plan)['config'])))) != plan['runtimeHash']:
            fail('RUNTIME_CHANGED')
        kind = 'committed' if direction == 'after' else 'rolled_back'
        receipt = {'version': 1, 'commandId': plan['commandId'], 'planHash': sha(raw_json(plan)),
                   'status': kind, 'epoch': history[0]['event']['epoch'], 'restartPerformed': False,
                   'oldExpiry': plan['oldExpiry'], 'newExpiry': plan['newExpiry'],
                   'runtimeHash': plan['runtimeHash'], 'files': actual}
        history = self._append(plan['commandId'], history, {'kind': kind, 'receipt': receipt})
        self._check(plan, history)
        self._release_fence(history)
        return receipt

    def _release_fence(self, history):
        self._live(history[0]['event']['epoch'])
        if not os.path.lexists(self.fence):
            return
        if read_protected(self.fence) != raw_json(history[0]['event']['fence']):
            fail('FENCE_OWNERSHIP_CONFLICT')
        parent = durable._directory(self.state)
        try:
            os.unlink(self.fence.name, dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)

    def execute(self, plan):
        plan = validate_plan(plan)
        self._lock()
        history = self._load(plan['commandId'])
        if history:
            if history[0]['event']['plan'] != plan:
                fail('COMMAND_CONFLICT')
            if history[0]['event']['paths'] != {key: str(path) for key, path in self._paths(plan).items()}:
                fail('PATH_BINDING_MISMATCH')
            if history[-1]['event']['kind'] in {'committed', 'rolled_back'}:
                # Historical receipt only; fence cleanup requires explicit recover.
                return copy.deepcopy(history[-1]['event']['receipt'])
            fail('OUTCOME_UNKNOWN_RECOVERY_REQUIRED')
        self._other_pending(plan['commandId'])
        if os.path.lexists(self.fence):
            fail('NODE_FENCED')
        initial = self._initial(plan)
        epoch = self.system.epoch()
        self._live(epoch)
        fence = {'reason': 'XRAY_EXPIRY_METADATA_PENDING', 'commandId': plan['commandId'],
                 'generation': uuid.uuid4().hex, 'planHash': sha(raw_json(plan)), 'epoch': epoch}
        history = self._append(plan['commandId'], [], {'kind': 'prepared', 'plan': plan,
                              'epoch': epoch, 'initial': initial, 'fence': fence,
                              'paths': {key: str(path) for key, path in self._paths(plan).items()}})
        self._atomic_new(self.fence, raw_json(fence))
        for key in ('config', 'database', 'account'):
            history = self._write(plan, history, key, 'after')
        return self._complete(plan, history, 'after')

    def recover(self, plan, *, expected_journal_hash, action):
        """Explicit evidence-bound recovery; commit only if ALL after bytes exist.

        rollback restores only exact journal-owned files. A crash during rollback
        is itself journaled and must be explicitly reconciled again with a fresh
        journal hash. Never infer missing counters or resume an interrupted effect.
        """
        plan = validate_plan(plan)
        self._lock()
        history = self._load(plan['commandId'])
        if not history or history[0]['event']['plan'] != plan:
            fail('COMMAND_CONFLICT')
        if history[0]['event']['paths'] != {key: str(path) for key, path in self._paths(plan).items()}:
            fail('PATH_BINDING_MISMATCH')
        if history[-1]['hash'] != expected_journal_hash:
            fail('JOURNAL_CAS_CONFLICT')
        if action not in {'rollback', 'commit'}:
            fail('RECOVERY_ACTION_INVALID')
        self._other_pending(plan['commandId'])
        if history[-1]['event']['kind'] in {'committed', 'rolled_back'}:
            if os.path.lexists(self.fence):
                self._check(plan, history)
                self._release_fence(history)
            return copy.deepcopy(history[-1]['event']['receipt'])
        if not os.path.lexists(self.fence):
            # Only the prepare-before-fence crash window permits fence creation.
            if len(history) != 1 or self._initial(plan) != history[0]['event']['initial']:
                fail('FENCE_MISSING')
            self._live(history[0]['event']['epoch'])
            self._atomic_new(self.fence, raw_json(history[0]['event']['fence']))
        self._check(plan, history)
        if action == 'rollback':
            for key in ('account', 'database', 'config'):
                history = self._write(plan, history, key, 'before')
        return self._complete(plan, history, 'before' if action == 'rollback' else 'after')
