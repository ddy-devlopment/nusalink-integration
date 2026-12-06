"""Read-only Linux evidence verifier for quota_period_store's exact interface.

No installed capability is enabled by this module. Construct TrustedVerifier with
paths chosen by protected application configuration, NEVER by an HTTP request.
SystemBoundary is the only injectable system boundary (systemd/Xray/proc); tests
replace it while retaining real files, hashes, locks and recovery validation.

SUPPORTED: authority for an existing exact, externally anchored store record;
CAS of a same-epoch collector sample reconstructed with quota_periods arithmetic.
Capture validates protected recovery bytes, identity, policy enrollment, vendor
manifest, config, restrictions, projections, and live exact named counters.

FAIL CLOSED: enrollment, preconditions, commit, reconciliation, reset/closure,
unlimited conversions and access restoration. Current quota_periods REQUEST_KEYS
has no explicit no-config-change claim and requires an expiry extension. Bridge
renewal calls edit_config; equal samples do NOT prove traffic quiescence. The
existing claim schema cannot authorize a restart-free top-up here. Postcondition
inspection below checks facts only and never grants commit authority.

External integration still REQUIRED:
* An independent protected authority issuer maintains a CURRENT anchor outside
  backup state, bound to exact record hash/sequence/revision, state directory
  inode, live Xray epoch and this caller's PID/start ticks/boot ID. No local read
  can detect rollback of BOTH a backup and its authority anchor. The issuer must
  use independent durable high-water/fencing; this module never issues anchors.
* Anchor schema below must be provisioned by that issuer. Validity is short-lived
  and challenge nonces are single-use within this process. Authority is never
  inferred from the ledger, a client boolean, or a recovery snapshot alone.
* Existing policy must add quotaPeriodEvidenceV2: nodeId, identities (keyed by
  entitlementId, exact identity), snapshotSha256 (same keys), manifestSha256,
  writerPaths (absolute audited writer paths), directories (manifest directory
  allowlist). That protected enrollment is an explicit operator/issuer decision.
  Hash verification proves known bytes, not exhaustive coverage of unknown
  writers; an audited complete allowlist and writer fencing remain prerequisites.
* archive(observation) must durably publish an immutable root JSON in evidence_root
  (private temp + file fsync + no-replace rename + directory fsync). Its returned
  basename is re-read and compared here. This callback archives only redacted
  evidence, not authority. The module itself performs no filesystem writes.
* Advance external anchors after durable store publications via a future
  coordinator. This read-only verifier cannot atomically update that separate
  authority with the current store: a stale anchor blocks subsequent operations.
* Runtime loaded-config attestation, node-wide quiescence, complete handoff,
  actual data-plane access and evidence-only recovery require the next coordinator
  and a versioned expanded claim schema. File presence and active systemd alone
  are not such proof. Do not advertise transition capability from capture().

Secret-bearing files must be owned by the effective UID and 0600; public machine
ID and writer files may be readable/executable but never group/world writable. Trusted directories
must not be group/world writable. Snapshot ID is SHA256 of complete protected
account JSON bytes. credentialIdentityHash is SHA256 of canonical JSON
[protocol, username, secret]. Neither raw credential nor account data is archived.
"""

import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

import quota_periods as periods
import quota_period_store as store
import quota_stats
import recovery_guard
import vendor_guard


def fail(code):
    raise ValueError('QUOTA_EVIDENCE_' + code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def read_protected(path, *, private=True):
    path = Path(path)
    parent = store._directory(path.parent)
    try:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            fail('UNSAFE_DIRECTORY')
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, 'rb') as stream:
            before = store._regular(stream.fileno(), private=private)
            if before.st_mode & 0o022:
                fail('UNSAFE_FILE')
            if before.st_size > 8 * 1024 * 1024:
                fail('FILE_TOO_LARGE')
            raw = stream.read(8 * 1024 * 1024 + 1)
            after = os.fstat(stream.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                fail('FILE_CHANGED')
            named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (after.st_dev, after.st_ino):
                fail('FILE_CHANGED')
            return raw
    finally:
        os.close(parent)


def load(path):
    return json.loads(read_protected(path), object_pairs_hook=store._pairs)


def held_lock(path):
    """Prove this process already holds WRITE flock on the named exact inode.

    Calling flock(LOCK_NB) would acquire a missing lock, so is not a proof.
    Linux fdinfo reports the actual lock, including its owning PID and inode.
    """
    parent = store._directory(Path(path).parent)
    try:
        wanted = os.stat(Path(path).name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISREG(wanted.st_mode) or wanted.st_nlink != 1:
            fail('LOCK_INVALID')
        for leaf in Path('/proc/self/fd').iterdir():
            try:
                info = os.fstat(int(leaf.name))
                if (info.st_dev, info.st_ino) != (wanted.st_dev, wanted.st_ino):
                    continue
                text = Path('/proc/self/fdinfo', leaf.name).read_text()
                if re.search(r'lock:\s+\d+: FLOCK\s+ADVISORY\s+WRITE\s+' + str(os.getpid()) + r'\s', text):
                    return {'device': info.st_dev, 'inode': info.st_ino, 'pid': os.getpid()}
            except (FileNotFoundError, OSError):
                continue
        fail('HELD_SHARED_LOCK_REQUIRED')
    finally:
        os.close(parent)


class SystemBoundary:
    def process(self):
        return store._process()

    def now(self):
        return int(time.time())

    def epoch(self):
        return quota_stats.epoch()

    def sample(self, username):
        return quota_stats.sample(username)

    def active(self):
        return subprocess.run(['systemctl', 'is-active', '--quiet', 'xray.service'],
                              timeout=5, check=False).returncode == 0


class TrustedVerifier:
    def __init__(self, *, root, state, policy, lock_path, anchor, evidence_root,
                 archive, system=None):
        self.root = Path(root).absolute()
        self.state = Path(state).absolute()
        self.policy = Path(policy).absolute()
        self.lock_path = Path(lock_path).absolute()
        self.anchor = Path(anchor).absolute()
        self.evidence_root = Path(evidence_root).absolute()
        if self.anchor == self.state or self.state in self.anchor.parents:
            fail('ANCHOR_MUST_BE_EXTERNAL')
        if not callable(archive):
            fail('DURABLE_ARCHIVER_REQUIRED')
        self.archive = archive
        self.system = system or SystemBoundary()
        self.nonces = set()

    def path(self, relative):
        return self.root / relative

    def _record(self, identity):
        fd = store._directory(self.state)
        try:
            metadata = os.fstat(fd)
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                fail('UNSAFE_STATE')
            # Reuse the store's chain/retention validation without taking a
            # second lock or invoking any authority callback.
            reader = store.QuotaPeriodStore(self.state, verify=self, lock_path=self.lock_path)
            record = reader._load(fd, identity)
            if record is None:
                fail('ENROLLMENT_UNSUPPORTED')
            return record, {'device': metadata.st_dev, 'inode': metadata.st_ino}
        finally:
            os.close(fd)

    def _anchor(self, identity, record, directory, epoch):
        anchor = load(self.anchor)
        expected = {'version': 1, 'identity': identity, 'process': self.system.process(),
                    'root': str(self.state), 'directory': directory, 'epoch': epoch,
                    'sequence': record['sequence'], 'recordHash': record['recordHash'],
                    'ledgerRevision': record['ledger']['revision']}
        if set(anchor) != set(expected) | {'issuedAt', 'expiresAt', 'issuerEvidenceRef'}:
            fail('ANCHOR_SCHEMA_UNSUPPORTED')
        if any(anchor[key] != value for key, value in expected.items()):
            fail('AUTHORITY_ANCHOR_MISMATCH')
        if (type(anchor['issuedAt']) is not int or type(anchor['expiresAt']) is not int
                or not anchor['issuedAt'] <= self.system.now() < anchor['expiresAt']
                or anchor['expiresAt'] - anchor['issuedAt'] > 60
                or not isinstance(anchor['issuerEvidenceRef'], str) or not anchor['issuerEvidenceRef'].strip()):
            fail('AUTHORITY_ANCHOR_EXPIRED')
        return digest(canonical(anchor))

    def capture(self, identity):
        """Read observations; does not assert quiescence or restoration of access."""
        periods._identity(identity)
        lock = held_lock(self.lock_path)
        tracked = {}

        def read(path, private=True):
            raw = read_protected(path, private=private)
            tracked[Path(path)] = (raw, private)
            return raw

        def document(path):
            return json.loads(read(path), object_pairs_hook=store._pairs)

        if identity['protocol'] not in {'vmess', 'vless', 'trojan'}:
            fail('PROTOCOL_UNSUPPORTED')
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', identity['entitlementId']):
            fail('ENTITLEMENT_INVALID')
        policy = document(self.policy)
        config = policy.get('quotaPeriodEvidenceV2', {})
        if (config.get('nodeId') != identity['nodeId']
                or config.get('identities', {}).get(identity['entitlementId']) != identity
                or policy.get('quotaEntitlements', {}).get(identity['entitlementId']) != identity['username']
                or policy.get('machineId') != read(self.path('etc/machine-id'), private=False).decode().strip()):
            fail('POLICY_ENROLLMENT_MISMATCH')
        fence = self.state / 'circuit-breaker.json'
        if os.path.lexists(fence):
            fail('NODE_FENCED')
        account_path = self.state / ('account-' + identity['entitlementId'] + '.json')
        account_raw = read(account_path)
        if (digest(account_raw) != identity['recoverySnapshotId']
                or config.get('snapshotSha256', {}).get(identity['entitlementId']) != digest(account_raw)):
            fail('RECOVERY_SNAPSHOT_MISMATCH')
        account = json.loads(account_raw, object_pairs_hook=store._pairs)
        protocol, username, secret = recovery_guard.validate_snapshot(account)
        if (protocol != identity['protocol'] or username != identity['username']
                or digest(canonical([protocol, username, secret])) != identity['credentialIdentityHash']):
            fail('CREDENTIAL_IDENTITY_MISMATCH')
        manifest_path = Path(policy['vendorManifest'])
        manifest_raw = read(manifest_path)
        if digest(manifest_raw) != config.get('manifestSha256'):
            fail('MANIFEST_NOT_ENROLLED')
        manifest = json.loads(manifest_raw, object_pairs_hook=store._pairs)
        if (not config.get('writerPaths') or set(manifest) - {'__directories__'} != set(config['writerPaths'])
                or manifest.get('__directories__') != config.get('directories')):
            fail('WRITER_COVERAGE_UNSUPPORTED')
        for name in config['writerPaths']:
            if digest(read(Path(name), private=False)) != manifest[name]:
                fail('WRITER_CHANGED')
        vendor_guard.verify_vendor_manifest(manifest_path)
        config_path = self.path('etc/xray/config.json')
        text = read(config_path).decode()
        # Require the legacy DBs to be explicit rather than treating absence as
        # evidence of no restriction or conflicting identity.
        for name in ['etc/xray/.lock.db', 'etc/xray/.userall.db'] + [
                f'etc/{p}/.{p}.db' for p in recovery_guard.MARKERS]:
            read(self.path(name))
        if recovery_guard.guard(account, config_path, self.root) != 'present':
            fail('IDENTITY_NOT_PRESENT')
        dates = {line.split()[2] for line in text.splitlines()
                 if len(line.split()) == 3 and line.split()[:2] == [recovery_guard.MARKERS[protocol], username]}
        if len(dates) != 1 or account.get('expiry') not in dates or account.get('access') != 'active':
            fail('CONFIG_EXPIRY_ACCESS_MISMATCH')
        date = next(iter(dates))
        cutoff = int(dt.datetime.combine(dt.date.fromisoformat(date), dt.time(),
                                        dt.timezone(dt.timedelta(hours=7))).timestamp())
        if cutoff <= self.system.now():
            fail('PROVIDER_EXPIRED')
        restrictions = document(self.state / ('restriction-account-' + identity['entitlementId'] + '.json'))
        # Preserve the bridge's explicit generation/confirmed phase; unknown or
        # locked legacy records cannot be promoted into v2 active authority.
        if (restrictions.get('phase') != 'confirmed' or restrictions.get('status') != 'unlocked'
                or restrictions.get('reasons') != [] or not isinstance(restrictions.get('generation'), str)
                or not restrictions['generation']):
            fail('RESTRICTIONS_UNSUPPORTED')
        restriction_view = {'generation': restrictions['generation'], 'phase': 'confirmed',
                            'access': 'active', 'reasons': []}
        def numeric(path):
            raw = read(path).decode().strip()
            if not re.fullmatch(r'[0-9]+', raw):
                fail('PROJECTION_INVALID')
            return int(raw)
        allowance = numeric(self.path(f'etc/{protocol}/{username}'))
        usage = numeric(self.path(f'etc/limit/{protocol}/{username}'))
        ip = numeric(self.path(f'etc/kyt/limit/{protocol}/ip/{username}'))
        if ip < 1:
            fail('IP_LIMIT_INVALID')
        before = self.system.epoch()
        sample = self.system.sample(username)
        if (set(sample) != {'epoch', 'uplink', 'downlink'}
                or sample['epoch'] != before or self.system.epoch() != before
                or any(type(sample[k]) is not int or sample[k] < 0 for k in ('uplink', 'downlink'))):
            fail('COUNTERS_UNCONFIRMED')
        if not self.system.active():
            fail('SERVICE_INACTIVE')
        record, directory = self._record(identity)
        anchor_hash = self._anchor(identity, record, directory, before)
        if record['ledger']['checkpoint']['epoch'] != before:
            fail('LEDGER_EPOCH_MISMATCH')
        if any(sample[key] < record['ledger']['checkpoint'][key] for key in ('uplink', 'downlink')):
            fail('COUNTER_REGRESSED')
        # Recheck protected observations after helper functions that read paths.
        if any(read_protected(path, private=private) != raw for path, (raw, private) in tracked.items()):
            fail('OBSERVATION_CHANGED')
        vendor_guard.verify_vendor_manifest(manifest_path)
        if os.path.lexists(fence) or held_lock(self.lock_path) != lock or self.system.epoch() != before:
            fail('OBSERVATION_CHANGED')
        if self._record(identity) != (record, directory) or self._anchor(identity, record, directory, before) != anchor_hash:
            fail('OBSERVATION_CHANGED')
        return {'identity': copy.deepcopy(identity), 'record': record, 'directory': directory,
                'lock': lock, 'process': self.system.process(), 'observedAt': self.system.now(),
                'sample': sample, 'providerExpiry': cutoff, 'allowanceBytes': allowance,
                'usageBytes': usage, 'ipLimit': ip, 'restrictions': restriction_view,
                'configHash': digest(text.encode()), 'anchorHash': anchor_hash,
                'files': {str(path): digest(raw) for path, (raw, _) in tracked.items()},
                'accessEvidence': 'configured_present_service_active_not_dataplane_attested'}

    def _archive(self, kind, claims, observation):
        payload = {'version': 1, 'kind': kind, 'claims': copy.deepcopy(claims),
                   'observation': copy.deepcopy(observation)}
        name = self.archive(copy.deepcopy(payload))
        if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*\.json', name):
            fail('EVIDENCE_ARCHIVE_INVALID')
        if load(self.evidence_root / name) != payload:
            fail('EVIDENCE_ARCHIVE_MISMATCH')
        return name + '#sha256=' + digest(canonical(payload))

    def inspect_postconditions(self, receipt):
        """Check observable facts only. This method is NOT a commit verifier."""
        observation = self.capture(receipt['identity'])
        if (receipt.get('resetApplied') is not False or receipt.get('mode') != 'finite'
                or receipt.get('restrictions') != observation['restrictions']
                or receipt.get('expiresAt') != observation['providerExpiry']
                or receipt.get('allowanceBytes') != observation['allowanceBytes']
                or receipt.get('periodUsedBytes') != observation['usageBytes']
                or {key: receipt.get('checkpoint', {}).get(key) for key in ('epoch', 'uplink', 'downlink')}
                != observation['sample']):
            fail('POSTCONDITIONS_MISMATCH')
        return observation

    def __call__(self, kind, claims, evidence):
        # Client evidence never supplies trusted facts. Only this fixed selector
        # is supported; boolean attestations and alternate schemas are rejected.
        if evidence != {'source': 'protected-node-observation-v1'}:
            fail('EVIDENCE_SCHEMA_UNSUPPORTED')
        held_lock(self.lock_path)
        if kind not in {'authority', 'cas'}:
            fail('TRANSITION_SCHEMA_UNSUPPORTED_NO_QUIESCENCE')
        if kind == 'authority':
            keys = {'identity', 'process', 'challenge', 'root', 'action', 'sequence',
                    'recordHash', 'ledgerRevision', 'checkpoint', 'outcome'}
            if set(claims) != keys or claims['action'] not in {'read', 'execute', 'cas', 'receipt'}:
                fail('AUTHORITY_SCHEMA_UNSUPPORTED')
            nonce = claims['challenge']
            if (not isinstance(nonce, str) or not re.fullmatch('[0-9a-f]{32}', nonce)
                    or nonce in self.nonces or claims['process'] != self.system.process()):
                fail('CHALLENGE_PROCESS_MISMATCH')
            self.nonces.add(nonce)
            observation = self.capture(claims['identity'])
            record = observation['record']
            expected = {'root': str(self.state), 'sequence': record['sequence'],
                        'recordHash': record['recordHash'], 'ledgerRevision': record['ledger']['revision'],
                        'checkpoint': record['ledger']['checkpoint'], 'outcome': record['outcome']}
            if any(claims[key] != value for key, value in expected.items()):
                fail('AUTHORITY_RECORD_MISMATCH')
        else:
            if set(claims) != {'previous', 'candidate'} or claims['previous'] is None:
                fail('CAS_SCHEMA_UNSUPPORTED')
            candidate = claims['candidate']
            observation = self.capture(candidate['identity'])
            previous = observation['record']
            if claims['previous'] != previous or previous['outcome'] != 'settled':
                fail('CAS_RECORD_MISMATCH')
            checkpoint = candidate['checkpoint']
            if {key: checkpoint[key] for key in ('epoch', 'uplink', 'downlink')} != observation['sample']:
                fail('CAS_SAMPLE_MISMATCH')
            expected = periods.apply_sample(previous['ledger'], candidate['identity'],
                                             previous['ledger']['revision'], checkpoint)
            if candidate != expected:
                fail('CAS_ARITHMETIC_MISMATCH')
            old = previous['ledger']
            if (old['currentPeriod']['mode'] != 'finite'
                    or old['currentPeriod']['allowanceBytes'] != observation['allowanceBytes']
                    or old['expiresAt'] != observation['providerExpiry']
                    or old['restrictions'] != observation['restrictions']
                    or observation['usageBytes'] != old['currentPeriod']['usedBytes']):
                fail('CAS_PROJECTIONS_MISMATCH')
        reference = self._archive(kind, claims, observation)
        # The archiver is an I/O boundary; ensure it did not lose the lock or
        # replace state/authority while persisting our evidence reference.
        if (held_lock(self.lock_path) != observation['lock']
                or self.system.epoch() != observation['sample']['epoch']
                or self._record(observation['identity']) != (observation['record'], observation['directory'])
                or self._anchor(observation['identity'], observation['record'], observation['directory'],
                                observation['sample']['epoch']) != observation['anchorHash']):
            fail('OBSERVATION_CHANGED')
        return reference
