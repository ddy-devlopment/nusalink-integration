"""Local Linux launch provenance and restart-free metadata coordinator.

This is NOT an attestation importer for an already-running systemd process. The
launcher passes canonical runtime JSON in a sealed memfd to a pinned executable;
verification inspects that same live process, executable, command line and sealed
FD. A durable lease excludes legacy cooperating writers before process creation.
No code here restarts/stops an existing service or enables bridge renewal.

The lease is deliberately single-use for a metadata transaction. After a commit,
new transactions require a future journal-backed provenance succession protocol;
recovery of the original transaction remains possible. Never delete a lease to
"refresh" evidence. Launch failures and crashes retain it indefinitely.
"""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import stat
import uuid

import xray_expiry_metadata as metadata
from quota_period_evidence import read_protected


LEASE = 'xray-loaded-config.json'
SEALS = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE


def fail(code):
    raise ValueError('XRAY_PROVENANCE_' + code)


def legacy_writer_guard(state):
    """A pending launch/metadata intent is a fence even before circuit creation."""
    state = Path(state)
    if os.path.lexists(state / LEASE):
        fail('COORDINATED_WRITER_REQUIRED')
    if os.path.lexists(state / 'circuit-breaker.json'):
        fail('NODE_FENCED')
    for path in state.glob('expiry-metadata-*-000001.json'):
        initial = metadata.parse(read_protected(path))
        command = initial['event']['plan']['commandId']
        # Reuse full chain validation rather than trusting a terminal filename.
        reader = object.__new__(metadata.Coordinator)
        reader.state = state
        history = reader._load(command)
        if history[-1]['event']['kind'] not in {'committed', 'rolled_back'}:
            fail('METADATA_PENDING')


def process_epoch(pid):
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    if fields[0] == 'Z':
        fail('PROCESS_NOT_RUNNING')
    return Path('/proc/sys/kernel/random/boot_id').read_text().strip() + f':{pid}:' + fields[19]


def executable_digest(path, *, proc_exe=False):
    """Bounded streaming hash; binary size is independent of JSON document caps.

    Only the kernel's /proc/PID/exe reference may follow a symlink. Ordinary
    launch paths retain the protected-directory/no-follow ownership checks.
    """
    path = Path(path)
    directory = None
    try:
        if proc_exe:
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        else:
            directory = metadata.durable._directory(path.parent)
            parent = os.fstat(directory)
            if parent.st_uid != os.geteuid() or parent.st_mode & 0o022:
                fail('EXECUTABLE_DIRECTORY_UNSAFE')
            fd = os.open(path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, 'rb') as stream:
            before = metadata.durable._regular(stream.fileno(), private=False)
            if before.st_mode & 0o022 or not before.st_mode & stat.S_IXUSR:
                fail('EXECUTABLE_UNSAFE')
            if before.st_size > 256 * 1024 * 1024:
                fail('EXECUTABLE_TOO_LARGE')
            digest = hashlib.sha256()
            remaining = before.st_size
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    fail('EXECUTABLE_CHANGED')
                digest.update(chunk)
                remaining -= len(chunk)
            after = os.fstat(stream.fileno())
            if stream.read(1) or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                fail('EXECUTABLE_CHANGED')
            named = os.stat(path if proc_exe else path.name, dir_fd=directory,
                            follow_symlinks=proc_exe)
            if (named.st_dev, named.st_ino) != (after.st_dev, after.st_ino):
                fail('EXECUTABLE_CHANGED')
            return digest.hexdigest()
    finally:
        if directory is not None:
            os.close(directory)


def inspect_process(pid, descriptor, executable, executable_hash, runtime_bytes):
    before = process_epoch(pid)
    proc = Path(f'/proc/{pid}')
    expected_args = [str(executable), 'run', '-format', 'json', '-config', f'/proc/self/fd/{descriptor}']
    if (proc / 'cmdline').read_bytes().split(b'\0') != [s.encode() for s in expected_args] + [b'']:
        fail('COMMAND_LINE_CHANGED')
    if os.readlink(proc / 'exe') != str(executable):
        fail('EXECUTABLE_CHANGED')
    if executable_digest(proc / 'exe', proc_exe=True) != executable_hash:
        fail('EXECUTABLE_CHANGED')
    fd = os.open(proc / f'fd/{descriptor}', os.O_RDONLY)
    try:
        if fcntl.fcntl(fd, fcntl.F_GET_SEALS) != SEALS:
            fail('CONFIG_NOT_SEALED')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            raw = stream.read(len(runtime_bytes) + 1)
        if raw != runtime_bytes:
            fail('LOADED_CONFIG_CHANGED')
    finally:
        os.close(fd)
    if process_epoch(pid) != before:
        fail('PROCESS_CHANGED')
    return before


class LaunchProvenance:
    def __init__(self, coordinator):
        self.coordinator = coordinator
        self.path = coordinator.state / LEASE

    def launch(self, *, executable, executable_hash):
        """Launch a NEW foreground process only; caller owns readiness/supervision.

        executable/hash are trusted operator inputs, never request parameters.
        Return Popen for explicit lifecycle ownership. No automatic retry/cleanup.
        """
        c = self.coordinator
        c._lock()
        legacy_writer_guard(c.state)
        if c.system.active():
            fail('EXISTING_SERVICE_ACTIVE')
        executable = Path(executable).absolute()
        if executable_digest(executable) != executable_hash:
            fail('EXECUTABLE_NOT_PINNED')
        config = c.root / 'etc/xray/config.json'
        ctime = config.stat().st_ctime_ns
        initial = metadata.signature(config)
        runtime_bytes = metadata.raw_json(metadata.runtime(read_protected(config)))
        if metadata.signature(config) != initial or config.stat().st_ctime_ns != ctime:
            fail('CONFIG_CHANGED')
        fd = os.memfd_create('wiralink-xray-runtime', os.MFD_ALLOW_SEALING)
        try:
            with os.fdopen(os.dup(fd), 'wb') as stream:
                stream.write(runtime_bytes)
                stream.flush()
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
            intent = {'version': 1, 'generation': uuid.uuid4().hex, 'config': str(config),
                      'initial': initial, 'configCtimeNs': ctime,
                      'runtime': metadata.encoded(runtime_bytes),
                      'executable': str(executable), 'executableHash': executable_hash,
                      'descriptor': fd}
            # Lease first: a crash before/after spawn is never permission to retry.
            c._atomic_new(self.path, metadata.raw_json(intent))
            child = subprocess.Popen([str(executable), 'run', '-format', 'json', '-config', f'/proc/self/fd/{fd}'],
                                     pass_fds=(fd,), stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Popen's exec-error handshake means the child has exec'd, not that
            # Xray is ready or accepting traffic. No access claim is made here.
            # Persist birth identity, not an access/readiness assertion. /proc
            # cmdline may still be transient immediately after exec's pipe closes;
            # every later verifier checks executable/argv/seals without retries.
            evidence = dict(intent, pid=child.pid, epoch=process_epoch(child.pid))
            c._atomic_new(c.state / ('xray-loaded-process-' + intent['generation'] + '.json'),
                          metadata.raw_json(evidence))
            return child
        finally:
            os.close(fd)

    def verify(self):
        c = self.coordinator
        c._lock()
        intent = metadata.parse(read_protected(self.path))
        generation = intent['generation']
        if not isinstance(generation, str) or len(generation) != 32 or any(ch not in '0123456789abcdef' for ch in generation):
            fail('LEASE_INVALID')
        evidence = metadata.parse(read_protected(c.state / ('xray-loaded-process-' + generation + '.json')))
        if {k: v for k, v in evidence.items() if k not in {'pid', 'epoch'}} != intent:
            fail('LEASE_MISMATCH')
        if intent['config'] != str(c.root / 'etc/xray/config.json'):
            fail('PATH_MISMATCH')
        epoch = inspect_process(evidence['pid'], intent['descriptor'], Path(intent['executable']),
                                intent['executableHash'], metadata.decoded(intent['runtime']))
        if epoch != evidence['epoch']:
            fail('STALE_PROCESS_EVIDENCE')
        return evidence


class ProvenanceCoordinator(metadata.Coordinator):
    """Real sealed-process provenance, not a caller-provided verified boolean."""
    def _initial(self, plan):
        evidence = LaunchProvenance(self).verify()
        actual = super()._initial(plan)
        if (actual['config'] != evidence['initial'] or
                (self.root / 'etc/xray/config.json').stat().st_ctime_ns != evidence['configCtimeNs']):
            fail('STALE_CONFIG_EVIDENCE')
        if plan['runtimeHash'] != metadata.sha(metadata.decoded(evidence['runtime'])):
            fail('RUNTIME_MISMATCH')
        return actual

    def _live(self, epoch):
        evidence = LaunchProvenance(self).verify()
        if evidence['epoch'] != epoch:
            fail('STALE_PROCESS_EVIDENCE')
        super()._live(epoch)
