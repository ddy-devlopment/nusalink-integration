"""Embedded in release install.sh; download and verify before executing payload."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile
import urllib.request
import uuid

RELEASE = None  # Replaced with the pinned release descriptor at build time.
MAX_ARCHIVE = 8 * 1024 * 1024
MAX_TOTAL = 32 * 1024 * 1024


def require(ok, code):
    if not ok:
        raise ValueError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def archive_files(path, release):
    raw = path.read_bytes()
    require(len(raw) <= MAX_ARCHIVE and sha(raw) == release['archiveSha256'], 'ARCHIVE_HASH_MISMATCH')
    files, total = {}, 0
    with tarfile.open(path, 'r:gz') as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            require(member.isfile() and not name.is_absolute() and len(name.parts) > 1
                    and name.parts[0] == 'nusalink-integration'
                    and all(re.fullmatch(r'[A-Za-z0-9_.-]+', p) and p not in ('.', '..') for p in name.parts)
                    and member.name == name.as_posix(), 'ARCHIVE_PATH_INVALID')
            relative = '/'.join(name.parts[1:])
            require(relative not in files and 0 <= member.size <= MAX_ARCHIVE, 'ARCHIVE_ENTRY_INVALID')
            total += member.size
            require(total <= MAX_TOTAL and len(files) < 256, 'ARCHIVE_BOUND')
            files[relative] = archive.extractfile(member).read()
    require('manifest.json' in files and sha(files['manifest.json']) == release['manifestSha256'], 'MANIFEST_HASH_MISMATCH')
    manifest = json.loads(files['manifest.json'])
    require(manifest.get('format') == 'nusalink-integration-release-v1'
            and manifest.get('readyForSales') is False
            and set(files) == set(manifest['files']) | {'manifest.json'}, 'MANIFEST_INVALID')
    for name, row in manifest['files'].items():
        require(row == {'sha256': sha(files[name]), 'bytes': len(files[name])}, 'PAYLOAD_HASH_MISMATCH')
    return files


def download(url, destination):
    require(url.startswith('https://github.com/'), 'DOWNLOAD_URL_INVALID')
    request = urllib.request.Request(url, headers={'User-Agent': 'nusalink-integration-installer'})
    with urllib.request.urlopen(request, timeout=60) as response:
        require(response.url.startswith('https://'), 'DOWNLOAD_TLS_REQUIRED')
        with destination.open('xb') as out:
            total = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                require(total <= MAX_ARCHIVE, 'DOWNLOAD_TOO_LARGE')
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())


def protected_directory(path):
    if not path.exists():
        path.mkdir(mode=0o700)
    info = path.lstat()
    require(not path.is_symlink() and path.is_dir() and info.st_uid == 0
            and info.st_mode & 0o077 == 0, 'DOWNLOAD_DIRECTORY_UNSAFE')


def bundle(release):
    parent = Path('/root/nusalink-downloads')
    protected_directory(parent)
    dest = parent / release['manifestSha256']
    if os.path.lexists(dest):
        protected_directory(dest)
        archive = dest / release['archive']
        require(not archive.is_symlink() and archive.is_file(), 'DOWNLOAD_INCOMPLETE_INSPECT')
        files = archive_files(archive, release)
        root = dest / 'nusalink-integration'
        require(root.is_dir() and not root.is_symlink(), 'EXTRACTION_INCOMPLETE_INSPECT')
        found = set()
        for p in root.rglob('*'):
            require(not p.is_symlink(), 'BUNDLE_SYMLINK')
            if p.is_file():
                name = p.relative_to(root).as_posix()
                require(name in files and p.read_bytes() == files[name], 'BUNDLE_CHANGED')
                found.add(name)
        require(found == set(files), 'BUNDLE_INCOMPLETE_INSPECT')
        return root
    dest.mkdir(mode=0o700)
    archive = dest / release['archive']
    url = 'https://github.com/' + release['repository'] + '/releases/download/' + release['tag'] + '/' + release['archive']
    download(url, archive)
    files = archive_files(archive, release)
    root = dest / 'nusalink-integration'
    root.mkdir(mode=0o700)
    for name, raw in files.items():
        path = root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open('xb') as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
    return root


def configure(root):
    settings = Path('/root/integration-settings.json')
    require(not os.path.lexists(settings), 'SETTINGS_EXISTS_PRESERVED')
    with open('/dev/tty', 'r+') as terminal:
        def ask(label):
            terminal.write(label + ': ')
            terminal.flush()
            value = terminal.readline()
            require(bool(value), 'INPUT_REQUIRED')
            return value.strip()
        value = {'host': ask('IPv4 VPS'), 'nodeId': ask('UUID node (kosong = UUID baru)') or str(uuid.uuid4()),
                 'backupRecipient': ask('Public key backup X25519 (base64)'),
                 'panelSshPublicKey': ask('Public key panel SSH (ssh-ed25519 ...)')}
    # Code has been verified against pinned archive and manifest before import.
    sys.path.insert(0, str(root / 'sources'))
    from fresh_vendor_profile import settings as validate
    value = validate(value)
    with settings.open('x') as out:
        json.dump(value, out)
        out.flush()
        os.fsync(out.fileno())
    print(json.dumps({'status': 'configured', 'path': str(settings), 'nextAction': 'preflight'}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('configure', 'preflight', 'install', 'status'))
    args = parser.parse_args()
    require(sys.platform == 'linux' and os.geteuid() == 0, 'LINUX_ROOT_REQUIRED')
    require((3, 10) <= sys.version_info[:2] < (3, 13), 'PYTHON_310_TO_312_REQUIRED')
    require(isinstance(RELEASE, dict), 'USE_GENERATED_INSTALL_SH')
    os.umask(0o077)
    root = bundle(RELEASE)
    if args.action == 'configure':
        configure(root)
        return 0
    return subprocess.run([sys.executable, '-B', str(root / 'install.py'), args.action,
        '--sha256', RELEASE['manifestSha256'], '--settings', '/root/integration-settings.json'], check=False).returncode


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        # Do not echo URLs with tokens, settings or subprocess output on failure.
        message = str(error)
        code = message if re.fullmatch('[A-Z_0-9]+', message) else type(error).__name__
        print(json.dumps({'status': 'unconfirmed', 'code': code, 'automaticReplayAllowed': False}), file=sys.stderr)
        raise SystemExit(1)
