"""Fail closed when enrolled vendor code changes; never auto-enroll an update."""
import hashlib
import json
from pathlib import Path


def verify_vendor_manifest(path):
    if not path.is_file():
        raise ValueError('VENDOR_BASELINE_REQUIRED')
    manifest = json.loads(path.read_text())
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError('VENDOR_BASELINE_REQUIRED')
    for name, expected in manifest.items():
        if name == '__directories__':
            for directory, listing in expected.items():
                if not Path(directory).is_dir():
                    raise ValueError('VENDOR_VERSION_CHANGED')
                actual = sorted(p.name for p in Path(directory).iterdir() if p.is_file() and not p.name.startswith('.'))
                if actual != listing:
                    raise ValueError('VENDOR_VERSION_CHANGED')
            continue
        source = Path(name)
        if not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() != expected:
            raise ValueError('VENDOR_VERSION_CHANGED')


def vendor_sources():
    return sorted(set(Path('/usr/bin/api-serversellvpn').glob('*.sh')) | {
        Path('/usr/bin/api-serversellvpn/api.js'), Path('/usr/bin/cron_quota'), Path('/usr/bin/xp'),
    })
