"""Archive rejection and fresh-only boundaries; no network or live installation."""
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'sources'), str(ROOT / 'tools')]
import bootstrap
import integration_release
import node_identity


class DistributionTests(unittest.TestCase):
    def test_identity_requires_fresh_policy(self):
        policy = dict(machineId='1' * 32, host='8.' + '8.4.4', nodeId=str(uuid.uuid4()),
                      installationId=str(uuid.uuid4()), installationProfile='fresh-vendor-v1')
        self.assertEqual(node_identity.require_runtime(policy, '1' * 32), policy['host'])
        with self.assertRaises(ValueError):
            node_identity.require_runtime(policy, '2' * 32)
        del policy['installationProfile']
        with self.assertRaises(ValueError):
            node_identity.require_runtime(policy, '1' * 32)

    def test_real_package_tamper_and_extract_boundaries(self):
        with tempfile.TemporaryDirectory() as temp:
            built = integration_release.build(ROOT / 'vendor-engine', temp)
            archive = Path(built['path'])
            descriptor = dict(archiveSha256=built['sha256'], manifestSha256=built['manifestSha256'])
            files = bootstrap.archive_files(archive, descriptor)
            self.assertIn('install.py', files)
            self.assertNotIn('sources/verify_historical_fixture_closeout.py', files)
            original = archive.read_bytes()
            archive.write_bytes(original + b'changed')
            with self.assertRaisesRegex(ValueError, 'ARCHIVE_HASH_MISMATCH'):
                bootstrap.archive_files(archive, descriptor)
            archive.write_bytes(original)
            for name, symlink in (('../outside', False), ('nusalink-integration/link', True)):
                with tarfile.open(archive, 'w:gz') as tar:
                    member = tarfile.TarInfo(name)
                    if symlink:
                        member.type = tarfile.SYMTYPE
                        member.linkname = '/etc/shadow'
                    else:
                        member.size = 1
                    tar.addfile(member, None if symlink else io.BytesIO(b'x'))
                descriptor['archiveSha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
                with self.assertRaisesRegex(ValueError, 'ARCHIVE_PATH_INVALID'):
                    bootstrap.archive_files(archive, descriptor)

    def test_hash_manifest_cannot_hide_payload_change(self):
        with tempfile.TemporaryDirectory() as temp:
            built = integration_release.build(ROOT / 'vendor-engine', temp)
            archive = Path(built['path'])
            descriptor = dict(archiveSha256=built['sha256'], manifestSha256=built['manifestSha256'])
            files = bootstrap.archive_files(archive, descriptor)
            files['install.py'] += b'\n# changed\n'
            with tarfile.open(archive, 'w:gz') as tar:
                for name, raw in files.items():
                    entry = tarfile.TarInfo('nusalink-integration/' + name)
                    entry.size = len(raw)
                    tar.addfile(entry, io.BytesIO(raw))
            descriptor['archiveSha256'] = hashlib.sha256(archive.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, 'PAYLOAD_HASH_MISMATCH'):
                bootstrap.archive_files(archive, descriptor)


if __name__ == '__main__':
    unittest.main()
