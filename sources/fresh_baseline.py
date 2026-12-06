"""Encrypted pre-publication originals, bound to this installation intent."""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CONTEXT = b'nusalink-fresh-baseline-v1'


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def seal(files, identity, recipient):
    payload = {'format': CONTEXT.decode(), 'identity': identity, 'files': {
        path: {'data': base64.b64encode(raw).decode(), 'sha256': hashlib.sha256(raw).hexdigest(),
               'mode': mode, 'uid': uid, 'gid': gid}
        for path, (raw, mode, uid, gid) in sorted(files.items())}}
    raw = canonical(payload)
    private = X25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=CONTEXT).derive(
        private.exchange(X25519PublicKey.from_public_bytes(recipient)))
    nonce = os.urandom(12)
    sealed = {'format': CONTEXT.decode(), 'ephemeral': base64.b64encode(public).decode(),
        'nonce': base64.b64encode(nonce).decode(), 'recipientSha256': hashlib.sha256(recipient).hexdigest(),
        'ciphertext': base64.b64encode(AESGCM(key).encrypt(nonce, raw, CONTEXT + public + recipient)).decode()}
    return canonical(sealed), {'format': CONTEXT.decode(), 'identity': identity,
        'plaintextSha256': hashlib.sha256(raw).hexdigest(), 'fileCount': len(files),
        'recipientSha256': sealed['recipientSha256'], 'status': 'encrypted-before-publication'}


def decrypt(raw, private_bytes):
    """Offline custody verification only; never writes originals over a live target."""
    sealed = json.loads(raw)
    if sealed.get('format') != CONTEXT.decode():
        raise ValueError('BASELINE_FORMAT_INVALID')
    private = X25519PrivateKey.from_private_bytes(private_bytes)
    recipient = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if sealed['recipientSha256'] != hashlib.sha256(recipient).hexdigest():
        raise ValueError('BASELINE_RECIPIENT_INVALID')
    public = base64.b64decode(sealed['ephemeral'], validate=True)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=CONTEXT).derive(
        private.exchange(X25519PublicKey.from_public_bytes(public)))
    plain = AESGCM(key).decrypt(base64.b64decode(sealed['nonce'], validate=True),
        base64.b64decode(sealed['ciphertext'], validate=True), CONTEXT + public + recipient)
    payload = json.loads(plain)
    if payload.get('format') != CONTEXT.decode():
        raise ValueError('BASELINE_FORMAT_INVALID')
    return payload
