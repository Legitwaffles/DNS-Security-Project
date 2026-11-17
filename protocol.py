# Shared - agree before changing.
import base64
import hashlib
import json
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils

HOST = "127.0.0.1"
PORT = 5353
KEY_SIZE = 2048
VALIDITY = 300
CLOCK_SKEW = 30
TRUST_ANCHOR_FILE = "trust_anchor.txt"
SUPPORTED_TYPES = ["A"]

SUCCESS, NXDOMAIN, UNSUPPORTED_TYPE, FORMERR = "SUCCESS", "NXDOMAIN", "UNSUPPORTED_TYPE", "FORMERR"

# Query:    type, transaction_id, nonce, name, record_type
# Response: SIGNED_FIELDS + type, public_key, signature, message
SIGNED_FIELDS = ["name", "record_type", "address", "ttl", "status",
                 "inception", "expiration", "key_id", "transaction_id", "nonce"]

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def build_canonical(fields):
    parts = [str(fields[k]) for k in SIGNED_FIELDS]
    if any("|" in p for p in parts):
        raise ValueError("'|' not allowed in fields")
    return "|".join(parts).encode()


def sign(private_key, canonical):
    digest = hashlib.sha256(canonical).digest()
    return base64.b64encode(private_key.sign(digest, PSS, utils.Prehashed(hashes.SHA256()))).decode()


def verify(public_key, canonical, signature):
    try:
        digest = hashlib.sha256(canonical).digest()
        public_key.verify(base64.b64decode(signature), digest, PSS, utils.Prehashed(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def _der(public_key):
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def public_key_to_b64(public_key):
    return base64.b64encode(_der(public_key)).decode()


def public_key_from_b64(text):
    return serialization.load_der_public_key(base64.b64decode(text))


def fingerprint(public_key):
    return hashlib.sha256(_der(public_key)).hexdigest()


def send_msg(sock, obj):
    data = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(data)) + data)


def recv_msg(sock):
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    return json.loads(_recv_exact(sock, length))


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf += chunk
    return buf
