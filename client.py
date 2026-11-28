# Person B
import protocol
import secrets
import base64
import time
import ipaddress
import argparse
import socket
import sys

#imports: fingerprint check
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa

#Crytography Imports: 
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

def load_trust_anchor():
    with open(protocol.TRUST_ANCHOR_FILE, encoding="ascii") as anchor_file:
        fingerprint = anchor_file.read().strip()

    if not fingerprint:
        raise ValueError("The trust-anchor file is empty")

    return fingerprint

def make_query(name, record_type="A"):
    name = name.strip().lower().rstrip(".")
    record_type = record_type.strip().upper()

    return {
        "type": "DNS_QUERY",
        "name": name,
        "record_type": record_type,
        "transaction_id": secrets.token_hex(8),
        "nonce": secrets.token_hex(16),
    }


def validate_response(query, response, trust_anchor):
    
    if not isinstance(response, dict) or response.get("type") != "DNS_RESPONSE":
        return False, "Expected a DNS_RESPONSE object"

    for field in ("transaction_id", "nonce"):
        expected = query.get(field)
        if not expected or response.get(field) != expected:
            return False, f"Response {field} does not match the query"

    encoded_key = response.get("public_key")
    if not isinstance(encoded_key, str) or not encoded_key:
        return False, "Missing or invalid public key"

    try:
        public_key = protocol.public_key_from_b64(encoded_key)
    except (ValueError, UnsupportedAlgorithm):
        return False, "Invalid public key encoding"

    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        return False, "Expected an RSA public key of at least 2048 bits"

    fingerprint = protocol.fingerprint(public_key)
    if fingerprint != trust_anchor or fingerprint != response.get("key_id"):
        return False, "Public key or key ID does not match the trust anchor"

    #Signiture test

    signed_fields = (
        "name", "record_type", "address", "ttl", "status", "inception",
        "expiration", "key_id", "transaction_id", "nonce",
    )
    signature_text = response.get("signature")
    if not isinstance(signature_text, str) or not signature_text:
        return False, "Missing or invalid signature"

    try:
        fields = {field: response[field] for field in signed_fields}
        canonical = protocol.build_canonical(fields)
        if isinstance(canonical, str):
            canonical = canonical.encode("utf-8")

        signature = base64.b64decode(signature_text, validate=True)
        public_key.verify(
            signature,
            canonical,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.AUTO,
            ),
            hashes.SHA256(),
        )
    except (InvalidSignature, KeyError, TypeError, ValueError, UnsupportedAlgorithm):
        return False, "Invalid response signature or signed data"
    for field in ("name", "record_type"):
        if response.get(field) != query.get(field):
            return False, f"Response {field} does not match the query"

    inception = response.get("inception")
    expiration = response.get("expiration")
    if type(inception) is not int or type(expiration) is not int:
        return False, "Missing or invalid validity timestamps"

    if not inception <= int(time.time()) < expiration:
        return False, "Response is outside its validity window"

    status = response.get("status")
    if type(status) is not type(protocol.SUCCESS):
        return False, "Missing or invalid response status"

    if status != protocol.SUCCESS:
        errors = {
            protocol.NXDOMAIN: "NXDOMAIN (unknown domain name)",
            protocol.UNSUPPORTED_TYPE: "Unsupported record type",
            protocol.FORMERR: "Malformed query",
        }
        return False, errors.get(status, "Unknown response status")

    address = response.get("address")
    ttl = response.get("ttl")
    if not isinstance(address, str) or type(ttl) is not int or ttl < 0:
        return False, "Invalid address or TTL"

    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False, "Response contains an invalid IP address"

    record_type = query["record_type"]
    expected_version = {"A": 4, "AAAA": 6}.get(record_type)
    if ip.version != expected_version or "%" in address:
        return False, "IP address does not match the record type"

    return True, "OK"



def main():
    parser = argparse.ArgumentParser(description="Query the DNS simulation server")
    parser.add_argument("name", help="DNS name to look up")
    parser.add_argument("--type", dest="record_type", default="A")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True, help="server TCP port")
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    query = make_query(args.name, args.record_type)
    try:
        trust_anchor = load_trust_anchor()
        with socket.create_connection((args.host, args.port), timeout=5) as connection:
            protocol.send_msg(connection, query)
            response = protocol.recv_msg(connection)
    except FileNotFoundError as error:
        print(f"Error: missing trust-anchor file: {error.filename}", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    ok, reason = validate_response(query, response, trust_anchor)
    if not ok:
        print(f"Error: {reason}", file=sys.stderr)
        return 1

    print(f"{query['name']} {query['record_type']} {response['address']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())

    
