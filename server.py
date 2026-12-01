# Person A
import argparse
import getpass
import json
import os
import socketserver
import sys
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import protocol

PRIVATE_KEY_FILE = os.path.join("keys", "server_private.pem")
PUBLIC_KEY_FILE = os.path.join("keys", "server_public.pem")
LOG_LOCK = threading.Lock()


def log(message):
    with LOG_LOCK:
        print(message)


def load_or_create_keys():
    password = getpass.getpass("Key password: ").encode()
    if os.path.exists(PRIVATE_KEY_FILE):
        try:
            with open(PRIVATE_KEY_FILE, "rb") as f:
                private_key = serialization.load_pem_private_key(f.read(), password)
        except (ValueError, TypeError):
            sys.exit("Wrong password")
    else:
        if not password:
            sys.exit("Password cannot be empty")
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=protocol.KEY_SIZE)
        os.makedirs("keys", exist_ok=True)
        with open(PRIVATE_KEY_FILE, "wb") as f:
            f.write(private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password),
            ))
        with open(PUBLIC_KEY_FILE, "wb") as f:
            f.write(private_key.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ))
    with open(protocol.TRUST_ANCHOR_FILE, "w") as f:
        f.write(protocol.fingerprint(private_key.public_key()))
    return private_key


def load_records(path="records.json"):
    with open(path) as f:
        return {(r["name"].lower(), r["type"]): r for r in json.load(f)}


def handle_query(query, records, private_key, validity=protocol.VALIDITY):
    now = int(time.time())
    public_key = private_key.public_key()
    fields = {
        "name": str(query.get("name", "")).lower().rstrip("."),
        "record_type": str(query.get("record_type", "")),
        "address": "",
        "ttl": 0,
        "status": protocol.SUCCESS,
        "inception": now,
        "expiration": now + validity,
        "key_id": protocol.fingerprint(public_key),
        "transaction_id": str(query.get("transaction_id", "")),
        "nonce": str(query.get("nonce", "")),
    }
    echoed = ["name", "record_type", "transaction_id", "nonce"]
    key = (fields["name"], fields["record_type"])

    if query.get("type") != "DNS_QUERY" or any(not fields[k] or "|" in fields[k] for k in echoed):
        for k in echoed:
            if "|" in fields[k]:
                fields[k] = ""
        fields["status"], message = protocol.FORMERR, "Malformed query"
    elif fields["record_type"] not in protocol.SUPPORTED_TYPES:
        fields["status"], message = protocol.UNSUPPORTED_TYPE, "Unsupported record type"
    elif key not in records:
        fields["status"], message = protocol.NXDOMAIN, "Unknown domain name"
    else:
        fields["address"] = records[key]["address"]
        fields["ttl"] = records[key]["ttl"]
        message = "OK"

    return dict(
        fields,
        type="DNS_RESPONSE",
        public_key=protocol.public_key_to_b64(public_key),
        signature=protocol.sign(private_key, protocol.build_canonical(fields)),
        message=message,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=protocol.PORT)
    parser.add_argument("--validity", type=int, default=protocol.VALIDITY)
    args = parser.parse_args()

    private_key = load_or_create_keys()
    records = load_records()
    print(f"Key ID: {protocol.fingerprint(private_key.public_key())}")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            client = f"{self.client_address[0]}:{self.client_address[1]}"
            self.request.settimeout(10)
            try:
                query = protocol.recv_msg(self.request)
                log(f"[{client}] QUERY    {query.get('name')} {query.get('record_type')} "
                    f"txid={query.get('transaction_id')}")
                response = handle_query(query, records, private_key, args.validity)
                protocol.send_msg(self.request, response)
                log(f"[{client}] RESPONSE {response['status']} {response['address']} "
                    f"sig={response['signature'][:16]}...")
            except Exception as e:
                log(f"[{client}] ERROR    {e}")

    socketserver.ThreadingTCPServer.daemon_threads = True
    with socketserver.ThreadingTCPServer((protocol.HOST, args.port), Handler) as server:
        print(f"Listening on {protocol.HOST}:{args.port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")


if __name__ == "__main__":
    main()
