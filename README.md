# DNS Security Simulation (DNSSEC)

The server signs every DNS answer. The client accepts an IP only if the signature checks out against a trusted key fingerprint (trust anchor). An attacker proxy tampers with answers to show the client rejecting them.

## Setup
```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```
In Git Bash, activate with `source .venv/Scripts/activate` (macOS/Linux: `source .venv/bin/activate`).

## Run
Use one terminal per program, in the project folder.

1. Server (first run asks for a new password and creates `keys/` and `trust_anchor.txt`):
```
python server.py
```
2. Client:
```
python client.py www.example.com --port 5353
```
3. Attacker proxy, then point the client at port 5354:
```
python mitm_proxy.py --attack modify-ip
python client.py www.example.com --port 5354
```
Attacks: `modify-ip`, `corrupt-signature`, `substitute-key`, `replay` (run the client twice), `delay` (start the server with `--validity 1`).

4. Tests (no network):
```
python -m unittest tests -v
```

## Design
- TCP, port 5353, JSON messages with a 4-byte length prefix
- RSA-2048, RSA-PSS signatures, SHA-256. Key ID = SHA-256 of the public key
- Signatures are valid for 300 seconds (`--validity`)
- Status codes: `SUCCESS`, `NXDOMAIN` (unknown name), `UNSUPPORTED_TYPE` (only `A`), `FORMERR` (bad query). Errors are signed too.

Signed string:
```
name|record_type|address|ttl|status|inception|expiration|key_id|transaction_id|nonce
```
Not signed (routing only): `type`, `public_key` (checked against the trust anchor), `signature`, `message`.

Client checks, in order: transaction ID and nonce, trust anchor, signature, name and type, validity time, status.
