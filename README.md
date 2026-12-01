# DNS Security Simulation

## Setup
```
pip install -r requirements.txt
```

## Run
```
python server.py
python client.py www.example.com --port 5353
python -m unittest tests
```

## Files
- `protocol.py` - shared
- `server.py`, `mitm_proxy.py` - Person A
- `client.py`, `tests.py` - Person B

## Server
```
python server.py [--port 5353] [--validity 300]
```
First run asks for a new password and creates `keys/` and `trust_anchor.txt`. Later runs ask for the same password.

## Attacker proxy
Sits between client and server. Point the client at port 5354: `python client.py www.example.com --port 5354`
```
python mitm_proxy.py --attack modify-ip
```
| Attack | What it does | Client should fail at |
|---|---|---|
| `none` | Passes answers through | (accepted) |
| `modify-ip` | Changes the IP to 6.6.6.6 | Signature |
| `corrupt-signature` | Flips one bit of the signature | Signature |
| `substitute-key` | Fake IP, re-signed with the attacker's own key | Trust anchor |
| `replay` | Sends the first answer again for every later query | Transaction ID / nonce |
| `delay` | Holds the answer `--delay` seconds (default 3) | Validity time |

For `delay`, start the server with a short validity: `python server.py --validity 1`.

## Signed vs routing-only fields
- Signed: `name`, `record_type`, `address`, `ttl`, `status`, `inception`, `expiration`, `key_id`, `transaction_id`, `nonce`
- Routing-only (not signed): `type`, `public_key` (checked against the trust anchor instead), `signature`, `message`

## Client checks (in order)
1. Transaction ID and nonce match
2. Key fingerprint matches trust anchor
3. Signature verifies
4. Name and record type match
5. Within validity time
6. Status
