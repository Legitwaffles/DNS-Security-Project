# DNS Security Simulation

## Setup
```
pip install -r requirements.txt
```

## Run
```
python server.py
python client.py
python -m unittest tests
```

## Files
- `protocol.py` - shared
- `server.py`, `mitm_proxy.py` - Person A
- `client.py`, `tests.py` - Person B

## Client checks (in order)
1. Transaction ID and nonce match
2. Key fingerprint matches trust anchor
3. Signature verifies
4. Name and record type match
5. Within validity time
6. Status
