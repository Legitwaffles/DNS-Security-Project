# Person B
import protocol
#check what import secrets is
import secrets

#Definately not done. I work on it more tomarrow (said: 11/26/2026)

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
    # return (ok, reason)
    pass


def main():
    pass


if __name__ == "__main__":
    main()
