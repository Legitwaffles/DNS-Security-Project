# Person A
import argparse
import base64
import socket
import socketserver
import time

from cryptography.hazmat.primitives.asymmetric import rsa

import protocol

LISTEN_PORT = 5354
ATTACKS = ["none", "modify-ip", "corrupt-signature", "substitute-key", "replay", "delay"]
FAKE_IP = "6.6.6.6"
ATTACKER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=protocol.KEY_SIZE)
saved = {}


def tamper(response, attack, delay=3):
    r = dict(response)
    if attack == "modify-ip":
        r["address"] = FAKE_IP
    elif attack == "corrupt-signature":
        sig = bytearray(base64.b64decode(r["signature"]))
        sig[0] ^= 1
        r["signature"] = base64.b64encode(sig).decode()
    elif attack == "substitute-key":
        r["address"] = FAKE_IP
        r["public_key"] = protocol.public_key_to_b64(ATTACKER_KEY.public_key())
        r["key_id"] = protocol.fingerprint(ATTACKER_KEY.public_key())
        r["signature"] = protocol.sign(ATTACKER_KEY, protocol.build_canonical(r))
    elif attack == "replay":
        r = saved.setdefault("old", r)
    elif attack == "delay":
        time.sleep(delay)
    return r


def run_proxy(listen_port, server_port, attack, delay=3):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                query = protocol.recv_msg(self.request)
                with socket.create_connection((protocol.HOST, server_port), timeout=10) as upstream:
                    protocol.send_msg(upstream, query)
                    response = protocol.recv_msg(upstream)
                tampered = tamper(response, attack, delay)
                protocol.send_msg(self.request, tampered)
                print(f"[{attack}] {query.get('name')} real={response['address']} "
                      f"sent={tampered['address']} txid={tampered['transaction_id']}")
            except Exception as e:
                print(f"[{attack}] ERROR {e}")

    socketserver.ThreadingTCPServer.daemon_threads = True
    with socketserver.ThreadingTCPServer((protocol.HOST, listen_port), Handler) as proxy:
        print(f"Proxy on {protocol.HOST}:{listen_port} -> server port {server_port}, attack: {attack}")
        try:
            proxy.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--attack", choices=ATTACKS, default="none")
    parser.add_argument("--listen-port", type=int, default=LISTEN_PORT)
    parser.add_argument("--server-port", type=int, default=protocol.PORT)
    parser.add_argument("--delay", type=int, default=3)
    args = parser.parse_args()
    run_proxy(args.listen_port, args.server_port, args.attack, args.delay)


if __name__ == "__main__":
    main()
