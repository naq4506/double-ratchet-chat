#!/usr/bin/env python3
"""e07: Attacker has only Bob's certificate private key and the recording."""
import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from messenger import MessengerClient
from lib import (
    generate_ecdsa, generate_eg, sign_with_ecdsa, compute_dh,
    hmac_to_aes_key, hmac_to_hmac_key, decrypt_with_gcm,
)


def setup():
    ca = generate_ecdsa()
    gov = generate_eg()
    alice = MessengerClient(ca["public"], gov["public"])
    bob = MessengerClient(ca["public"], gov["public"])
    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")
    alice.receive_certificate(bob_cert, sign_with_ecdsa(ca["private"], str(bob_cert)))
    bob.receive_certificate(alice_cert, sign_with_ecdsa(ca["private"], str(alice_cert)))
    return alice, bob


# ---- version-specific: build Alice->Bob chain from Bob's private key ----
def attacker_view(bob_priv, alice_cert_pub, alice_username):
    """The attacker only has Bob's cert private key and public info."""
    secret = compute_dh(bob_priv, alice_cert_pub)  # = DH(alice_priv, bob_pub)
    return hmac_to_hmac_key(secret, f"chain:{alice_username}->bob")
# -----------------------------------------------------------------------


def mk(ck):
    return hmac_to_aes_key(ck, "message-key")

def nxt(ck):
    return hmac_to_hmac_key(ck, "chain-key")


def main():
    alice, bob = setup()

    # Alice sends three messages before Bob replies.
    recorded = []
    for m in ["first from alice", "second from alice", "third from alice"]:
        h, c = alice.send_message("bob", m)
        recorded.append((h, c))
        bob.receive_message("alice", (h, c))

    # Attacker has only Bob's certificate private key + public info.
    bob_priv = bob.key_pair["private"]
    alice_cert_pub = bob.certs["alice"]["public_key"]

    ck = attacker_view(bob_priv, alice_cert_pub, alice.username)
    hits = 0
    for i, (h, c) in enumerate(recorded):
        try:
            pt = decrypt_with_gcm(mk(ck), c, h["receiver_iv"], str(h))
            print(f"  msg {i}: DECRYPTED -> {pt!r}")
            hits += 1
        except Exception:
            print(f"  msg {i}: failed")
        ck = nxt(ck)

    print()
    if hits == 0:
        print("PASS: Bob's certificate private key alone does not expose Alice's messages")
    else:
        print(f"FAIL: Bob's certificate private key exposed {hits}/{len(recorded)} messages")


if __name__ == "__main__":
    main()
