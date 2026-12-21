#!/usr/bin/env python3
"""e06: Alice and Bob each send before receiving anything."""
import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from messenger import MessengerClient
from lib import generate_ecdsa, generate_eg, sign_with_ecdsa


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


def main():
    alice, bob = setup()

    m_a = "from alice before she received anything"
    m_b = "from bob before he received anything"

    # Both send before either receives.
    h_a, c_a = alice.send_message("bob", m_a)
    h_b, c_b = bob.send_message("alice", m_b)

    # Then both receive.
    try:
        got_b = bob.receive_message("alice", (h_a, c_a))
    except Exception as e:
        print(f"FAIL: Bob could not decrypt Alice's first message: {type(e).__name__}: {e}")
        return
    try:
        got_a = alice.receive_message("bob", (h_b, c_b))
    except Exception as e:
        print(f"FAIL: Alice could not decrypt Bob's first message: {type(e).__name__}: {e}")
        return

    if got_b == m_a and got_a == m_b:
        print("PASS: both-send-first works, both plaintexts match")
    else:
        print(f"FAIL: plaintext mismatch: got_b={got_b!r} got_a={got_a!r}")


if __name__ == "__main__":
    main()
