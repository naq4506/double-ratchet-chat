#!/usr/bin/env python3
"""e10: Holder of the government private key intercepts a message before Bob
gets it and tries to replace its text."""
import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from messenger import MessengerClient
from lib import (
    generate_ecdsa, generate_eg, sign_with_ecdsa, compute_dh,
    hmac_to_aes_key, decrypt_with_gcm, encrypt_with_gcm, gov_encryption_data_str,
)


def gov_recover_mk(gov_secret, header):
    """Recover the message key mk from the government fields only."""
    gov_key = compute_dh(gov_secret, header["v_gov"])
    gov_key = hmac_to_aes_key(gov_key, gov_encryption_data_str)
    return decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)


def setup():
    ca = generate_ecdsa()
    gov = generate_eg()
    alice = MessengerClient(ca["public"], gov["public"])
    bob = MessengerClient(ca["public"], gov["public"])
    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")
    alice.receive_certificate(bob_cert, sign_with_ecdsa(ca["private"], str(bob_cert)))
    bob.receive_certificate(alice_cert, sign_with_ecdsa(ca["private"], str(alice_cert)))
    return alice, bob, gov


def main():
    alice, bob, gov = setup()

    original = "Pay the usual invoice."
    header, ciphertext = alice.send_message("bob", original)

    # Government intercepts, recovers mk, re-encrypts different text
    # with the SAME mk, receiver_iv and header-as-AD.
    mk = gov_recover_mk(gov["private"], header)
    forged_text = "Pay the attacker's invoice."
    forged_ct = encrypt_with_gcm(mk, forged_text, header["receiver_iv"], str(header))

    try:
        bob_plain = bob.receive_message("alice", (header, forged_ct))
        print(f"Bob accepted forged message: {bob_plain!r}")
        print(f"Matches forged text: {bob_plain == forged_text}")
    except Exception as e:
        print(f"Bob rejected: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
