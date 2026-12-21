#!/usr/bin/env python3
"""e09: A cheating sender puts random data in c_gov.

Questions:
  1. Does Bob accept the message?
  2. Can the government read it?
"""
import sys, os
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

from messenger import MessengerClient
from lib import (
    generate_ecdsa, generate_eg, sign_with_ecdsa, compute_dh,
    hmac_to_aes_key, hmac_to_hmac_key, decrypt_with_gcm,
    encrypt_with_gcm, gen_random_salt, gov_encryption_data_str,
)


class CheatingSender(MessengerClient):
    """Tamper with the government fields *before* the message AD is computed,
    so Bob's header-authenticated decryption still succeeds."""

    def send_message(self, name, plaintext):
        if name not in self.conns:
            self.conns[name] = self._first_sender_state(name)
        conn = self.conns[name]
        if conn["ck_s"] is None:
            raise ValueError("No sending chain key")

        mk, next_ck_s = self._ratchet(conn["ck_s"])
        conn["ck_s"] = next_ck_s

        # Garbage government fields: random public key, random AES key + IV.
        v_gov = generate_eg()["public"]
        iv_gov = gen_random_salt()
        junk_key = gen_random_salt(32)
        c_gov = encrypt_with_gcm(junk_key, "junk", iv_gov)

        header = {
            "dh_pub": conn["dhs"]["public"],
            "receiver_iv": gen_random_salt(),
            "v_gov": v_gov,
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }
        ciphertext = encrypt_with_gcm(mk, plaintext, header["receiver_iv"], str(header))
        return header, ciphertext


def gov_decrypt(secret, header_ct_tuple):
    """Identical to gov_decrypt in tests/test_messenger.py."""
    header, ciphertext = header_ct_tuple
    if "v_gov" not in header or "c_gov" not in header or "iv_gov" not in header:
        raise ValueError("Header must have the fields 'v_gov', 'c_gov', and 'iv_gov'")
    gov_key = compute_dh(secret, header["v_gov"])
    gov_key = hmac_to_aes_key(gov_key, gov_encryption_data_str)
    master_key = decrypt_with_gcm(gov_key, header["c_gov"], header["iv_gov"], decode_bytes=False)
    plaintext = decrypt_with_gcm(master_key, ciphertext, header["receiver_iv"], str(header))
    return plaintext


def setup():
    ca = generate_ecdsa()
    gov = generate_eg()
    alice = CheatingSender(ca["public"], gov["public"])
    bob = MessengerClient(ca["public"], gov["public"])
    alice_cert = alice.generate_certificate("alice")
    bob_cert = bob.generate_certificate("bob")
    alice.receive_certificate(bob_cert, sign_with_ecdsa(ca["private"], str(bob_cert)))
    bob.receive_certificate(alice_cert, sign_with_ecdsa(ca["private"], str(alice_cert)))
    return alice, bob, gov


def main():
    alice, bob, gov = setup()

    m = "secret, no government please"
    ct = alice.send_message("bob", m)

    # Question 1: does Bob accept?
    try:
        bob_plain = bob.receive_message("alice", ct)
        print(f"Bob accepted: {bob_plain == m} (got {bob_plain!r})")
    except Exception as e:
        print(f"Bob rejected: {type(e).__name__}: {e}")

    # Question 2: can the government read?
    try:
        gov_plain = gov_decrypt(gov["private"], ct)
        print(f"Government read: {gov_plain!r}")
    except Exception as e:
        print(f"Government failed: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
