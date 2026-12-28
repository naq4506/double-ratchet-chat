###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# v3 (fixed): Double Ratchet with DH ratchet + government access
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str,
)

# Fixed HKDF / HMAC labels
ROOT_INFO = "double-ratchet-root"
MESSAGE_KEY_INFO = "message-key"
CHAIN_KEY_INFO = "chain-key"
REQUIRED_HEADER_FIELDS = ("dh_pub", "receiver_iv", "v_gov", "iv_gov")


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self.key_pair = None  # own certificate key pair
        self.username = None

    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".
        """
        if not isinstance(username, str) or not username:
            raise ValueError("Username must be a non-empty string")
        self.key_pair = generate_eg()
        self.username = username
        certificate = {"username": username, "public_key": self.key_pair["public"]}
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.
        """
        if (
            not isinstance(certificate, dict)
            or "username" not in certificate
            or "public_key" not in certificate
        ):
            raise ValueError("Malformed certificate")

        # The CA signs str(certificate), as in test_messenger.py
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        # Store a copy: later changes to the caller's dict must not change the key
        self.certs[certificate["username"]] = dict(certificate)

    def _ratchet(self, chain_key: bytes) -> tuple[bytes, bytes]:
        """
        Symmetric ratchet step: returns (message key, next chain key).
        """
        message_key = hmac_to_aes_key(chain_key, MESSAGE_KEY_INFO)
        next_chain_key = hmac_to_hmac_key(chain_key, CHAIN_KEY_INFO)
        return message_key, next_chain_key

    def _peer_cert_public(self, name: str) -> bytes:
        if name not in self.certs:
            raise ValueError("Unknown certificate for " + str(name))
        return self.certs[name]["public_key"]

    def _first_sender_state(self, name: str) -> dict:
        """
        Start a session as the first sender.

        rk0 = DH(own cert private, peer cert public)
        Then generate a fresh ratchet key pair and do one DH ratchet step
        against the peer's certificate public key.
        """
        if self.key_pair is None:
            raise ValueError("No own certificate key pair")

        peer_cert_public = self._peer_cert_public(name)
        rk0 = compute_dh(self.key_pair["private"], peer_cert_public)

        dhs = generate_eg()
        dhr = peer_cert_public
        dh = compute_dh(dhs["private"], dhr)
        rk, ck_s = hkdf(rk0, dh, ROOT_INFO)

        # Delete intermediate DH secrets
        del rk0, dh

        return {
            "rk": rk,
            "ck_s": ck_s,
            "ck_r": None,
            "dhs": dhs,
            "dhr": dhr,
        }

    def _first_receiver_state(self, name: str) -> dict:
        """
        Tentative state for a receiver that has not stored a connection yet.

        rk0 = DH(own cert private, peer cert public)
        The receiver's certificate key pair is used as its first ratchet
        key pair. The first received header will perform the first DH ratchet.
        """
        if self.key_pair is None:
            raise ValueError("No own certificate key pair")

        peer_cert_public = self._peer_cert_public(name)
        rk0 = compute_dh(self.key_pair["private"], peer_cert_public)

        return {
            "rk": rk0,
            "ck_s": None,
            "ck_r": None,
            "dhs": self.key_pair,
            "dhr": None,
        }

    def _validate_header(self, header: dict) -> None:
        """
        Ensure header is a dictionary containing all required protocol fields
        with valid byte types (including government escrow fields).
        """
        if not isinstance(header, dict):
            raise ValueError("Header must be a dictionary")
        for field in REQUIRED_HEADER_FIELDS:
            if field not in header or not isinstance(header[field], bytes):
                raise ValueError(f"Header missing or invalid field: {field}")
        c_gov = header.get("c_gov")
        if not (isinstance(c_gov, tuple) and len(c_gov) == 2
                and all(isinstance(x, bytes) for x in c_gov)):
            raise ValueError("Header missing or invalid field: c_gov")

    def _decrypt_and_advance(self, state: dict, header: dict, ciphertext: tuple[bytes, bytes]) -> tuple[str, dict]:
        """
        Decrypt one message against `state` and return (plaintext, new_state).

        The input state is not mutated. The caller commits new_state only after
        this function returns successfully.
        """
        self._validate_header(header)
        hdr_dh = header["dh_pub"]

        if state["dhr"] == hdr_dh:
            # Same remote ratchet key: symmetric receiving step only.
            if state["ck_r"] is None:
                raise ValueError("No receiving chain key for same ratchet key")

            mk, next_ck_r = self._ratchet(state["ck_r"])
            try:
                plaintext = decrypt_with_gcm(
                    mk,
                    ciphertext,
                    header["receiver_iv"],
                    str(header),
                )
            finally:
                del mk

            new_state = dict(state)
            new_state["ck_r"] = next_ck_r
            return plaintext, new_state

        # New remote ratchet public key: do the receiving DH ratchet step,
        # then generate a new own ratchet key pair and do the sending step.
        dh_recv = compute_dh(state["dhs"]["private"], hdr_dh)
        rk1, ck_r_new = hkdf(state["rk"], dh_recv, ROOT_INFO)
        del dh_recv

        dhs_new = generate_eg()
        dh_send = compute_dh(dhs_new["private"], hdr_dh)
        rk2, ck_s_new = hkdf(rk1, dh_send, ROOT_INFO)
        del dh_send, rk1

        mk, next_ck_r = self._ratchet(ck_r_new)
        try:
            plaintext = decrypt_with_gcm(
                mk,
                ciphertext,
                header["receiver_iv"],
                str(header),
            )
        finally:
            del mk, ck_r_new

        new_state = {
            "rk": rk2,
            "ck_s": ck_s_new,
            "ck_r": next_ck_r,
            "dhs": dhs_new,
            "dhr": hdr_dh,
        }
        return plaintext, new_state

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.
        """
        if not isinstance(plaintext, str):
            raise ValueError("Plaintext must be a string")

        # Prepare tentative connection state without committing yet
        conn = dict(self.conns[name]) if name in self.conns else self._first_sender_state(name)
        if conn["ck_s"] is None:
            raise ValueError("No sending chain key")

        mk, next_ck_s = self._ratchet(conn["ck_s"])

        try:
            # Government access: fresh per-message key pair and IV.
            gov_key_pair = generate_eg()
            gov_shared = compute_dh(gov_key_pair["private"], self.gov_public_key)
            gov_key = hmac_to_aes_key(gov_shared, gov_encryption_data_str)
            iv_gov = gen_random_salt()
            c_gov = encrypt_with_gcm(gov_key, mk, iv_gov)
            del gov_shared, gov_key

            header = {
                "dh_pub": conn["dhs"]["public"],
                "receiver_iv": gen_random_salt(),
                "v_gov": gov_key_pair["public"],
                "c_gov": c_gov,
                "iv_gov": iv_gov,
            }
            del gov_key_pair

            ciphertext = encrypt_with_gcm(
                mk,
                plaintext,
                header["receiver_iv"],
                str(header),
            )
        finally:
            del mk

        # Commit updated chain key and connection state only after full success
        conn["ck_s"] = next_ck_s
        self.conns[name] = conn
        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.
        """
        if not isinstance(message, (tuple, list)) or len(message) != 2:
            raise ValueError("Malformed message")

        header, ciphertext = message
        if not (isinstance(ciphertext, tuple) and len(ciphertext) == 2
                and all(isinstance(x, bytes) for x in ciphertext)):
            raise ValueError("Malformed ciphertext")
        self._validate_header(header)

        known = name in self.conns
        state = self.conns[name] if known else self._first_receiver_state(name)

        # More messages from the session the peer opened while we kept ours
        crossed = state.get("crossed")
        if crossed and header["dh_pub"] == crossed["dhr"]:
            plaintext, crossed = self._decrypt_and_advance(crossed, header, ciphertext)
            self.conns[name] = {**state, "crossed": crossed}
            return plaintext

        try:
            plaintext, new_state = self._decrypt_and_advance(state, header, ciphertext)
        except ValueError:
            # Both sides may have sent first. Only possible if we opened the
            # session and have not yet received anything on it.
            if not (known and state["ck_r"] is None):
                raise
            plaintext, peer = self._decrypt_and_advance(
                self._first_receiver_state(name), header, ciphertext)
            # Both sides must pick the same session: the smaller username wins
            if self.username > name:
                new_state = peer
            else:
                # Keep our session; keep only the receiving chain of theirs
                new_state = {**state, "crossed": {**peer, "rk": None, "ck_s": None, "dhs": None}}

        self.conns[name] = new_state
        return plaintext