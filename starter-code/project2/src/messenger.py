###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# v4: Double Ratchet + DH ratchet + government access + skipped keys (Hardened)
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

ROOT_INFO = "double-ratchet-root"
MESSAGE_KEY_INFO = "message-key"
CHAIN_KEY_INFO = "chain-key"
MAX_SKIP = 1000

REQUIRED_HEADER_BYTES_FIELDS = ("dh_pub", "receiver_iv", "v_gov", "iv_gov")
REQUIRED_HEADER_INT_FIELDS = ("n", "pn")


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}
        self.certs = {}
        self.key_pair = None
        self.username = None

    def generate_certificate(self, username: str) -> dict:
        if not isinstance(username, str) or not username:
            raise ValueError("Username must be a non-empty string")
        self.key_pair = generate_eg()
        self.username = username
        return {"username": username, "public_key": self.key_pair["public"]}

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        if (
            not isinstance(certificate, dict)
            or "username" not in certificate
            or "public_key" not in certificate
        ):
            raise ValueError("Malformed certificate")

        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        self.certs[certificate["username"]] = dict(certificate)

    def _ratchet(self, chain_key: bytes) -> tuple[bytes, bytes]:
        message_key = hmac_to_aes_key(chain_key, MESSAGE_KEY_INFO)
        next_chain_key = hmac_to_hmac_key(chain_key, CHAIN_KEY_INFO)
        return message_key, next_chain_key

    def _peer_cert_public(self, name: str) -> bytes:
        if name not in self.certs:
            raise ValueError("Unknown certificate for " + str(name))
        return self.certs[name]["public_key"]

    def _clone_state(self, state: dict) -> dict:
        return {
            "rk": state["rk"],
            "ck_s": state["ck_s"],
            "ck_r": state["ck_r"],
            "dhs": state["dhs"],
            "dhr": state["dhr"],
            "n_s": state["n_s"],
            "n_r": state["n_r"],
            "pn": state["pn"],
            "skipped": dict(state["skipped"]),
            "crossed": state.get("crossed"),
            "initiator": state.get("initiator", False),
        }

    def _first_sender_state(self, name: str) -> dict:
        if self.key_pair is None:
            raise ValueError("No own certificate key pair")
        peer_cert_public = self._peer_cert_public(name)
        rk0 = compute_dh(self.key_pair["private"], peer_cert_public)
        dhs = generate_eg()
        dhr = peer_cert_public
        dh = compute_dh(dhs["private"], dhr)
        rk, ck_s = hkdf(rk0, dh, ROOT_INFO)
        del rk0, dh
        return {
            "rk": rk,
            "ck_s": ck_s,
            "ck_r": None,
            "dhs": dhs,
            "dhr": dhr,
            "n_s": 0,
            "n_r": 0,
            "pn": 0,
            "skipped": {},
            "initiator": True,
        }

    def _first_receiver_state(self, name: str) -> dict:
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
            "n_s": 0,
            "n_r": 0,
            "pn": 0,
            "skipped": {},
        }

    def _validate_header(self, header: dict) -> None:
        if not isinstance(header, dict):
            raise ValueError("Header must be a dictionary")
        for field in REQUIRED_HEADER_BYTES_FIELDS:
            if field not in header or not isinstance(header[field], bytes):
                raise ValueError(f"Header missing or invalid bytes field: {field}")
        c_gov = header.get("c_gov")
        if not (isinstance(c_gov, tuple) and len(c_gov) == 2
                and all(isinstance(x, bytes) for x in c_gov)):
            raise ValueError("Header missing or invalid field: c_gov")
        for field in REQUIRED_HEADER_INT_FIELDS:
            val = header.get(field)
            if not isinstance(val, int) or isinstance(val, bool) or val < 0:
                raise ValueError(f"Header missing or invalid counter field: {field}")

    def _skip_message_keys(self, state: dict, until: int) -> dict:
        """
        Advance the receiving chain from n_r to `until`, storing skipped
        message keys under (dhr, n) in state["skipped"].
        Enforces strict monotonic progression and bounded storage size.
        """
        if until < state["n_r"]:
            raise ValueError("Invalid message number: cannot rewind receiving chain")
        if until - state["n_r"] > MAX_SKIP:
            raise ValueError("Too many skipped messages")

        new_state = self._clone_state(state)
        if state["ck_r"] is None:
            if until > 0:
                raise ValueError("Cannot skip messages: no receiving chain")
            return new_state

        ck = state["ck_r"]
        n = state["n_r"]
        dhr = state["dhr"]
        while n < until:
            mk, ck = self._ratchet(ck)
            # Bound skipped storage size so per-contact memory does not grow unboundedly
            if len(new_state["skipped"]) >= MAX_SKIP:
                oldest_key = next(iter(new_state["skipped"]))
                del new_state["skipped"][oldest_key]
            new_state["skipped"][(dhr, n)] = mk
            n += 1

        new_state["ck_r"] = ck
        new_state["n_r"] = n
        return new_state

    def _dh_ratchet_receive(self, state: dict, hdr_dh: bytes) -> dict:
        """
        Receive-side DH ratchet:
          1. Receiving step with old dhs and new hdr_dh
          2. Generate fresh dhs; sending step with new dhs and hdr_dh
        Resets n_r and n_s, sets pn = old n_s.
        """
        dh_recv = compute_dh(state["dhs"]["private"], hdr_dh)
        rk1, ck_r_new = hkdf(state["rk"], dh_recv, ROOT_INFO)
        del dh_recv

        dhs_new = generate_eg()
        dh_send = compute_dh(dhs_new["private"], hdr_dh)
        rk2, ck_s_new = hkdf(rk1, dh_send, ROOT_INFO)
        del dh_send, rk1

        new_state = self._clone_state(state)
        new_state["rk"] = rk2
        new_state["ck_r"] = ck_r_new
        new_state["ck_s"] = ck_s_new
        new_state["dhs"] = dhs_new
        new_state["dhr"] = hdr_dh
        new_state["pn"] = state["n_s"]
        new_state["n_s"] = 0
        new_state["n_r"] = 0
        return new_state

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        if not isinstance(plaintext, str):
            raise ValueError("Plaintext must be a string")

        conn = self._clone_state(self.conns[name]) if name in self.conns else self._first_sender_state(name)
        if conn["ck_s"] is None:
            raise ValueError("No sending chain key")

        mk, next_ck_s = self._ratchet(conn["ck_s"])
        n = conn["n_s"]
        pn = conn["pn"]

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
                "n": n,
                "pn": pn,
                "v_gov": gov_key_pair["public"],
                "c_gov": c_gov,
                "iv_gov": iv_gov,
            }
            del gov_key_pair

            ciphertext = encrypt_with_gcm(mk, plaintext, header["receiver_iv"], str(header))
        finally:
            del mk

        conn["ck_s"] = next_ck_s
        conn["n_s"] = n + 1
        self.conns[name] = conn
        return header, ciphertext

    def _open(self, state: dict, header: dict, ciphertext) -> tuple[str, dict]:
        """Giải mã theo `state`, trả (plaintext, new_state). KHÔNG commit."""
        # 1. Try a skipped message key for this (dh_pub, n).
        key = (header["dh_pub"], header["n"])
        if key in state["skipped"]:
            mk = state["skipped"][key]
            try:
                plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))
            finally:
                del mk
            new_state = self._clone_state(state)
            del new_state["skipped"][key]
            return plaintext, new_state

        # 2. New remote ratchet key? Validate skip budgets before expensive DH ops.
        if header["dh_pub"] != state["dhr"]:
            prev_skip = header["pn"] - state["n_r"]
            if prev_skip < 0:
                raise ValueError("Invalid previous chain length")
            if prev_skip + header["n"] > MAX_SKIP:
                raise ValueError("Too many skipped messages across ratchet step")

            state = self._skip_message_keys(state, header["pn"])
            state = self._dh_ratchet_receive(state, header["dh_pub"])

        # 3. Skip current chain up to header n (raises ValueError if n < n_r).
        state = self._skip_message_keys(state, header["n"])

        # 4. Derive mk for n and decrypt.
        if state["ck_r"] is None:
            raise ValueError("No receiving chain")

        mk, next_ck_r = self._ratchet(state["ck_r"])
        try:
            plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))
        finally:
            del mk

        new_state = self._clone_state(state)
        new_state["ck_r"] = next_ck_r
        new_state["n_r"] = state["n_r"] + 1
        return plaintext, new_state

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        if not isinstance(message, (tuple, list)) or len(message) != 2:
            raise ValueError("Malformed message")
        header, ciphertext = message
        if not (isinstance(ciphertext, tuple) and len(ciphertext) == 2
                and all(isinstance(x, bytes) for x in ciphertext)):
            raise ValueError("Malformed ciphertext")
        self._validate_header(header)

        known = name in self.conns
        state = self.conns[name] if known else self._first_receiver_state(name)

        # Tin thuộc phiên do đối phương khởi tạo song song (ta vẫn giữ phiên của mình)
        crossed = state.get("crossed")
        if crossed and header["dh_pub"] == crossed["dhr"]:
            plaintext, crossed = self._open(crossed, header, ciphertext)
            self.conns[name] = {**state, "crossed": crossed}
            return plaintext

        try:
            plaintext, new_state = self._open(state, header, ciphertext)
        except ValueError:
            # Chỉ thử lại nếu ta đã tự khởi tạo, chưa ghi nhận phiên song song nào,
            # và (chưa nhận gì, hoặc phiên của ta thắng nên tin cũ của họ có thể đến muộn)
            if not (known and state.get("initiator") and not crossed
                    and (state["ck_r"] is None or self.username < name)):
                raise
            plaintext, peer = self._open(self._first_receiver_state(name), header, ciphertext)
            # Cả hai bên phải chọn cùng một phiên: phiên của username nhỏ hơn thắng
            if self.username > name:
                new_state = peer
            else:
                new_state = {**state, "crossed": {**peer, "rk": None, "ck_s": None, "dhs": None}}
        self.conns[name] = new_state
        return plaintext