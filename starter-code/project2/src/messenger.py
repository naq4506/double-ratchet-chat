###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# Please implement the functions below according to the assignment spec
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
    gov_encryption_data_str
)

class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        # Feel free to store data as needed in the objects below
        # and modify their structure as you see fit.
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

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        self.key_pair = generate_eg()
        self.username = username
        certificate = {"username": username, "public_key": self.key_pair["public"]}
        return certificate


    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        # The CA signs str(certificate), as in test_messenger.py
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        self.certs[certificate["username"]] = certificate


    def _connection(self, name: str) -> dict:
        """
        v1: two chain keys per contact, one for each direction.
        The DH secret is only a local variable and is not stored.
        """
        if name not in self.conns:
            secret = compute_dh(self.key_pair["private"], self.certs[name]["public_key"])
            self.conns[name] = {
                "send": hmac_to_hmac_key(secret, f"chain:{self.username}->{name}"),
                "receive": hmac_to_hmac_key(secret, f"chain:{name}->{self.username}"),
            }
        return self.conns[name]


    def _ratchet(self, chain_key: bytes) -> tuple[bytes, bytes]:
        """
        Symmetric ratchet step: returns (message key, next chain key).
        """
        message_key = hmac_to_aes_key(chain_key, "message-key")
        next_chain_key = hmac_to_hmac_key(chain_key, "chain-key")
        return message_key, next_chain_key


    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        conn = self._connection(name)
        message_key, conn["send"] = self._ratchet(conn["send"])
        header = {"receiver_iv": gen_random_salt()}
        ciphertext = encrypt_with_gcm(message_key, plaintext, header["receiver_iv"], str(header))
        return header, ciphertext


    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message
        conn = self._connection(name)
        message_key, next_chain_key = self._ratchet(conn["receive"])
        # Raises ValueError if the ciphertext, tag or header was changed
        plaintext = decrypt_with_gcm(message_key, ciphertext, header["receiver_iv"], str(header))
        # Advance the chain only after successful decryption
        conn["receive"] = next_chain_key
        return plaintext