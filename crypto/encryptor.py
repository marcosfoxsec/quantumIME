# crypto/encryptor.py
from base64 import b64encode, b64decode
from dataclasses import dataclass
import oqs
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# ---------- Compat de APIs liboqs ----------
def kem_encapsulate(kem_obj: oqs.KeyEncapsulation, public_key: bytes):
    if hasattr(kem_obj, "encapsulate"):
        return kem_obj.encapsulate(public_key)
    ct, ss = kem_obj.encap_secret(public_key)
    return ct, ss

def kem_decapsulate(kem_obj: oqs.KeyEncapsulation, ciphertext: bytes):
    if hasattr(kem_obj, "decapsulate"):
        return kem_obj.decapsulate(ciphertext)
    return kem_obj.decap_secret(ciphertext)

# ---------- Políticas ----------
@dataclass
class CryptoPolicy:
    kem: str = "Kyber768"
    aead_key_bits: int = 256

# ---------- Primitivas ----------
def hkdf_derive_key(*secrets: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None,
                info=b"hybrid-pqc-x25519-aesgcm").derive(b"".join(secrets))

# ---------- Operações ----------
class HybridEncryptor:
    def __init__(self, policy: CryptoPolicy, kem_pub: bytes, kem_priv: bytes,
                 x25519_priv: x25519.X25519PrivateKey, x25519_pub_bytes: bytes):
        self.policy = policy
        self.kem_pub = kem_pub
        self.kem_priv = kem_priv
        self.x_priv = x25519_priv
        self.x_pub_bytes = x25519_pub_bytes

    # material público p/ /keys
    def public_material(self) -> dict:
        return {
            "kem_alg": self.policy.kem,
            "kem_pub": b64encode(self.kem_pub).decode(),
            "x25519_server_pub": b64encode(self.x_pub_bytes).decode()
        }

    def encrypt(self, plaintext: bytes) -> dict:
        # 1) PQC
        kem_enc = oqs.KeyEncapsulation(self.policy.kem)
        kem_ct, kem_ss = kem_encapsulate(kem_enc, self.kem_pub)
        # 2) X25519 efêmero
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub_bytes = eph_priv.public_key().public_bytes_raw()
        x_shared = eph_priv.exchange(self.x_priv.public_key())
        # 3) KDF
        key_len = self.policy.aead_key_bits // 8
        aes_key = hkdf_derive_key(kem_ss, x_shared, length=key_len)
        # 4) AEAD
        nonce = os.urandom(12)
        ct = AESGCM(aes_key).encrypt(nonce, plaintext, None)
        return {
            "kem_alg": self.policy.kem,
            "kem_ciphertext": b64encode(kem_ct).decode(),
            "x25519_server_pub": b64encode(self.x_pub_bytes).decode(),
            "x25519_ephemeral_pub": b64encode(eph_pub_bytes).decode(),
            "nonce": b64encode(nonce).decode(),
            "ciphertext": b64encode(ct).decode()
        }

    def decrypt(self, payload: dict) -> bytes:
        kem_ct = b64decode(payload["kem_ciphertext"])
        eph_pub = x25519.X25519PublicKey.from_public_bytes(
            b64decode(payload["x25519_ephemeral_pub"])
        )
        nonce = b64decode(payload["nonce"])
        ciphertext = b64decode(payload["ciphertext"])
        # 1) PQC (decapsular)
        kem_dec = oqs.KeyEncapsulation(self.policy.kem, secret_key=self.kem_priv)
        kem_ss = kem_decapsulate(kem_dec, kem_ct)
        # 2) X25519
        x_shared = self.x_priv.exchange(eph_pub)
        # 3) KDF
        key_len = self.policy.aead_key_bits // 8
        aes_key = hkdf_derive_key(kem_ss, x_shared, length=key_len)
        # 4) AEAD
        return AESGCM(aes_key).decrypt(nonce, ciphertext, None)
