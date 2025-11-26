# crypto/openssl_utils.py
from pathlib import Path
from base64 import b64encode, b64decode
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption
)

KEYS_DIR = Path(__file__).resolve().parents[1] / "keys"
KEYS_DIR.mkdir(parents=True, exist_ok=True)

def save_pqc_keypair(pub_bytes: bytes, priv_bytes: bytes):
    (KEYS_DIR / "pqc_pub.pem").write_text(b64encode(pub_bytes).decode())
    (KEYS_DIR / "pqc_priv.pem").write_text(b64encode(priv_bytes).decode())

def load_pqc_keypair() -> tuple[bytes, bytes] | None:
    pub = KEYS_DIR / "pqc_pub.pem"
    priv = KEYS_DIR / "pqc_priv.pem"
    if not pub.exists() or not priv.exists():
        return None
    return b64decode(pub.read_text()), b64decode(priv.read_text())

def save_x25519_keypair(priv: x25519.X25519PrivateKey):
    pub = priv.public_key()
    pem_priv = priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    pem_pub  = pub.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    (KEYS_DIR / "dh_priv.pem").write_bytes(pem_priv)
    (KEYS_DIR / "dh_pub.pem").write_bytes(pem_pub)

def load_x25519_keypair() -> x25519.X25519PrivateKey | None:
    priv_path = KEYS_DIR / "dh_priv.pem"
    if not priv_path.exists(): return None
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    return load_pem_private_key(priv_path.read_bytes(), password=None)

def ensure_keys(make_pqc_fn, make_x25519_fn) -> tuple[bytes, bytes, x25519.X25519PrivateKey, bytes]:
    # PQC
    pqc = load_pqc_keypair()
    if pqc is None:
        pub_bytes, priv_bytes = make_pqc_fn()
        save_pqc_keypair(pub_bytes, priv_bytes)
    else:
        pub_bytes, priv_bytes = pqc

    # X25519
    xpriv = load_x25519_keypair()
    if xpriv is None:
        xpriv = make_x25519_fn()
        save_x25519_keypair(xpriv)

    xpub_bytes = xpriv.public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw
    )
    return pub_bytes, priv_bytes, xpriv, xpub_bytes
