from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import json
from pathlib import Path
from base64 import b64encode, b64decode

import oqs
from cryptography.hazmat.primitives.asymmetric import x25519, rsa, padding as asym_padding
from cryptography.hazmat.primitives import hashes

from crypto.openssl_utils import ensure_keys
from crypto.encryptor import HybridEncryptor, CryptoPolicy

ROOT = Path(__file__).resolve().parent
POLICY_FILE = ROOT / "policy" / "policy_pqc.json"


def load_policy() -> CryptoPolicy:
    data = json.loads(POLICY_FILE.read_text())
    return CryptoPolicy(
        kem=data.get("kem", "Kyber768"),
        aead_key_bits=data.get("aead_key_bits", 256),
    )


def make_pqc_keypair(policy: CryptoPolicy) -> tuple[bytes, bytes]:
    kem = oqs.KeyEncapsulation(policy.kem)
    res = kem.generate_keypair()
    if isinstance(res, tuple):
        pub, priv = res
    else:
        pub = res
        priv = kem.export_secret_key()
    kem.free()
    return pub, priv


def make_x25519_priv() -> x25519.X25519PrivateKey:
    return x25519.X25519PrivateKey.generate()


# --- Inicialização da política e chaves híbridas ---
policy = load_policy()
pqc_pub, pqc_priv, x_priv, x_pub_bytes = ensure_keys(
    lambda: make_pqc_keypair(policy),
    make_x25519_priv,
)
enc = HybridEncryptor(policy, pqc_pub, pqc_priv, x_priv, x_pub_bytes)

# --- Geração de chaves RSA em memória (computação clássica) ---
RSA_KEY_SIZE = 2048
rsa_priv = rsa.generate_private_key(
    public_exponent=65537,
    key_size=RSA_KEY_SIZE,
)
rsa_pub = rsa_priv.public_key()


def rsa_encrypt(plaintext: bytes) -> dict:
    ciphertext = rsa_pub.encrypt(
        plaintext,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "kem_alg": "RSA",
        "ciphertext": b64encode(ciphertext).decode(),
    }


def rsa_decrypt(payload: dict) -> bytes:
    try:
        ct = b64decode(payload["ciphertext"])
    except KeyError:
        raise HTTPException(
            status_code=400,
            detail="Payload RSA inválido: campo 'ciphertext' ausente.",
        )
    return rsa_priv.decrypt(
        ct,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


app = FastAPI(title="PQ3 Server — Hybrid PQC + RSA")


class EncryptIn(BaseModel):
    message: str
    kem_alg: str | None = None  # 'Kyber768' (padrão) ou 'RSA'

    class Config:
        extra = "forbid"  # bloqueia campos extras como 'teste'


@app.get("/keys")
def keys():
    return enc.public_material()


@app.get("/policy")
def get_policy():
    return {
        "policy": {
            "kem": policy.kem,
            "aead_key_bits": policy.aead_key_bits,
            "rsa_key_bits": RSA_KEY_SIZE,
        }
    }


@app.post("/encrypt")
def encrypt(inp: EncryptIn):
    """Executa cifragem usando RSA ou esquema híbrido PQC+X25519.

    Seleção via campo 'kem_alg' no JSON do curl:
    - 'RSA'       → usa RSA-2048 OAEP (computação clássica)
    - 'Kyber768'  → usa o modo híbrido já implementado (padrão da política)
    """
    alg = (inp.kem_alg or policy.kem).strip()

    try:
        # Modo RSA (computação de hoje)
        if alg.upper().startswith("RSA"):
            return rsa_encrypt(inp.message.encode("utf-8"))

        # Modo híbrido PQC (padrão da política)
        if alg != policy.kem:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Algoritmo '{alg}' não suportado. Use 'RSA' ou '{policy.kem}'."
                ),
            )

        return enc.encrypt(inp.message.encode("utf-8"))

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"encrypt failed: {type(e).__name__}: {e}",
        )


@app.post("/decrypt")
def decrypt(payload: dict):
    """Decifra payloads tanto de RSA quanto do esquema híbrido.

    Critério:
    - se payload['kem_alg'] == 'RSA' → modo RSA
    - caso contrário               → modo híbrido PQC+X25519
    """
    alg = str(payload.get("kem_alg", policy.kem)).strip()

    try:
        if alg.upper().startswith("RSA"):
            pt = rsa_decrypt(payload)
        else:
            pt = enc.decrypt(payload)

        return {"plaintext": pt.decode("utf-8")}

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"decrypt failed: {type(e).__name__}: {e}",
        )
