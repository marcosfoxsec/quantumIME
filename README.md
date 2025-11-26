# Simulação Cliente-Servidor de Criptografia Híbrida Pós-Quântica

Este projeto implementa uma **simulação cliente-servidor** com **criptografia híbrida** (pós-quântica + clássica), utilizando **OpenSSL + OQS-Provider** e **Python (FastAPI)**.  
O objetivo é demonstrar, de forma prática, como combinar algoritmos **PQC (Kyber)** e **clássicos (X25519)** para criar uma troca de chaves segura e moderna.

---

##Contexto Acadêmico
Trabalho desenvolvido para a disciplina **COMPUTAÇÃO QUÂNTICA PARA DEFESA CIBERNÉTICA 2025.2**, sob orientação do **Prof. Anderson Santos**.  
Avaliação baseada nos seguintes critérios:

- Funcionamento correto do fluxo de cifragem — **50%**  
- Organização e documentação do código — **15%**  
- Uso adequado de algoritmos conforme a política JSON — **30%**  
- Clareza e completude do JSON de resposta — **5%**

---

## Estrutura do Projeto

```
pq3_server/
│
├── main.py                   # Servidor FastAPI (rotas /keys, /encrypt, /decrypt, /policy)
│
├── crypto/
│   ├── __init__.py
│   ├── encryptor.py          # Núcleo criptográfico híbrido (Kyber + X25519 + AES-GCM)
│   └── openssl_utils.py      # Geração e persistência de chaves
│
├── policy/
│   └── policy_pqc.json       # Política configurável de algoritmos (KEM, KDF, AEAD)
│
├── keys/
│   ├── pqc_pub.pem           # Chave pública PQC (Kyber)
│   ├── pqc_priv.pem          # Chave privada PQC (Kyber)
│   ├── dh_pub.pem            # Chave pública X25519
│   └── dh_priv.pem           # Chave privada X25519
│
├── tests/
│   └── test_hybrid.py        # Teste de fumaça (encrypt → decrypt)
│
├── requirements.txt          # Dependências Python
└── README.md                 # Documentação do projeto
```

---

## Fluxo de Operação

```
Cliente (curl / Python)
       │
       ▼
   POST /encrypt
       │  Mensagem em texto puro
       ▼
Servidor (FastAPI)
       ├── Encapsula segredo PQC (Kyber768)
       ├── Executa troca clássica (X25519)
       ├── Deriva chave simétrica (HKDF-SHA256)
       ├── Cifra mensagem (AES-GCM-256)
       ▼
Retorna JSON cifrado
       │
       ▼
   POST /decrypt
       ├── Decapsula PQC
       ├── Refaz ECDH
       ├── Deriva AES
       ├── Decifra mensagem
       ▼
Retorna plaintext original
```

---

## Endpoints Disponíveis

| Método | Rota | Descrição |
|---------|------|------------|
| `GET` | `/keys` | Retorna chaves públicas (PQC + X25519) |
| `GET` | `/policy` | Exibe a política de criptografia atual |
| `POST` | `/encrypt` | Recebe texto puro e retorna envelope cifrado |
| `POST` | `/decrypt` | Recebe envelope cifrado e retorna texto original |

---

## Exemplo de Execução

## 0. Inicializar o Docker.

docker build -t pq3_server .
docker run --rm -p 8000:8000 pq3_server

### 1.Obter chaves públicas
```bash
curl -s http://localhost:8000/keys | jq
```

### 2.Encriptar uma mensagem
```bash
curl -s -X POST http://localhost:8000/encrypt   -H "Content-Type: application/json"   -d '{"message":"Professor: Anderson Santos Aluno: Marcos Pereira IME 2025.2","kem_alg":"Kyber768"}'   | tee enc.json | jq
```

### 3.Decriptar a mensagem
```bash
curl -s -X POST http://localhost:8000/decrypt   -H "Content-Type: application/json"   -d @enc.json | jq
```

### 4.Saída esperada
```json
{
  "version": "1",
  "plaintext": "Professor: Anderson Santos Aluno: Marcos Pereira IME 2025.2"
}
```

---

## Política de Criptografia (`policy/policy_pqc.json`)

```json
{
  "version": "1",
  "kem": "Kyber768",
  "classical": "X25519",
  "aead": "AES-GCM",
  "kdf": "HKDF-SHA256",
  "aead_key_bits": 256
}
```

> **Evidência do critério 3:** uso adequado de algoritmos conforme política JSON.

---

## Estrutura do JSON de Resposta

```json
{
  "version": "1",
  "kem_alg": "Kyber768",
  "kem_ciphertext": "base64",
  "x25519_ephemeral_pub": "base64",
  "x25519_server_pub": "base64",
  "nonce": "base64",
  "ciphertext": "base64",
  "plaintext": "string (apenas em /decrypt)"
}
```

> O campo `"version"` permite rastrear a compatibilidade do formato e facilita futuras revisões do protocolo.

---

## Teste de Fumaça (`tests/test_hybrid.py`)

```python
from crypto.encryptor import HybridEncryptor, CryptoPolicy
from crypto.openssl_utils import ensure_keys

def test_round_trip():
    policy = CryptoPolicy(kem="Kyber768", aead_key_bits=256)
    pqc_pub, pqc_priv, x_priv, x_pub = ensure_keys(None, None)
    encryptor = HybridEncryptor(policy, pqc_pub, pqc_priv, x_priv, x_pub)

    message = b"Teste IME PQC"
    result = encryptor.encrypt(message)
    assert "ciphertext" in result

    recovered = encryptor.decrypt(result)
    assert recovered == message
```

Execute com:
```bash
pytest -v
```

---

## Tecnologias Utilizadas

| Categoria | Ferramenta / Biblioteca |
|------------|--------------------------|
| Linguagem | Python 3.11 |
| Framework web | FastAPI |
| Criptografia | liboqs (Open Quantum Safe), cryptography |
| API PQC | Kyber768 (KEM) |
| Clássico | X25519 (ECDH) |
| Simétrica | AES-GCM |
| Derivação | HKDF-SHA256 |
| Containerização | Docker |
| Testes | pytest |

---

## Execução via Docker

### Build da imagem
```bash
docker build -t pq3-server .
```

### Execução do container
```bash
docker run --rm -p 8000:8000 pq3-server
```

### Teste local
Abra outro terminal:
```bash
curl -s http://localhost:8000/keys | jq
```

---

## Créditos e Metadados

**Versão:** 1.0  
**Autor:** Marcos Paulo Castro Pereira  
**Professor:** Anderson Santos  
**Instituição:** Instituto Militar de Engenharia — PGSC 2025.2  
**Tema:** Criptografia Híbrida Pós-Quântica (Kyber + X25519 + AES-GCM)  
**Linguagem:** Python 3.11 + FastAPI + liboqs  

---

## Critérios Atendidos

| Critério | Evidência | Percentual |
|-----------|------------|-------------|
| Fluxo de cifragem funcional | Round-trip OK via curl e pytest | 50% |
| Organização e documentação | README, estrutura modular, docstrings | 15% |
| Política JSON aplicada | `policy_pqc.json` e endpoint `/policy` | 30% |
| Clareza do JSON de resposta | Schema + campo `"version"` | 5% |
| **Total** | — | **100%** |

---

## Licença
Projeto desenvolvido para fins acadêmicos, sem fins comerciais.  
Baseado na especificação NIST PQC Round 3 e integração com OQS-Provider para OpenSSL.

---

** Conclusão:**  
O projeto implementa com sucesso uma **arquitetura híbrida segura**, combinando algoritmos **pós-quânticos (Kyber)** e **clássicos (X25519)**, com cifragem simétrica **AES-GCM** e derivação **HKDF-SHA256**, em conformidade com o modelo de avaliação do IME.

# quantumIME

