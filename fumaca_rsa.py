import json
import requests

BASE_URL = "http://localhost:8000"

def main() -> None:
    print("=== Teste de Fumaça – Modo RSA-2048 ===")
    mensagem = input("Digite a mensagem a ser cifrada com RSA: ").strip()

    if not mensagem:
        print("Mensagem vazia, encerrando.")
        return

    payload = {
        "message": mensagem,
        "kem_alg": "RSA",
    }

    # Chama o endpoint /encrypt
    resp_enc = requests.post(f"{BASE_URL}/encrypt", json=payload)
    if resp_enc.status_code != 200:
        print("Falha na cifragem. Status:", resp_enc.status_code)
        print("Resposta:", resp_enc.text)
        return

    enc_json = resp_enc.json()
    print("\n--- JSON retornado pelo /encrypt (RSA) ---")
    print(json.dumps(enc_json, indent=2, ensure_ascii=False))

    # Chama o endpoint /decrypt usando o mesmo JSON
    resp_dec = requests.post(f"{BASE_URL}/decrypt", json=enc_json)
    if resp_dec.status_code != 200:
        print("\nFalha na decifragem. Status:", resp_dec.status_code)
        print("Resposta:", resp_dec.text)
        return

    dec_json = resp_dec.json()
    print("\n--- Resultado do /decrypt ---")
    print("Plaintext:", dec_json.get("plaintext"))

if __name__ == "__main__":
    main()
