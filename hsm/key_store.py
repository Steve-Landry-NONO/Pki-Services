# hsm/key_store.py
"""
KeyStore : stockage sécurisé des clés privées du HSM simulé.

Principe :
- Chaque clé privée est chiffrée avec un mot de passe maître (MASTER_PASSWORD)
  avant d'être écrite sur disque.
- La clé privée n'est jamais retournée via l'API.
- Le chiffrement utilise le format sérialisé BestAvailableEncryption
  de la bibliothèque `cryptography` (AES-256-CBC + PBKDF2).
"""

import os
import uuid
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

# Répertoire où les clés chiffrées sont stockées
KEYS_DIR = Path(os.getenv("KEYS_DIR", "./keys"))
KEYS_DIR.mkdir(parents=True, exist_ok=True)

# Fichier d'index : associe key_id → métadonnées (algo, taille, date)
INDEX_FILE = KEYS_DIR / "index.json"

# Mot de passe maître pour chiffrer les clés privées
# En production réelle : injecté via secret manager, jamais en dur
MASTER_PASSWORD = os.getenv("HSM_MASTER_PASSWORD", "changeme-in-production").encode()


def _load_index() -> dict:
    """Charge l'index des clés depuis le fichier JSON."""
    if not INDEX_FILE.exists():
        return {}
    with open(INDEX_FILE, "r") as f:
        return json.load(f)


def _save_index(index: dict):
    """Sauvegarde l'index des clés dans le fichier JSON."""
    with open(INDEX_FILE, "w") as f:
        json.dump(index, f, indent=2)


def store_key(private_key) -> str:
    """
    Chiffre et stocke une clé privée sur disque.
    
    Retourne : key_id (UUID unique)
    
    La clé privée est sérialisée au format PEM puis chiffrée
    avec BestAvailableEncryption (AES-256 + PBKDF2).
    """
    key_id = str(uuid.uuid4())
    key_path = KEYS_DIR / f"{key_id}.enc"

    # Sérialisation + chiffrement de la clé privée
    encrypted_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        # BestAvailableEncryption = AES-256-CBC + PBKDF2SHA512 + sel aléatoire
        encryption_algorithm=serialization.BestAvailableEncryption(MASTER_PASSWORD)
    )

    # Écriture sur disque (chiffré, jamais en clair)
    with open(key_path, "wb") as f:
        f.write(encrypted_pem)

    # Mise à jour de l'index
    index = _load_index()
    index[key_id] = {
        "algorithm": "RSA",
        "key_size": private_key.key_size,
        "path": str(key_path)
    }
    _save_index(index)

    return key_id


def load_private_key(key_id: str):
    """
    Charge et déchiffre une clé privée depuis le disque.
    
    ⚠️  Cette fonction est réservée à un usage INTERNE uniquement.
    La clé privée déchiffrée ne doit JAMAIS être retournée via l'API.
    """
    index = _load_index()
    if key_id not in index:
        raise KeyError(f"Clé introuvable : {key_id}")

    key_path = Path(index[key_id]["path"])
    if not key_path.exists():
        raise FileNotFoundError(f"Fichier clé manquant : {key_path}")

    with open(key_path, "rb") as f:
        encrypted_pem = f.read()

    # Déchiffrement en mémoire uniquement
    private_key = serialization.load_pem_private_key(
        encrypted_pem,
        password=MASTER_PASSWORD,
        backend=default_backend()
    )
    return private_key


def get_public_key_pem(key_id: str) -> str:
    """
    Retourne la clé PUBLIQUE au format PEM pour un key_id donné.
    C'est la seule information de clé exposable via l'API.
    """
    private_key = load_private_key(key_id)
    public_key = private_key.public_key()
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")


def list_keys() -> list:
    """Retourne la liste des key_id et leurs métadonnées (sans clés privées)."""
    index = _load_index()
    return [
        {"key_id": kid, "algorithm": meta["algorithm"], "key_size": meta["key_size"]}
        for kid, meta in index.items()
    ]


def delete_key(key_id: str):
    """Supprime une clé (fichier + index)."""
    index = _load_index()
    if key_id not in index:
        raise KeyError(f"Clé introuvable : {key_id}")

    key_path = Path(index[key_id]["path"])
    if key_path.exists():
        key_path.unlink()  # suppression du fichier

    del index[key_id]
    _save_index(index)
