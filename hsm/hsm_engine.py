# hsm/hsm_engine.py
"""
HSM Engine : opérations cryptographiques du HSM simulé.

Responsabilités :
- Générer des paires de clés RSA
- Signer des données avec une clé privée (sans l'exposer)
- Vérifier une signature (utile pour les tests internes)
"""

import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from key_store import store_key, load_private_key


def generate_rsa_key_pair(key_size: int = 2048) -> str:
    """
    Génère une paire de clés RSA et stocke la clé privée de façon chiffrée.

    Paramètres :
        key_size : taille de la clé en bits (2048 minimum recommandé, 4096 pour Root CA)

    Retourne :
        key_id : identifiant unique de la clé
    """
    if key_size not in (2048, 3072, 4096):
        raise ValueError("Taille de clé invalide. Utiliser 2048, 3072 ou 4096.")

    # Génération de la clé privée RSA
    # public_exponent=65537 est la valeur standard recommandée
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

    # Stockage chiffré → retourne un key_id
    key_id = store_key(private_key)
    return key_id


def sign_data(key_id: str, data: bytes) -> str:
    """
    Signe des données avec la clé privée identifiée par key_id.

    Principe de sécurité :
        - La clé privée est déchiffrée en mémoire UNIQUEMENT pour cette opération
        - Elle n'est jamais retournée ni loguée
        - Seule la signature est retournée

    Paramètres :
        key_id : identifiant de la clé à utiliser
        data   : données brutes à signer (ex: TBSCertificate, CSR...)

    Retourne :
        signature en base64 (string)

    Algorithme : RSA-PSS avec SHA-256
        - PSS (Probabilistic Signature Scheme) est plus sûr que PKCS1v15
        - SHA-256 est le standard actuel pour les certificats X.509
    """
    # Chargement de la clé privée (usage interne uniquement)
    private_key = load_private_key(key_id)

    # Signature RSA-PSS + SHA-256
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # Encodage base64 pour transport JSON
    return base64.b64encode(signature).decode("utf-8")


def verify_signature(key_id: str, data: bytes, signature_b64: str) -> bool:
    """
    Vérifie une signature (usage interne / tests).
    Utilise uniquement la clé PUBLIQUE.
    """
    from key_store import load_private_key
    from cryptography.exceptions import InvalidSignature

    private_key = load_private_key(key_id)
    public_key = private_key.public_key()
    signature = base64.b64decode(signature_b64)

    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False
