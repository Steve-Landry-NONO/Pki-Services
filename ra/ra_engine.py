# ra/ra_engine.py
"""
RA Engine : validation des CSR et communication avec l'Intermediate CA.

Responsabilités :
- Valider le format et le contenu d'un CSR
- Appliquer les politiques de la PKI
- Soumettre le CSR à l'Intermediate CA
- Récupérer la chaîne de confiance
"""

import httpx
import os
import re

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import NameOID

INT_CA_URL = os.getenv("INT_CA_URL", "http://localhost:8002")

# ── Politique de nommage ───────────────────────────────────
# Ces règles définissent ce que la RA accepte ou refuse

ALLOWED_COUNTRIES   = {"FR", "BE", "CH", "CA", "DE", "US"}
MIN_CN_LENGTH       = 3
MAX_CN_LENGTH       = 64
# Regex : lettres, chiffres, tirets, points, underscores
CN_PATTERN          = re.compile(r'^[a-zA-Z0-9\-_.]+$')


# ── Validation ─────────────────────────────────────────────

def validate_csr(csr_pem: str) -> dict:
    """
    Valide un CSR selon la politique de la RA.

    Vérifie :
    1. Le format PEM est valide
    2. La signature du CSR est valide (le demandeur possède la clé privée)
    3. Le Common Name (CN) respecte la politique de nommage
    4. Le pays (C) est dans la liste autorisée
    5. L'algorithme de clé est acceptable (RSA >= 2048 bits)

    Retourne :
        {"valid": True, "subject": "...", "key_size": 2048}
        ou lève une ValueError avec le motif de rejet
    """
    # 1. Parsing du CSR
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode(), default_backend())
    except Exception:
        raise ValueError("CSR invalide : impossible de parser le PEM")

    # 2. Vérification de la signature du CSR
    if not csr.is_signature_valid:
        raise ValueError("CSR invalide : signature cryptographique incorrecte")

    # 3. Extraction et validation du Subject
    subject = csr.subject

    # Common Name obligatoire
    cn_attrs = subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs:
        raise ValueError("CSR invalide : Common Name (CN) obligatoire")

    cn = cn_attrs[0].value

    if len(cn) < MIN_CN_LENGTH:
        raise ValueError(f"CN trop court (minimum {MIN_CN_LENGTH} caractères)")

    if len(cn) > MAX_CN_LENGTH:
        raise ValueError(f"CN trop long (maximum {MAX_CN_LENGTH} caractères)")

    if not CN_PATTERN.match(cn):
        raise ValueError(
            f"CN invalide : seuls les caractères alphanumériques, "
            f"tirets, points et underscores sont autorisés"
        )

    # Pays (optionnel mais validé si présent)
    c_attrs = subject.get_attributes_for_oid(NameOID.COUNTRY_NAME)
    if c_attrs:
        country = c_attrs[0].value
        if country not in ALLOWED_COUNTRIES:
            raise ValueError(
                f"Pays '{country}' non autorisé. "
                f"Pays acceptés : {', '.join(sorted(ALLOWED_COUNTRIES))}"
            )

    # 4. Validation de la clé publique
    pub_key = csr.public_key()
    from cryptography.hazmat.primitives.asymmetric import rsa as rsa_mod
    if not isinstance(pub_key, rsa_mod.RSAPublicKey):
        raise ValueError("Seules les clés RSA sont acceptées")

    key_size = pub_key.key_size
    if key_size < 2048:
        raise ValueError(
            f"Taille de clé insuffisante : {key_size} bits. "
            f"Minimum requis : 2048 bits"
        )

    return {
        "valid":   True,
        "subject": subject.rfc4514_string(),
        "cn":      cn,
        "key_size": key_size
    }


# ── Communication avec l'Intermediate CA ──────────────────

def submit_csr_to_int_ca(csr_pem: str, cert_type: str) -> dict:
    """
    Soumet un CSR validé à l'Intermediate CA.

    Retourne :
        {
            "certificate_pem": "...",
            "chain_pem": "...",
            "serial": 2,
            "subject": "CN=..."
        }
    """
    response = httpx.post(
        f"{INT_CA_URL}/sign",
        json={
            "csr_pem":   csr_pem,
            "cert_type": cert_type
        },
        timeout=30.0
    )
    response.raise_for_status()
    return response.json()


def get_ca_chain() -> str:
    """Récupère la chaîne de confiance complète depuis l'Intermediate CA."""
    response = httpx.get(f"{INT_CA_URL}/chain")
    response.raise_for_status()
    return response.json()["chain_pem"]


def check_int_ca_status() -> bool:
    """Vérifie que l'Intermediate CA est disponible et initialisé."""
    try:
        response = httpx.get(f"{INT_CA_URL}/health", timeout=5.0)
        data = response.json()
        return data.get("initialized", False)
    except Exception:
        return False
