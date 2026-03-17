# intermediate-ca/ca_engine.py
"""
CA Engine : logique X.509 de l'Intermediate CA.

Responsabilités :
- Générer une clé RSA-2048 (via HSM pour traçabilité + locale pour construction)
- Créer un CSR (Certificate Signing Request) à soumettre au Root CA
- Signer des certificats finaux (utilisateurs, services)
"""

import httpx
import datetime
import os

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

HSM_URL     = os.getenv("HSM_URL",     "http://localhost:8000")
ROOT_CA_URL = os.getenv("ROOT_CA_URL", "http://localhost:8001")


# ── Génération de clé ──────────────────────────────────────

def generate_key_via_hsm() -> tuple[str, object]:
    """
    Génère une clé RSA-2048 enregistrée dans le HSM.
    Retourne (key_id, local_private_key).
    """
    response = httpx.post(
        f"{HSM_URL}/keys/generate",
        json={"key_size": 2048}
    )
    response.raise_for_status()
    key_id = response.json()["key_id"]

    local_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    return key_id, local_key


def save_local_key(local_key, path: str, password: bytes):
    pem = local_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password)
    )
    with open(path, "wb") as f:
        f.write(pem)

def load_local_key(path: str, password: bytes):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=password, backend=default_backend()
        )


# ── CSR ────────────────────────────────────────────────────

def create_csr(local_key) -> str:
    """
    Crée un CSR (Certificate Signing Request) pour l'Intermediate CA.

    Le CSR contient :
    - L'identité de l'Intermediate CA (DN)
    - La clé publique
    - Une signature prouvant la possession de la clé privée

    Ce CSR sera envoyé au Root CA pour obtenir un certificat signé.
    """
    subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PKI Project UVSQ"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Intermediate Certificate Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PKI Intermediate CA"),
    ])

    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        # Extension : demander à être une CA
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True
        )
        .sign(local_key, hashes.SHA256(), default_backend())
    )

    return csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")


# ── Signature via Root CA ──────────────────────────────────

def request_certificate_from_root_ca(csr_pem: str) -> str:
    """
    Envoie le CSR au Root CA et récupère le certificat signé.

    C'est le flux central de la chaîne de confiance :
    Intermediate CA → Root CA → certificat signé retourné
    """
    response = httpx.post(
        f"{ROOT_CA_URL}/sign",
        json={"csr_pem": csr_pem},
        timeout=30.0
    )
    response.raise_for_status()
    return response.json()["certificate_pem"]


def fetch_root_certificate() -> str:
    """Récupère le certificat Root CA (pour construire la chaîne de confiance)."""
    response = httpx.get(f"{ROOT_CA_URL}/certificate")
    response.raise_for_status()
    return response.json()["certificate_pem"]


# ── Signature de certificats finaux ───────────────────────

def sign_end_entity_certificate(
    local_key,
    csr_pem: str,
    serial: int,
    cert_type: str = "server"
) -> str:
    """
    Signe un certificat final (serveur ou client).

    Paramètres :
        local_key : clé privée Intermediate CA
        csr_pem   : CSR du demandeur en PEM
        serial    : numéro de série
        cert_type : "server" ou "client"

    Retourne : certificat signé PEM
    """
    csr = x509.load_pem_x509_csr(csr_pem.encode(), default_backend())

    if not csr.is_signature_valid:
        raise ValueError("Signature du CSR invalide")

    int_ca_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PKI Project UVSQ"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Intermediate Certificate Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PKI Intermediate CA"),
    ])

    now = datetime.datetime.utcnow()

    # Extensions selon le type de certificat
    key_usage_args = dict(
        digital_signature=True,
        key_cert_sign=False,
        crl_sign=False,
        content_commitment=False,
        key_encipherment=(cert_type == "server"),
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(int_ca_subject)
        .public_key(csr.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        # Ce n'est PAS une CA
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        .add_extension(
            x509.KeyUsage(**key_usage_args),
            critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                local_key.public_key()
            ),
            critical=False
        )
    )

    # Extended Key Usage selon le type
    if cert_type == "server":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False
        )
    elif cert_type == "client":
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False
        )

    cert = builder.sign(local_key, hashes.SHA256(), default_backend())
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
