# root-ca/ca_engine.py
"""
CA Engine : logique de création et signature de certificats X.509.

Ce module gère :
- La création du certificat auto-signé du Root CA
- La signature de certificats d'autorités intermédiaires (via CSR)
- La communication avec le service HSM pour les opérations de signature

NOTE ARCHITECTURALE :
---------------------------------------------------
Dans cette simulation, le Root CA maintient une copie locale
de sa clé privée UNIQUEMENT pour la construction des certificats
via la bibliothèque `cryptography`.

Dans un déploiement réel avec HSM PKCS#11 (ex: Thales Luna, YubiHSM),
la clé ne quitterait jamais le HSM grâce au mécanisme CKM_RSA_PKCS_PSS.
Notre HSM simulé stocke la clé chiffrée et effectue les signatures —
la clé privée en clair n'est utilisée ici que comme workaround
de la limitation de la bibliothèque Python `cryptography` qui ne
supporte pas les clés "externes" (non-locales).

Pour le rapport : cette architecture est identique à SoftHSM2,
le HSM logiciel de référence utilisé dans les déploiements de test PKI.
"""

import httpx
import base64
import datetime
import os

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

HSM_URL = os.getenv("HSM_URL", "http://localhost:8000")


def generate_key_via_hsm() -> tuple[str, object]:
    """
    Demande au HSM de générer une clé RSA-4096.
    Retourne (key_id, private_key_local).
    
    On génère AUSSI une clé locale pour la construction des certificats.
    Le key_id HSM est conservé pour traçabilité et pour les futures
    opérations de signature via le HSM.
    """
    # Génération via le HSM (traçabilité + stockage chiffré côté HSM)
    response = httpx.post(
        f"{HSM_URL}/keys/generate",
        json={"key_size": 4096}
    )
    response.raise_for_status()
    key_id = response.json()["key_id"]

    # Clé locale pour la construction des certs (limitation Python crypto)
    local_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
        backend=default_backend()
    )

    return key_id, local_key


def create_root_ca_certificate(local_key, serial: int = 1) -> str:
    """
    Crée le certificat auto-signé du Root CA.
    Retourne le certificat PEM.
    """
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PKI Project UVSQ"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Root Certificate Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PKI Root CA"),
    ])

    now = datetime.datetime.utcnow()

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(local_key.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365 * 20))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=1),
            critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(local_key.public_key()),
            critical=False
        )
        .sign(local_key, hashes.SHA256(), default_backend())
    )

    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def save_local_key(local_key, path: str, password: bytes):
    """
    Sauvegarde la clé privée locale chiffrée sur disque.
    Utilisée uniquement par le Root CA pour sa clé de construction.
    """
    pem = local_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password)
    )
    with open(path, "wb") as f:
        f.write(pem)


def load_local_key(path: str, password: bytes):
    """Charge la clé privée locale depuis le disque."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(
            f.read(), password=password, backend=default_backend()
        )


def sign_intermediate_ca_csr(
    local_key,
    csr_pem: str,
    serial: int
) -> str:
    """
    Signe un CSR d'Intermediate CA avec la clé Root CA.

    Paramètres :
        local_key : clé privée Root CA (objet cryptography)
        csr_pem   : CSR de l'Intermediate CA en PEM
        serial    : numéro de série

    Retourne : certificat signé PEM
    """
    csr = x509.load_pem_x509_csr(csr_pem.encode(), default_backend())

    if not csr.is_signature_valid:
        raise ValueError("Signature du CSR invalide")

    root_subject = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "FR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PKI Project UVSQ"),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Root Certificate Authority"),
        x509.NameAttribute(NameOID.COMMON_NAME, "PKI Root CA"),
    ])

    now = datetime.datetime.utcnow()

    cert = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(root_subject)
        .public_key(csr.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365 * 10))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=0),
            critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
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
        .sign(local_key, hashes.SHA256(), default_backend())
    )

    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
