# crl/main.py
"""
Service CRL — Certificate Revocation List

Publie la liste des certificats révoqués.
La CRL est reconstruite à chaque appel GET /crl
en lisant le journal de la RA.

Endpoints :
    GET  /crl         → retourne la CRL au format PEM
    GET  /crl/json    → retourne la liste des révocations en JSON
    POST /revoke      → ajoute un certificat à la liste de révocation
    GET  /health      → santé du service
"""

import json
import os
import logging
import datetime
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [CRL] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="CRL — Certificate Revocation List",
    description="Publie la liste des certificats révoqués par la PKI.",
    version="1.0.0"
)

# ── Configuration ──────────────────────────────────────────
DATA_DIR   = Path(os.getenv("DATA_DIR",   "./data"))
RA_URL     = os.getenv("RA_URL",          "http://localhost:8003")
INT_CA_URL = os.getenv("INT_CA_URL",      "http://localhost:8002")
DATA_DIR.mkdir(parents=True, exist_ok=True)

REVOKED_FILE = DATA_DIR / "revoked.json"


# ── Stockage local des révocations ─────────────────────────

def load_revoked() -> list:
    if not REVOKED_FILE.exists():
        return []
    with open(REVOKED_FILE, "r") as f:
        return json.load(f)

def save_revoked(entries: list):
    with open(REVOKED_FILE, "w") as f:
        json.dump(entries, f, indent=2)

def add_revoked(serial: int, reason: str = "unspecified"):
    entries = load_revoked()
    # Éviter les doublons
    if any(e["serial"] == serial for e in entries):
        return
    entries.append({
        "serial":     serial,
        "reason":     reason,
        "revoked_at": datetime.datetime.utcnow().isoformat()
    })
    save_revoked(entries)


# ── Modèles ────────────────────────────────────────────────

class RevokeRequest(BaseModel):
    serial: int
    reason: str = "unspecified"


# ── Endpoints ──────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    revoked = load_revoked()
    return {
        "status":          "ok",
        "service":         "crl",
        "revoked_count":   len(revoked)
    }


@app.get("/crl/json", tags=["CRL"])
def get_crl_json():
    """Retourne la liste de révocation en JSON (format lisible)."""
    entries = load_revoked()
    return {
        "this_update":  datetime.datetime.utcnow().isoformat(),
        "next_update":  (datetime.datetime.utcnow() +
                         datetime.timedelta(days=7)).isoformat(),
        "revoked_count": len(entries),
        "revoked":       entries
    }


@app.get("/crl", response_class=PlainTextResponse, tags=["CRL"])
def get_crl_pem():
    """
    Génère et retourne la CRL au format PEM.

    La CRL est signée par une clé locale (simulation).
    Dans un déploiement réel, elle serait signée par l'Intermediate CA via le HSM.
    """
    entries = load_revoked()

    # Clé locale pour signer la CRL (simulation)
    # En production : clé de l'Intermediate CA via HSM
    crl_key_path = DATA_DIR / "crl_signing.key"
    crl_cert_path = DATA_DIR / "crl_signing.pem"

    if not crl_key_path.exists():
        # Génération d'une clé de signature CRL locale
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        with open(crl_key_path, "wb") as f:
            f.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()
            ))
        # Certificat auto-signé pour le signataire CRL
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "PKI CRL Issuer"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PKI Project UVSQ"),
        ])
        cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(datetime.datetime.utcnow())
            .not_valid_after(
                datetime.datetime.utcnow() + datetime.timedelta(days=365 * 5)
            )
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None),
                critical=True
            )
            .sign(key, hashes.SHA256(), default_backend())
        )
        with open(crl_cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
    else:
        with open(crl_key_path, "rb") as f:
            key = serialization.load_pem_private_key(
                f.read(), password=None, backend=default_backend()
            )
        with open(crl_cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(
                f.read(), default_backend()
            )

    # Construction de la CRL
    now = datetime.datetime.utcnow()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(cert.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=7))
    )

    # Ajout des certificats révoqués
    for entry in entries:
        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(entry["serial"])
            .revocation_date(
                datetime.datetime.fromisoformat(entry["revoked_at"])
            )
            .build(default_backend())
        )
        builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(
        private_key=key,
        algorithm=hashes.SHA256(),
        backend=default_backend()
    )

    crl_pem = crl.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    logger.info(f"CRL générée — {len(entries)} certificats révoqués")
    return crl_pem


@app.post("/revoke", tags=["CRL"])
def revoke_certificate(req: RevokeRequest):
    """Ajoute un certificat à la liste de révocation."""
    add_revoked(req.serial, req.reason)
    logger.warning(f"Certificat révoqué — serial={req.serial}, reason={req.reason}")
    return {
        "message": f"Serial {req.serial} ajouté à la CRL",
        "serial":  req.serial,
        "reason":  req.reason
    }
