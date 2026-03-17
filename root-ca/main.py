# root-ca/main.py
"""
Service Root CA — Autorité de Certification Racine

Responsabilités :
- S'initialiser (générer sa clé + son certificat auto-signé)
- Publier son certificat
- Signer les certificats d'autorités intermédiaires
"""

import os
import logging
from pathlib import Path
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cert_store import (
    is_initialized, save_root_config, load_root_config,
    save_root_certificate, load_root_certificate,
    save_issued_certificate, load_issued_certificates, next_serial
)
from ca_engine import (
    generate_key_via_hsm, create_root_ca_certificate,
    save_local_key, load_local_key, sign_intermediate_ca_csr
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [ROOT-CA] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Root CA — Autorité de Certification Racine",
    description=(
        "Service Root CA de la PKI. "
        "Génère et publie le certificat racine auto-signé. "
        "Signe les certificats d'autorités intermédiaires."
    ),
    version="1.0.0"
)

# Chemin de la clé locale Root CA
CERTS_DIR = Path(os.getenv("CERTS_DIR", "./certs"))
LOCAL_KEY_PATH = str(CERTS_DIR / "root_ca_local.key")
KEY_PASSWORD = os.getenv("ROOT_CA_KEY_PASSWORD", "rootca-secret").encode()


# ──────────────────────────────────────────
# Modèles Pydantic
# ──────────────────────────────────────────

class SignCSRRequest(BaseModel):
    csr_pem: str

class SignCSRResponse(BaseModel):
    certificate_pem: str
    serial: int
    subject: str


# ──────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    return {
        "status": "ok",
        "service": "root-ca",
        "initialized": is_initialized()
    }


@app.post("/init", tags=["Initialisation"])
def initialize_root_ca():
    """
    Initialise le Root CA :
    1. Génère une clé RSA-4096 (enregistrée dans le HSM pour traçabilité)
    2. Crée le certificat auto-signé X.509
    3. Stocke le certificat et la configuration

    ⚠️ Cette opération ne peut être effectuée qu'une seule fois.
    """
    if is_initialized():
        raise HTTPException(
            status_code=409,
            detail="Root CA déjà initialisé. Utilisez GET /certificate."
        )

    logger.info("Initialisation du Root CA...")

    try:
        # 1. Génération de la clé (HSM + locale)
        key_id, local_key = generate_key_via_hsm()
        logger.info(f"Clé générée — HSM key_id: {key_id}")

        # 2. Sauvegarde de la clé locale chiffrée
        CERTS_DIR.mkdir(parents=True, exist_ok=True)
        save_local_key(local_key, LOCAL_KEY_PATH, KEY_PASSWORD)

        # 3. Création du certificat auto-signé
        cert_pem = create_root_ca_certificate(local_key, serial=1)

        # 4. Sauvegarde
        save_root_config(key_id, serial_number=1)
        save_root_certificate(cert_pem)

        logger.info("Root CA initialisé avec succès")
        return {
            "message": "Root CA initialisé avec succès",
            "hsm_key_id": key_id,
            "certificate_pem": cert_pem
        }

    except Exception as e:
        logger.error(f"Erreur initialisation Root CA : {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/certificate", tags=["Certificat"])
def get_root_certificate():
    """Retourne le certificat Root CA au format PEM."""
    try:
        cert_pem = load_root_certificate()
        return {"certificate_pem": cert_pem}
    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="Root CA non initialisé. Appelez POST /init d'abord."
        )


@app.post("/sign", response_model=SignCSRResponse, tags=["Signature"])
def sign_csr(request: SignCSRRequest):
    """
    Signe un CSR d'Intermediate CA.
    Retourne le certificat signé PEM.
    """
    if not is_initialized():
        raise HTTPException(
            status_code=400,
            detail="Root CA non initialisé."
        )

    try:
        # Chargement de la clé locale
        local_key = load_local_key(LOCAL_KEY_PATH, KEY_PASSWORD)

        # Numéro de série suivant
        serial = next_serial()

        # Signature du CSR
        cert_pem = sign_intermediate_ca_csr(local_key, request.csr_pem, serial)

        # Extraction du sujet pour l'index
        from cryptography import x509 as cx509
        from cryptography.hazmat.backends import default_backend as db
        cert = cx509.load_pem_x509_certificate(cert_pem.encode(), db())
        subject_str = cert.subject.rfc4514_string()

        # Sauvegarde dans l'index
        save_issued_certificate(serial, subject_str, cert_pem)

        logger.info(f"Certificat signé — serial={serial}, subject={subject_str}")
        return SignCSRResponse(
            certificate_pem=cert_pem,
            serial=serial,
            subject=subject_str
        )

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Erreur signature CSR : {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/issued", tags=["Certificat"])
def list_issued():
    """Liste les certificats émis par le Root CA."""
    return {"issued": load_issued_certificates()}
