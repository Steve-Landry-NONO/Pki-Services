# intermediate-ca/main.py
"""
Service Intermediate CA — Autorité de Certification Intermédiaire

Workflow d'initialisation :
1. Génère une clé RSA-2048
2. Crée un CSR
3. Soumet le CSR au Root CA → reçoit un certificat signé
4. Stocke le certificat + récupère le cert Root CA (chaîne)

Après initialisation :
- Signe des certificats finaux (serveurs, clients)
- Publie sa chaîne de certificats
"""

import os
import logging
from pathlib import Path
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from cert_store import (
    is_initialized, save_config, load_config,
    save_int_certificate, load_int_certificate,
    save_root_certificate, load_root_certificate,
    save_issued, load_issued, get_issued_pem, next_serial
)
from ca_engine import (
    generate_key_via_hsm, create_csr,
    request_certificate_from_root_ca, fetch_root_certificate,
    sign_end_entity_certificate,
    save_local_key, load_local_key
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [INT-CA] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Intermediate CA — Autorité de Certification Intermédiaire",
    description=(
        "Autorité intermédiaire de la PKI. "
        "Son certificat est signé par le Root CA. "
        "Elle signe les certificats finaux (serveurs, clients)."
    ),
    version="1.0.0"
)

CERTS_DIR     = Path(os.getenv("CERTS_DIR", "./certs"))
LOCAL_KEY_PATH = str(CERTS_DIR / "int_ca_local.key")
KEY_PASSWORD  = os.getenv("INT_CA_KEY_PASSWORD", "intca-secret").encode()


# ── Modèles ────────────────────────────────────────────────

class SignCertRequest(BaseModel):
    csr_pem: str
    cert_type: str = "server"   # "server" ou "client"

class SignCertResponse(BaseModel):
    certificate_pem: str
    chain_pem: str              # cert + cert Root CA = chaîne complète
    serial: int
    subject: str


# ── Endpoints ──────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    return {
        "status": "ok",
        "service": "intermediate-ca",
        "initialized": is_initialized()
    }


@app.post("/init", tags=["Initialisation"])
def initialize():
    """
    Initialise l'Intermediate CA :
    1. Génère une clé RSA-2048 (HSM + locale)
    2. Crée un CSR
    3. Soumet au Root CA → reçoit le certificat signé
    4. Stocke tout
    """
    if is_initialized():
        raise HTTPException(status_code=409, detail="Déjà initialisé.")

    logger.info("Initialisation de l'Intermediate CA...")

    try:
        # 1. Clé
        CERTS_DIR.mkdir(parents=True, exist_ok=True)
        key_id, local_key = generate_key_via_hsm()
        logger.info(f"Clé générée — HSM key_id: {key_id}")

        # 2. Sauvegarde clé locale
        save_local_key(local_key, LOCAL_KEY_PATH, KEY_PASSWORD)

        # 3. CSR
        csr_pem = create_csr(local_key)
        logger.info("CSR créé")

        # 4. Soumission au Root CA
        logger.info("Soumission du CSR au Root CA...")
        int_cert_pem = request_certificate_from_root_ca(csr_pem)
        logger.info("Certificat reçu du Root CA ✅")

        # 5. Récupération du cert Root CA (pour la chaîne)
        root_cert_pem = fetch_root_certificate()

        # 6. Sauvegarde
        save_config(key_id, serial=1)
        save_int_certificate(int_cert_pem)
        save_root_certificate(root_cert_pem)

        logger.info("Intermediate CA initialisé avec succès")
        return {
            "message": "Intermediate CA initialisé avec succès",
            "hsm_key_id": key_id,
            "certificate_pem": int_cert_pem
        }

    except Exception as e:
        logger.error(f"Erreur initialisation : {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/certificate", tags=["Certificat"])
def get_certificate():
    """Retourne le certificat de l'Intermediate CA."""
    try:
        return {"certificate_pem": load_int_certificate()}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Non initialisé.")


@app.get("/chain", tags=["Certificat"])
def get_chain():
    """
    Retourne la chaîne de certificats complète :
    Intermediate CA cert + Root CA cert (format PEM concaténé).
    Utilisé par les clients pour valider la chaîne de confiance.
    """
    try:
        int_pem  = load_int_certificate()
        root_pem = load_root_certificate()
        return {
            "chain_pem": int_pem + root_pem,
            "intermediate_pem": int_pem,
            "root_pem": root_pem
        }
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Non initialisé.")


@app.post("/sign", response_model=SignCertResponse, tags=["Signature"])
def sign_certificate(request: SignCertRequest):
    """
    Signe un CSR et retourne le certificat final.

    cert_type : "server" (défaut) ou "client"
    Retourne le certificat + la chaîne complète.
    """
    if not is_initialized():
        raise HTTPException(status_code=400, detail="Non initialisé.")

    if request.cert_type not in ("server", "client"):
        raise HTTPException(
            status_code=400,
            detail="cert_type doit être 'server' ou 'client'"
        )

    try:
        local_key = load_local_key(LOCAL_KEY_PATH, KEY_PASSWORD)
        serial    = next_serial()

        cert_pem = sign_end_entity_certificate(
            local_key, request.csr_pem, serial, request.cert_type
        )

        # Chaîne = cert final + cert Intermediate CA + cert Root CA
        int_pem  = load_int_certificate()
        root_pem = load_root_certificate()
        chain_pem = cert_pem + int_pem + root_pem

        # Extraction du sujet
        from cryptography import x509 as cx509
        from cryptography.hazmat.backends import default_backend as db
        cert = cx509.load_pem_x509_certificate(cert_pem.encode(), db())
        subject_str = cert.subject.rfc4514_string()

        save_issued(serial, subject_str, cert_pem)
        logger.info(f"Certificat signé — serial={serial}, subject={subject_str}")

        return SignCertResponse(
            certificate_pem=cert_pem,
            chain_pem=chain_pem,
            serial=serial,
            subject=subject_str
        )

    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Erreur signature : {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/issued", tags=["Certificat"])
def list_issued():
    """Liste les certificats émis par l'Intermediate CA."""
    return {"issued": load_issued()}


@app.get("/issued/{serial}", tags=["Certificat"])
def get_issued_certificate(serial: int):
    """Retourne un certificat émis par son numéro de série."""
    try:
        return {"certificate_pem": get_issued_pem(serial)}
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))
