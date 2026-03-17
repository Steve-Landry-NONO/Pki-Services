# ocsp/main.py
"""
Service OCSP — Online Certificate Status Protocol

Répond en temps réel au statut d'un certificat.

Statuts possibles :
    good    → certificat valide
    revoked → certificat révoqué
    unknown → certificat inconnu de la PKI

Endpoints :
    POST /check        → vérifie le statut d'un certificat (par serial)
    GET  /status/{serial} → vérifie par numéro de série (simplifié)
    GET  /health       → santé du service
"""

import os
import logging
import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [OCSP] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="OCSP — Online Certificate Status Protocol",
    description=(
        "Vérifie en temps réel le statut d'un certificat PKI. "
        "Répond : good, revoked, ou unknown."
    ),
    version="1.0.0"
)

# ── Configuration ──────────────────────────────────────────
RA_URL  = os.getenv("RA_URL",  "http://localhost:8003")
CRL_URL = os.getenv("CRL_URL", "http://localhost:8005")
INT_CA_URL = os.getenv("INT_CA_URL", "http://localhost:8002")

# ── Statuts OCSP (conformes RFC 6960) ─────────────────────
STATUS_GOOD    = "good"
STATUS_REVOKED = "revoked"
STATUS_UNKNOWN = "unknown"


# ── Modèles ────────────────────────────────────────────────

class OCSPCheckRequest(BaseModel):
    serial: int

class OCSPCheckResponse(BaseModel):
    serial:  int
    status:  str
    reason:  str | None = None
    message: str


# ── Logique de vérification ────────────────────────────────

def check_serial_status(serial: int) -> dict:
    """
    Vérifie le statut d'un certificat en interrogeant :
    1. La CRL (liste de révocation) → révoqué ?
    2. L'Intermediate CA (liste des émis) → connu ?

    Retourne un dict avec status, reason, message.
    """

    # 1. Vérifier dans la CRL
    try:
        crl_response = httpx.get(
            f"{CRL_URL}/crl/json",
            timeout=5.0
        )
        crl_data = crl_response.json()
        revoked_serials = {
            e["serial"]: e for e in crl_data.get("revoked", [])
        }

        if serial in revoked_serials:
            entry = revoked_serials[serial]
            logger.info(f"OCSP: serial={serial} → REVOKED")
            return {
                "status":  STATUS_REVOKED,
                "reason":  entry.get("reason", "unspecified"),
                "message": f"Certificat révoqué le {entry['revoked_at']}"
            }
    except Exception as e:
        logger.warning(f"Impossible de contacter la CRL : {e}")

    # 2. Vérifier que le certificat a bien été émis par l'Int CA
    try:
        int_ca_response = httpx.get(
            f"{INT_CA_URL}/issued/{serial}",
            timeout=5.0
        )
        if int_ca_response.status_code == 200:
            logger.info(f"OCSP: serial={serial} → GOOD")
            return {
                "status":  STATUS_GOOD,
                "reason":  None,
                "message": "Certificat valide"
            }
        elif int_ca_response.status_code == 404:
            logger.info(f"OCSP: serial={serial} → UNKNOWN")
            return {
                "status":  STATUS_UNKNOWN,
                "reason":  None,
                "message": "Certificat inconnu de cette PKI"
            }
    except Exception as e:
        logger.warning(f"Impossible de contacter l'Int CA : {e}")

    return {
        "status":  STATUS_UNKNOWN,
        "reason":  None,
        "message": "Impossible de déterminer le statut"
    }


# ── Endpoints ──────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    return {"status": "ok", "service": "ocsp"}


@app.post("/check", response_model=OCSPCheckResponse, tags=["OCSP"])
def check_certificate(req: OCSPCheckRequest):
    """
    Vérifie le statut d'un certificat par numéro de série.
    Retourne : good, revoked, ou unknown.
    """
    logger.info(f"Vérification OCSP — serial={req.serial}")
    result = check_serial_status(req.serial)
    return OCSPCheckResponse(
        serial=req.serial,
        **result
    )


@app.get("/status/{serial}", tags=["OCSP"])
def check_by_serial(serial: int):
    """Vérification simplifiée par URL (GET)."""
    logger.info(f"Vérification OCSP GET — serial={serial}")
    result = check_serial_status(serial)
    return {"serial": serial, **result}
