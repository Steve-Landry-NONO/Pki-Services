# ra/main.py
"""
Service RA — Registration Authority (Autorité d'Enregistrement)

Point d'entrée unique pour les demandes de certificats.

Workflow :
1. Client soumet un CSR + ses informations
2. RA valide le CSR (politique de nommage, algorithme, signature)
3. RA transmet à l'Intermediate CA
4. RA retourne le certificat + la chaîne de confiance
5. Toutes les opérations sont tracées dans le journal
"""

import logging
import os
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from request_store import (
    create_request, update_request_issued,
    update_request_rejected, update_request_revoked,
    get_request, list_requests, get_issued_by_serial
)
from ra_engine import (
    validate_csr, submit_csr_to_int_ca,
    get_ca_chain, check_int_ca_status
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [RA] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="RA — Registration Authority",
    description=(
        "Point d'entrée de la PKI pour les demandes de certificats. "
        "Valide les CSR, orchestre la signature par l'Intermediate CA, "
        "et maintient le journal de toutes les demandes."
    ),
    version="1.0.0"
)


# ── Modèles Pydantic ───────────────────────────────────────

class CertificateRequest(BaseModel):
    csr_pem: str = Field(
        description="CSR au format PEM"
    )
    cert_type: str = Field(
        default="server",
        description="Type de certificat : 'server' ou 'client'"
    )
    requester: str = Field(
        default="anonymous",
        description="Identifiant du demandeur (email, nom de service...)"
    )

class CertificateResponse(BaseModel):
    request_id:      str
    certificate_pem: str
    chain_pem:       str
    serial:          int
    subject:         str
    message:         str

class RevokeRequest(BaseModel):
    serial: int = Field(description="Numéro de série du certificat à révoquer")
    reason: str = Field(default="unspecified", description="Motif de révocation")


# ── Endpoints ──────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    """Vérifie la santé de la RA et de l'Intermediate CA."""
    int_ca_ok = check_int_ca_status()
    return {
        "status":        "ok",
        "service":       "ra",
        "int_ca_ready":  int_ca_ok
    }


@app.post("/request", response_model=CertificateResponse, tags=["Certificats"])
def request_certificate(req: CertificateRequest):
    """
    Soumet une demande de certificat.

    Étapes internes :
    1. Validation du CSR (format, politique, cryptographie)
    2. Enregistrement de la demande (statut: pending)
    3. Soumission à l'Intermediate CA
    4. Mise à jour du statut (issued ou rejected)
    5. Retour du certificat + chaîne
    """
    logger.info(
        f"Nouvelle demande de certificat — "
        f"requester={req.requester}, type={req.cert_type}"
    )

    # 1. Validation du CSR
    try:
        validation = validate_csr(req.csr_pem)
        logger.info(
            f"CSR validé — CN={validation['cn']}, "
            f"key_size={validation['key_size']}"
        )
    except ValueError as e:
        logger.warning(f"CSR rejeté : {e}")
        raise HTTPException(status_code=422, detail=str(e))

    # 2. Enregistrement de la demande
    request_id = create_request(
        csr_pem=req.csr_pem,
        cert_type=req.cert_type,
        requester=req.requester
    )
    logger.info(f"Demande enregistrée — request_id={request_id}")

    # 3. Soumission à l'Intermediate CA
    try:
        result = submit_csr_to_int_ca(req.csr_pem, req.cert_type)
    except Exception as e:
        # En cas d'échec, on marque la demande comme rejetée
        error_msg = str(e)
        update_request_rejected(request_id, error_msg)
        logger.error(f"Échec soumission à l'Int CA : {error_msg}")
        raise HTTPException(
            status_code=502,
            detail=f"Erreur de l'Intermediate CA : {error_msg}"
        )

    # 4. Mise à jour du statut
    update_request_issued(
        request_id=request_id,
        certificate_pem=result["certificate_pem"],
        serial=result["serial"],
        subject=result["subject"]
    )
    logger.info(
        f"Certificat émis — serial={result['serial']}, "
        f"subject={result['subject']}"
    )

    # 5. Retour au client
    return CertificateResponse(
        request_id=request_id,
        certificate_pem=result["certificate_pem"],
        chain_pem=result["chain_pem"],
        serial=result["serial"],
        subject=result["subject"],
        message="Certificat émis avec succès"
    )


@app.get("/requests", tags=["Journal"])
def list_all_requests():
    """Liste toutes les demandes de certificats (journal de la RA)."""
    return {"requests": list_requests()}


@app.get("/requests/{request_id}", tags=["Journal"])
def get_one_request(request_id: str):
    """Retourne le détail d'une demande par son ID."""
    try:
        return get_request(request_id)
    except KeyError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/revoke", tags=["Révocation"])
def revoke_certificate(req: RevokeRequest):
    """
    Demande la révocation d'un certificat par numéro de série.

    Note : dans ce MVP, la révocation est enregistrée dans le journal
    de la RA. Le service CRL (à venir) utilisera ces données pour
    publier la liste de révocation.
    """
    logger.info(
        f"Demande de révocation — serial={req.serial}, "
        f"reason={req.reason}"
    )

    # Retrouver la demande correspondante
    request = get_issued_by_serial(req.serial)
    if not request:
        raise HTTPException(
            status_code=404,
            detail=f"Aucun certificat avec le serial {req.serial}"
        )

    if request["status"] == "revoked":
        raise HTTPException(
            status_code=409,
            detail="Ce certificat est déjà révoqué"
        )

    # Marquer comme révoqué
    update_request_revoked(request["request_id"])
    logger.warning(
        f"Certificat révoqué — serial={req.serial}, "
        f"subject={request['subject']}"
    )

    return {
        "message":  f"Certificat serial={req.serial} révoqué",
        "serial":   req.serial,
        "subject":  request["subject"],
        "reason":   req.reason
    }


@app.get("/chain", tags=["Certificats"])
def get_chain():
    """Retourne la chaîne de confiance complète (utile pour les clients)."""
    try:
        chain = get_ca_chain()
        return {"chain_pem": chain}
    except Exception as e:
        raise HTTPException(status_code=502, detail=str(e))
