# ra/request_store.py
"""
RequestStore : journal des demandes de certificats de la RA.

Chaque demande est enregistrée avec :
- un identifiant unique
- le CSR soumis
- le statut (pending, issued, revoked, rejected)
- le certificat émis (si succès)
- les timestamps
"""

import json
import uuid
import os
from pathlib import Path
from datetime import datetime

DATA_DIR = Path(os.getenv("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

REQUESTS_FILE = DATA_DIR / "requests.json"

# Statuts possibles d'une demande
STATUS_PENDING  = "pending"
STATUS_ISSUED   = "issued"
STATUS_REVOKED  = "revoked"
STATUS_REJECTED = "rejected"


def _load() -> dict:
    if not REQUESTS_FILE.exists():
        return {}
    with open(REQUESTS_FILE, "r") as f:
        return json.load(f)

def _save(data: dict):
    with open(REQUESTS_FILE, "w") as f:
        json.dump(data, f, indent=2)


def create_request(csr_pem: str, cert_type: str, requester: str) -> str:
    """
    Enregistre une nouvelle demande de certificat.
    Retourne le request_id (UUID).
    """
    requests = _load()
    request_id = str(uuid.uuid4())

    requests[request_id] = {
        "request_id":  request_id,
        "requester":   requester,
        "cert_type":   cert_type,
        "csr_pem":     csr_pem,
        "status":      STATUS_PENDING,
        "certificate_pem": None,
        "serial":      None,
        "subject":     None,
        "created_at":  datetime.utcnow().isoformat(),
        "updated_at":  datetime.utcnow().isoformat(),
        "error":       None
    }
    _save(requests)
    return request_id


def update_request_issued(
    request_id: str,
    certificate_pem: str,
    serial: int,
    subject: str
):
    """Marque une demande comme émise avec le certificat reçu."""
    requests = _load()
    if request_id not in requests:
        raise KeyError(f"Demande {request_id} introuvable")

    requests[request_id].update({
        "status":          STATUS_ISSUED,
        "certificate_pem": certificate_pem,
        "serial":          serial,
        "subject":         subject,
        "updated_at":      datetime.utcnow().isoformat()
    })
    _save(requests)


def update_request_rejected(request_id: str, error: str):
    """Marque une demande comme rejetée."""
    requests = _load()
    if request_id not in requests:
        raise KeyError(f"Demande {request_id} introuvable")

    requests[request_id].update({
        "status":     STATUS_REJECTED,
        "error":      error,
        "updated_at": datetime.utcnow().isoformat()
    })
    _save(requests)


def update_request_revoked(request_id: str):
    """Marque une demande comme révoquée."""
    requests = _load()
    if request_id not in requests:
        raise KeyError(f"Demande {request_id} introuvable")

    requests[request_id].update({
        "status":     STATUS_REVOKED,
        "updated_at": datetime.utcnow().isoformat()
    })
    _save(requests)


def get_request(request_id: str) -> dict:
    requests = _load()
    if request_id not in requests:
        raise KeyError(f"Demande {request_id} introuvable")
    return requests[request_id]


def list_requests() -> list:
    """Retourne toutes les demandes sans le CSR ni le cert (résumé)."""
    requests = _load()
    return [
        {
            "request_id": v["request_id"],
            "requester":  v["requester"],
            "cert_type":  v["cert_type"],
            "status":     v["status"],
            "serial":     v["serial"],
            "subject":    v["subject"],
            "created_at": v["created_at"]
        }
        for v in requests.values()
    ]


def get_issued_by_serial(serial: int) -> dict | None:
    """Retrouve une demande par numéro de série (pour révocation)."""
    requests = _load()
    for v in requests.values():
        if v.get("serial") == serial:
            return v
    return None
