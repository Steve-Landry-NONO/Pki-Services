# audit/main.py
"""
Service Audit — Journal centralisé des opérations PKI

Reçoit et stocke les événements de tous les services.
Permet la traçabilité complète des opérations sensibles.

Endpoints :
    POST /log          → enregistre un événement
    GET  /logs         → liste tous les événements
    GET  /logs/{service} → événements d'un service spécifique
    GET  /health       → santé du service
"""

import json
import os
import logging
import uuid
from pathlib import Path
from datetime import datetime

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AUDIT] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Audit — Journal centralisé PKI",
    description=(
        "Enregistre et expose tous les événements sensibles de la PKI. "
        "Assure la traçabilité et la non-répudiation des opérations."
    ),
    version="1.0.0"
)

DATA_DIR  = Path(os.getenv("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
LOGS_FILE = DATA_DIR / "audit.json"


# ── Stockage ───────────────────────────────────────────────

def load_logs() -> list:
    if not LOGS_FILE.exists():
        return []
    with open(LOGS_FILE, "r") as f:
        return json.load(f)

def append_log(entry: dict):
    logs = load_logs()
    logs.append(entry)
    with open(LOGS_FILE, "w") as f:
        json.dump(logs, f, indent=2)


# ── Modèles ────────────────────────────────────────────────

class AuditEvent(BaseModel):
    service:   str = Field(description="Service émetteur (hsm, root-ca, int-ca, ra...)")
    action:    str = Field(description="Action effectuée (key_generated, cert_issued...)")
    level:     str = Field(default="INFO", description="INFO, WARNING, ERROR")
    details:   dict = Field(default={}, description="Données contextuelles")
    actor:     str = Field(default="system", description="Identifiant de l'acteur")

class AuditResponse(BaseModel):
    event_id:   str
    timestamp:  str
    service:    str
    action:     str
    level:      str
    details:    dict
    actor:      str


# ── Endpoints ──────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health():
    logs = load_logs()
    return {
        "status":      "ok",
        "service":     "audit",
        "total_events": len(logs)
    }


@app.post("/log", response_model=AuditResponse, tags=["Audit"])
def log_event(event: AuditEvent):
    """Enregistre un événement d'audit."""
    entry = {
        "event_id":  str(uuid.uuid4()),
        "timestamp": datetime.utcnow().isoformat(),
        "service":   event.service,
        "action":    event.action,
        "level":     event.level,
        "details":   event.details,
        "actor":     event.actor
    }
    append_log(entry)
    logger.info(
        f"[{event.service}] {event.action} — actor={event.actor}"
    )
    return AuditResponse(**entry)


@app.get("/logs", tags=["Audit"])
def get_all_logs(limit: int = 100):
    """Retourne les derniers événements d'audit (défaut: 100)."""
    logs = load_logs()
    return {
        "total":  len(logs),
        "events": logs[-limit:]
    }


@app.get("/logs/{service}", tags=["Audit"])
def get_logs_by_service(service: str):
    """Retourne les événements d'un service spécifique."""
    logs = load_logs()
    filtered = [l for l in logs if l["service"] == service]
    return {
        "service": service,
        "total":   len(filtered),
        "events":  filtered
    }


@app.get("/stats", tags=["Audit"])
def get_stats():
    """Statistiques globales du journal d'audit."""
    logs = load_logs()
    stats = {}
    for log in logs:
        svc = log["service"]
        stats[svc] = stats.get(svc, 0) + 1
    return {
        "total_events":    len(logs),
        "events_by_service": stats
    }
