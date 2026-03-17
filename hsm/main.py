# hsm/main.py
"""
Service HSM Simulé — API REST

Ce service expose les opérations cryptographiques du HSM simulé.
Il ne retourne JAMAIS de clé privée via ses endpoints.

Endpoints disponibles :
    POST   /keys/generate         → génère une paire de clés
    GET    /keys                  → liste les clés (ID + métadonnées)
    GET    /keys/{key_id}/public  → retourne la clé publique PEM
    POST   /keys/{key_id}/sign    → signe des données
    DELETE /keys/{key_id}         → supprime une clé
    GET    /health                → vérification de santé du service
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import base64
import logging

from hsm_engine import generate_rsa_key_pair, sign_data, verify_signature
from key_store import get_public_key_pem, list_keys, delete_key

# Configuration du logger
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [HSM] %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

# Initialisation de l'application FastAPI
app = FastAPI(
    title="HSM Simulé — Service de gestion de clés",
    description=(
        "Simule un Hardware Security Module (HSM). "
        "Les clés privées sont stockées chiffrées et ne sont jamais exposées. "
        "Ce service est le seul à effectuer les opérations de signature."
    ),
    version="1.0.0",
    docs_url="/docs",       # Interface Swagger UI
    redoc_url="/redoc"      # Interface ReDoc
)


# ─────────────────────────────────────────────
# Modèles Pydantic (schémas de requête/réponse)
# ─────────────────────────────────────────────

class GenerateKeyRequest(BaseModel):
    key_size: int = Field(
        default=2048,
        description="Taille de la clé RSA en bits (2048, 3072 ou 4096)"
    )

class GenerateKeyResponse(BaseModel):
    key_id: str
    message: str

class PublicKeyResponse(BaseModel):
    key_id: str
    public_key_pem: str

class SignRequest(BaseModel):
    data_b64: str = Field(
        description="Données à signer, encodées en base64"
    )

class SignResponse(BaseModel):
    key_id: str
    signature_b64: str
    algorithm: str = "RSA-PSS-SHA256"

class VerifyRequest(BaseModel):
    data_b64: str
    signature_b64: str

class KeyInfo(BaseModel):
    key_id: str
    algorithm: str
    key_size: int


# ─────────────────────────────────────────────
# Endpoints
# ─────────────────────────────────────────────

@app.get("/health", tags=["Système"])
def health_check():
    """Vérifie que le service HSM est opérationnel."""
    return {"status": "ok", "service": "hsm"}


@app.post("/keys/generate", response_model=GenerateKeyResponse, tags=["Clés"])
def generate_key(request: GenerateKeyRequest):
    """
    Génère une nouvelle paire de clés RSA.
    La clé privée est stockée chiffrée. Seul le key_id est retourné.
    """
    logger.info(f"Génération d'une clé RSA-{request.key_size}")
    try:
        key_id = generate_rsa_key_pair(key_size=request.key_size)
        logger.info(f"Clé générée avec succès : {key_id}")
        return GenerateKeyResponse(
            key_id=key_id,
            message=f"Clé RSA-{request.key_size} générée et stockée avec succès."
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        logger.error(f"Erreur génération clé : {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du HSM")


@app.get("/keys", response_model=list[KeyInfo], tags=["Clés"])
def list_all_keys():
    """
    Liste toutes les clés disponibles.
    Retourne uniquement les métadonnées (key_id, algorithme, taille).
    Les clés privées ne sont jamais retournées.
    """
    return list_keys()


@app.get("/keys/{key_id}/public", response_model=PublicKeyResponse, tags=["Clés"])
def get_public_key(key_id: str):
    """
    Retourne la clé publique PEM pour un key_id donné.
    C'est la seule information de clé exposée via l'API.
    """
    try:
        public_pem = get_public_key_pem(key_id)
        return PublicKeyResponse(key_id=key_id, public_key_pem=public_pem)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Clé '{key_id}' introuvable")
    except Exception as e:
        logger.error(f"Erreur lecture clé publique {key_id} : {e}")
        raise HTTPException(status_code=500, detail="Erreur interne du HSM")


@app.post("/keys/{key_id}/sign", response_model=SignResponse, tags=["Signature"])
def sign(key_id: str, request: SignRequest):
    """
    Signe des données avec la clé privée identifiée par key_id.

    Les données doivent être encodées en base64.
    Retourne la signature en base64.
    
    ⚠️ La clé privée n'est JAMAIS retournée.
    """
    logger.info(f"Demande de signature avec la clé : {key_id}")
    try:
        # Décodage des données depuis base64
        data_bytes = base64.b64decode(request.data_b64)

        signature_b64 = sign_data(key_id=key_id, data=data_bytes)
        logger.info(f"Signature effectuée avec succès pour la clé : {key_id}")
        return SignResponse(key_id=key_id, signature_b64=signature_b64)

    except KeyError:
        raise HTTPException(status_code=404, detail=f"Clé '{key_id}' introuvable")
    except Exception as e:
        logger.error(f"Erreur signature avec clé {key_id} : {e}")
        raise HTTPException(status_code=500, detail="Erreur de signature")


@app.post("/keys/{key_id}/verify", tags=["Signature"])
def verify(key_id: str, request: VerifyRequest):
    """
    Vérifie une signature avec la clé publique.
    Utile pour les tests et la validation interne.
    """
    try:
        data_bytes = base64.b64decode(request.data_b64)
        valid = verify_signature(key_id, data_bytes, request.signature_b64)
        return {"key_id": key_id, "valid": valid}
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Clé '{key_id}' introuvable")


@app.delete("/keys/{key_id}", tags=["Clés"])
def remove_key(key_id: str):
    """Supprime définitivement une clé du HSM."""
    try:
        delete_key(key_id)
        logger.warning(f"Clé supprimée : {key_id}")
        return {"message": f"Clé '{key_id}' supprimée."}
    except KeyError:
        raise HTTPException(status_code=404, detail=f"Clé '{key_id}' introuvable")
