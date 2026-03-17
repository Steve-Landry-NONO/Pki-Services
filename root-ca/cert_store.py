# root-ca/cert_store.py
"""
CertStore : stockage des certificats émis par le Root CA.

Stocke :
- Le certificat du Root CA lui-même (root_ca.pem)
- Le key_id HSM associé (pour pouvoir signer plus tard)
- Les certificats intermédiaires signés
"""

import json
import os
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# Répertoire de stockage des certificats
CERTS_DIR = Path(os.getenv("CERTS_DIR", "./certs"))
CERTS_DIR.mkdir(parents=True, exist_ok=True)

# Fichier de configuration du Root CA (key_id HSM + état)
CONFIG_FILE = CERTS_DIR / "root_ca_config.json"

# Fichier du certificat Root CA
ROOT_CERT_FILE = CERTS_DIR / "root_ca.pem"

# Index des certificats signés
ISSUED_INDEX = CERTS_DIR / "issued.json"


def save_root_config(key_id: str, serial_number: int):
    """Sauvegarde la configuration du Root CA (key_id HSM + numéro de série courant)."""
    config = {
        "key_id": key_id,
        "serial_counter": serial_number
    }
    with open(CONFIG_FILE, "w") as f:
        json.dump(config, f, indent=2)


def load_root_config() -> dict:
    """Charge la configuration du Root CA."""
    if not CONFIG_FILE.exists():
        raise FileNotFoundError("Root CA non initialisé. Appelez POST /init d'abord.")
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)


def is_initialized() -> bool:
    """Vérifie si le Root CA a déjà été initialisé."""
    return CONFIG_FILE.exists() and ROOT_CERT_FILE.exists()


def save_root_certificate(cert_pem: str):
    """Sauvegarde le certificat Root CA en PEM."""
    with open(ROOT_CERT_FILE, "w") as f:
        f.write(cert_pem)


def load_root_certificate() -> str:
    """Charge le certificat Root CA en PEM."""
    if not ROOT_CERT_FILE.exists():
        raise FileNotFoundError("Certificat Root CA introuvable.")
    with open(ROOT_CERT_FILE, "r") as f:
        return f.read()


def save_issued_certificate(serial: int, subject: str, cert_pem: str):
    """Enregistre un certificat signé dans l'index."""
    # Chargement de l'index existant
    if ISSUED_INDEX.exists():
        with open(ISSUED_INDEX, "r") as f:
            issued = json.load(f)
    else:
        issued = {}

    issued[str(serial)] = {
        "serial": serial,
        "subject": subject,
        "pem": cert_pem
    }

    with open(ISSUED_INDEX, "w") as f:
        json.dump(issued, f, indent=2)


def load_issued_certificates() -> list:
    """Retourne la liste des certificats émis (sans le PEM complet)."""
    if not ISSUED_INDEX.exists():
        return []
    with open(ISSUED_INDEX, "r") as f:
        issued = json.load(f)
    return [
        {"serial": v["serial"], "subject": v["subject"]}
        for v in issued.values()
    ]


def next_serial() -> int:
    """Génère et incrémente le numéro de série."""
    config = load_root_config()
    new_serial = config["serial_counter"] + 1
    save_root_config(config["key_id"], new_serial)
    return new_serial
