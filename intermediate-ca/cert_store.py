# intermediate-ca/cert_store.py
"""
CertStore : stockage des certificats de l'Intermediate CA.

Stocke :
- Le certificat de l'Intermediate CA (signé par le Root CA)
- La clé locale chiffrée
- L'index des certificats finaux émis
"""

import json
import os
from pathlib import Path

CERTS_DIR = Path(os.getenv("CERTS_DIR", "./certs"))
CERTS_DIR.mkdir(parents=True, exist_ok=True)

CONFIG_FILE    = CERTS_DIR / "int_ca_config.json"
INT_CERT_FILE  = CERTS_DIR / "int_ca.pem"
ROOT_CERT_FILE = CERTS_DIR / "root_ca.pem"   # copie du cert Root CA (chaîne)
ISSUED_INDEX   = CERTS_DIR / "issued.json"


# ── Configuration ──────────────────────────────────────────

def save_config(key_id: str, serial: int):
    with open(CONFIG_FILE, "w") as f:
        json.dump({"key_id": key_id, "serial_counter": serial}, f, indent=2)

def load_config() -> dict:
    if not CONFIG_FILE.exists():
        raise FileNotFoundError("Intermediate CA non initialisé.")
    with open(CONFIG_FILE, "r") as f:
        return json.load(f)

def is_initialized() -> bool:
    return CONFIG_FILE.exists() and INT_CERT_FILE.exists()


# ── Certificats ────────────────────────────────────────────

def save_int_certificate(cert_pem: str):
    with open(INT_CERT_FILE, "w") as f:
        f.write(cert_pem)

def load_int_certificate() -> str:
    if not INT_CERT_FILE.exists():
        raise FileNotFoundError("Certificat Intermediate CA introuvable.")
    with open(INT_CERT_FILE, "r") as f:
        return f.read()

def save_root_certificate(cert_pem: str):
    """Sauvegarde la copie du certificat Root CA (pour construire la chaîne)."""
    with open(ROOT_CERT_FILE, "w") as f:
        f.write(cert_pem)

def load_root_certificate() -> str:
    with open(ROOT_CERT_FILE, "r") as f:
        return f.read()


# ── Certificats émis ───────────────────────────────────────

def save_issued(serial: int, subject: str, cert_pem: str):
    issued = {}
    if ISSUED_INDEX.exists():
        with open(ISSUED_INDEX, "r") as f:
            issued = json.load(f)
    issued[str(serial)] = {
        "serial": serial,
        "subject": subject,
        "pem": cert_pem
    }
    with open(ISSUED_INDEX, "w") as f:
        json.dump(issued, f, indent=2)

def load_issued() -> list:
    if not ISSUED_INDEX.exists():
        return []
    with open(ISSUED_INDEX, "r") as f:
        issued = json.load(f)
    return [{"serial": v["serial"], "subject": v["subject"]} for v in issued.values()]

def get_issued_pem(serial: int) -> str:
    if not ISSUED_INDEX.exists():
        raise KeyError(f"Certificat {serial} introuvable.")
    with open(ISSUED_INDEX, "r") as f:
        issued = json.load(f)
    if str(serial) not in issued:
        raise KeyError(f"Certificat {serial} introuvable.")
    return issued[str(serial)]["pem"]

def next_serial() -> int:
    config = load_config()
    new_serial = config["serial_counter"] + 1
    save_config(config["key_id"], new_serial)
    return new_serial
