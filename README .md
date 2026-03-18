# PKI orientée Services avec HSM simulé

Projet académique — Master Informatique UVSQ  
Encadrant : Yehia Taher

---

## Présentation

Infrastructure à Clés Publiques (PKI) complète, distribuée sous forme de microservices REST conteneurisés. Le système gère le cycle de vie complet des certificats X.509 : génération, émission, validation et révocation.

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                    CLIENT / RA                      │
└──────────────────────┬──────────────────────────────┘
                       │ CSR
              ┌────────▼────────┐
              │       RA        │  port 8003
              └────────┬────────┘
                       │
              ┌────────▼────────┐
              │ Intermediate CA │  port 8002
              └────────┬────────┘
                       │
              ┌────────▼────────┐
              │    Root CA      │  port 8001
              └────────┬────────┘
                       │
              ┌────────▼────────┐
              │   HSM Simulé    │  port 8000
              └─────────────────┘

Services transverses :
  OCSP  (port 8004) — vérification temps réel
  CRL   (port 8005) — liste de révocation
  Audit (port 8006) — journal centralisé
```

---

## Services

| Service | Port | Rôle |
|---|---|---|
| HSM Simulé | 8000 | Génération et stockage sécurisé des clés privées |
| Root CA | 8001 | Autorité racine — certificat auto-signé RSA-4096 |
| Intermediate CA | 8002 | Autorité intermédiaire — signe les certificats finaux |
| RA | 8003 | Point d'entrée — reçoit et valide les CSR clients |
| OCSP | 8004 | Vérification en temps réel (good/revoked/unknown) |
| CRL | 8005 | Publication de la liste de révocation |
| Audit | 8006 | Journal centralisé de toutes les opérations |

---

## Démarrage rapide

### Prérequis

- Docker Engine 20+
- Docker Compose v2+
- OpenSSL (pour les tests)

### Lancer la PKI

```bash
# 1. Cloner le dépôt
git clone <url-du-repo>
cd pki-services

# 2. Démarrer les 7 services
docker compose up --build

# 3. Dans un autre terminal — initialiser la PKI
./scripts/init_pki.sh

# 4. Lancer la démonstration complète
./scripts/demo.sh
```

### Vérifier que tout fonctionne

```bash
for port in 8000 8001 8002 8003 8004 8005 8006; do
    echo -n "Port $port: "
    curl -s http://localhost:$port/health | python3 -c \
      "import sys,json; print(json.load(sys.stdin)['service'])"
done
```

---

## Workflow complet

```
1. Client génère une clé RSA-2048 + CSR
2. Client soumet le CSR à la RA (POST /request)
3. RA valide le CSR (politique de nommage, algorithme)
4. RA transmet à l'Intermediate CA (POST /sign)
5. Intermediate CA signe le certificat
6. Client reçoit le certificat + la chaîne complète
7. Client vérifie via OCSP (POST /check)
8. En cas de compromission : révocation via CRL
```

### Exemple complet

```bash
# Générer un CSR
openssl genrsa -out client.key 2048
openssl req -new -key client.key \
  -subj "/C=FR/O=MonEntreprise/CN=mon-service" \
  -out client.csr

# Soumettre à la RA
CSR=$(python3 -c "import json; print(json.dumps(open('client.csr').read()))")
curl -X POST http://localhost:8003/request \
  -H "Content-Type: application/json" \
  -d "{\"csr_pem\": $CSR, \"cert_type\": \"server\", \"requester\": \"user@example.fr\"}"

# Vérifier via OCSP
curl -X POST http://localhost:8004/check \
  -H "Content-Type: application/json" \
  -d '{"serial": 2}'

# Révoquer
curl -X POST http://localhost:8005/revoke \
  -H "Content-Type: application/json" \
  -d '{"serial": 2, "reason": "keyCompromise"}'
```

---

## Documentation API

Chaque service expose une interface Swagger UI :

| Service | Documentation |
|---|---|
| HSM | http://localhost:8000/docs |
| Root CA | http://localhost:8001/docs |
| Intermediate CA | http://localhost:8002/docs |
| RA | http://localhost:8003/docs |
| OCSP | http://localhost:8004/docs |
| CRL | http://localhost:8005/docs |
| Audit | http://localhost:8006/docs |

---

## Stack technique

| Technologie | Usage |
|---|---|
| Python 3.11 + FastAPI | Framework REST + documentation OpenAPI auto |
| cryptography (Python) | X.509, RSA, signatures numériques |
| Docker + Docker Compose | Conteneurisation et orchestration |
| OpenSSL | Validation des certificats |

---

## Structure du projet

```
pki-services/
├── hsm/                  # HSM simulé
├── root-ca/              # Autorité racine
├── intermediate-ca/      # Autorité intermédiaire
├── ra/                   # Registration Authority
├── ocsp/                 # Service OCSP
├── crl/                  # Service CRL
├── audit/                # Service d'audit
├── scripts/
│   ├── init_pki.sh       # Initialisation de la PKI
│   └── demo.sh           # Script de démonstration
├── docs/                 # Rapport et diagrammes
└── docker-compose.yml    # Orchestration
```

---

## Sécurité

- Les clés privées sont stockées **chiffrées** (AES-256 + PBKDF2)
- Le HSM ne retourne **jamais** une clé privée via son API
- Toutes les opérations sensibles sont **tracées** dans le service Audit
- Politique de nommage appliquée par la RA (validation des CSR)

---

## Auteur

Projet réalisé dans le cadre du Master Informatique — UVSQ 2025/2026
