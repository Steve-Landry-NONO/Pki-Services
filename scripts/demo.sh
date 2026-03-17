#!/bin/bash
BLUE="[0;34m"
GREEN="[0;32m"
NC="[0m"
step() { echo -e "
${BLUE}=== $1 ===${NC}"; sleep 1; }
log()  { echo -e "${GREEN}>${NC} $1"; }

step "1. Sante des services"
for port in 8000 8001 8002 8003 8004 8005 8006; do
    name=$(curl -sf "http://localhost:$port/health" | python3 -c "import sys,json; print(json.load(sys.stdin)["service"])" 2>/dev/null || echo "indisponible")
    echo "  Port $port -> $name"
done

step "2. Generation CSR client"
openssl genrsa -out /tmp/demo.key 2048 2>/dev/null
openssl req -new -key /tmp/demo.key -subj "/C=FR/O=DemoEntreprise/CN=demo-service" -out /tmp/demo.csr 2>/dev/null
log "Cle RSA-2048 + CSR generes"

step "3. Soumission a la RA"
RESPONSE=$(curl -sf -X POST http://localhost:8003/request   -H "Content-Type: application/json"   -d "{"csr_pem": $(python3 -c "import json; print(json.dumps(open('/tmp/demo.csr').read()))"), "cert_type": "server", "requester": "demo@uvsq.fr"}")
SERIAL=$(echo $RESPONSE | python3 -c "import sys,json; print(json.load(sys.stdin)["serial"])")
SUBJECT=$(echo $RESPONSE | python3 -c "import sys,json; print(json.load(sys.stdin)["subject"])")
log "Certificat emis ! Serial=$SERIAL Subject=$SUBJECT"

step "4. OCSP -> GOOD"
curl -sf -X POST http://localhost:8004/check   -H "Content-Type: application/json"   -d "{"serial": $SERIAL}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f"  Status: {d[\"status\"]}")";

step "5. Revocation"
curl -sf -X POST http://localhost:8005/revoke   -H "Content-Type: application/json"   -d "{"serial": $SERIAL, "reason": "keyCompromise"}" | python3 -c "import sys,json; print("  "+json.load(sys.stdin)["message"])"

step "6. OCSP -> REVOKED"
curl -sf -X POST http://localhost:8004/check   -H "Content-Type: application/json"   -d "{"serial": $SERIAL}" | python3 -c "import sys,json; d=json.load(sys.stdin); print(f"  Status: {d[\"status\"]} Reason: {d[\"reason\"]}")"

step "7. Audit"
curl -sf http://localhost:8006/stats | python3 -c "import sys,json; d=json.load(sys.stdin); print(f"  Total evenements: {d[\"total_events\"]}")"

echo ""
