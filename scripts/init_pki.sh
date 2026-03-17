#!/bin/bash
echo "=== Test des services ==="
curl -s http://localhost:8001/health
echo ""
echo "=== Init Root CA ==="
curl -s -X POST http://localhost:8001/init -H "Content-Type: application/json"
echo ""
echo "=== Init Intermediate CA ==="
curl -s -X POST http://localhost:8002/init -H "Content-Type: application/json"
echo ""
echo "=== Certificat Root CA ==="
curl -s http://localhost:8001/certificate
echo ""
