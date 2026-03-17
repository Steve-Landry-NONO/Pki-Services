# Dockerfile OCSP
cat > ~/Bureau/pki-services/ocsp/Dockerfile << 'EOF'
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
ENV RA_URL=http://ra:8003
ENV CRL_URL=http://crl:8005
ENV INT_CA_URL=http://intermediate-ca:8002
EXPOSE 8004
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8004"]
EOF
