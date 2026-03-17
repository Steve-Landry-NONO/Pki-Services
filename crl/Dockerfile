# Dockerfile CRL
cat > ~/Bureau/pki-services/crl/Dockerfile << 'EOF'
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /app/data
ENV DATA_DIR=/app/data
ENV RA_URL=http://ra:8003
ENV CRL_URL=http://crl:8005
EXPOSE 8005
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8005"]
EOF
