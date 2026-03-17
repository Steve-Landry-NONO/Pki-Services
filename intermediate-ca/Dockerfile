FROM python:3.11-slim
RUN apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /app/certs
ENV CERTS_DIR=/app/certs
ENV HSM_URL=http://hsm:8000
ENV ROOT_CA_URL=http://root-ca:8001
ENV INT_CA_KEY_PASSWORD=intca-secret-2024
EXPOSE 8002
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8002"]
