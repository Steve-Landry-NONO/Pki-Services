FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN mkdir -p /app/certs
ENV CERTS_DIR=/app/certs
ENV HSM_URL=http://hsm:8000
ENV ROOT_CA_KEY_PASSWORD=rootca-secret
EXPOSE 8001
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001"]
