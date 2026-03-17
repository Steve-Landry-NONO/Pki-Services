# hsm/Dockerfile

# Image Python légère
FROM python:3.11-slim

# Répertoire de travail dans le conteneur
WORKDIR /app

# Copie et installation des dépendances
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copie du code source
COPY . .

# Création du répertoire de stockage des clés
RUN mkdir -p /app/keys

# Variables d'environnement par défaut
ENV HSM_MASTER_PASSWORD=changeme-in-production
ENV KEYS_DIR=/app/keys

# Exposition du port
EXPOSE 8000

# Démarrage du service
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
