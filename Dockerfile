# ─────────────────────────────────────────────────────────────
#  OSINT-TIP — Dockerfile
#  Builds a single image that serves both the FastAPI backend
#  (port 8000) and the Flask dashboard (port 5000).
#  MongoDB runs as a separate container via docker-compose.
# ─────────────────────────────────────────────────────────────

FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies first (layer caching)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the entire project
COPY . .

# Expose both ports
EXPOSE 8000 5000

# Start both services using a simple shell script
CMD ["sh", "-c", "\
    uvicorn api.main:app --host 0.0.0.0 --port 8000 & \
    python dashboard/app.py \
"]
