# Dockerfile for RNIDS (Real-Time Network Intrusion Detection System)
FROM python:3.11-slim

# Install system utilities and build tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpcap-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy requirements and install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source code
COPY . .

# Expose FastAPI backend port
EXPOSE 8000

# Environment variables
ENV PYTHONUNBUFFERED=1 \
    SIMULATION_MODE=True

# Entry point: train models only if artifacts are missing, then run FastAPI backend
CMD ["sh", "-c", "if [ ! -f models/random_forest.pkl ]; then python training/train_models.py; fi && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
