# minioutscan/Dockerfile
FROM python:3.12-slim

# System dependencies (nmap required for python-nmap, curl for grype installer)
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    libpq-dev \
    gcc \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install grype for CPE→CVE matching (pinned version for reproducibility)
ARG GRYPE_VERSION=0.79.4
RUN curl -sSfL "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" \
    | tar -xzC /usr/local/bin grype \
    && grype version

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .

# Set PYTHONPATH so all imports resolve from /app
ENV PYTHONPATH=/app

# Default command: run FastAPI with uvicorn
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
