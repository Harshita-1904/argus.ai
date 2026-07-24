# ── Stage 1: Download Ghidra ──────────────────────────────────────────
FROM python:3.11-slim AS ghidra-downloader

ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1_build/ghidra_12.1_PUBLIC_20260513.zip

RUN apt-get update && apt-get install -y --no-install-recommends curl unzip && \
    curl -L -o /tmp/ghidra.zip "${GHIDRA_URL}" && \
    unzip -q /tmp/ghidra.zip -d /opt && \
    mv /opt/ghidra_*_PUBLIC /opt/ghidra && \
    rm /tmp/ghidra.zip

# ── Stage 2: Runtime ──────────────────────────────────────────────────
FROM python:3.11-slim

# System dependencies + JDK 21 (required by Ghidra 12.1)
RUN apt-get update && apt-get install -y --no-install-recommends \
        libmagic1 \
        upx-ucl \
        curl \
        gnupg \
        ca-certificates \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://packages.adoptium.net/artifactory/api/gpg/key/public \
       | gpg --dearmor -o /etc/apt/keyrings/adoptium.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/adoptium.gpg] https://packages.adoptium.net/artifactory/deb $(awk -F= '/VERSION_CODENAME/{print$2}' /etc/os-release) main" \
       > /etc/apt/sources.list.d/adoptium.list \
    && apt-get update && apt-get install -y --no-install-recommends temurin-21-jdk \
    && rm -rf /var/lib/apt/lists/*

# Copy Ghidra from builder stage
COPY --from=ghidra-downloader /opt/ghidra /opt/ghidra

WORKDIR /app

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

ENV GHIDRA_INSTALL_DIR=/opt/ghidra
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1
ENV JAVA_HOME=/usr/lib/jvm/temurin-21-amd64

RUN mkdir -p /app/output /app/temp_ghidra_project /app/data

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -sf http://localhost:5000/health || exit 1

CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "8", "--timeout", "300", "--access-logfile", "-", "--error-logfile", "-", "web:app"]
