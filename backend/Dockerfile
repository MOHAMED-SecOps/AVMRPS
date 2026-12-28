FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    curl \
    libpq-dev \
    nmap \
    unzip \
    && curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin \
    && ARCH=$(dpkg --print-architecture) \
    && NUCLEI_URL=$(curl -sfL https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
         | grep -oE "https://[^\"]+linux_${ARCH}\.zip" | head -n 1) \
    && curl -sfL "$NUCLEI_URL" -o /tmp/nuclei.zip \
    && unzip -o /tmp/nuclei.zip nuclei -d /usr/local/bin/ \
    && chmod +x /usr/local/bin/nuclei \
    && rm -f /tmp/nuclei.zip \
    && nuclei -update-templates || true \
    && if [ ! -f /usr/share/nmap/scripts/vulners.nse ]; then \
         curl -sfL https://raw.githubusercontent.com/vulnersCom/nmap-vulners/master/vulners.nse -o /usr/share/nmap/scripts/vulners.nse; \
       fi \
    && nmap --script-updatedb \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && python -m venv /opt/strix-venv \
    && /opt/strix-venv/bin/pip install --no-cache-dir strix-agent \
    && ln -sf /opt/strix-venv/bin/strix /usr/local/bin/strix

RUN apt-get update && apt-get install -y --no-install-recommends \
    docker-cli \
    git \
    && rm -rf /var/lib/apt/lists/*

COPY . /app

RUN mkdir -p /data/uploads /data/strix_runs /root/.cache/trivy

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--reload"]
