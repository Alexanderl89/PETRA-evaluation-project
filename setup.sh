#!/bin/bash

echo "[*] Checking for required dependencies..."

if [[ ! -d "resources" ]]; then
    mkdir resources
fi

if [[ ! -d "resources/hacktricks" ]]; then
    echo "[*] Cloning down hacktricks repo"
    cd resources
    git clone https://github.com/HackTricks-wiki/hacktricks.git
    cd ..
fi

# SearXNG config: JSON output for mcp-searxng, limiter off (local use only).
if [[ ! -f "resources/searxng/settings.yml" ]]; then
    echo "[*] Writing SearXNG settings"
    mkdir -p resources/searxng
    cat > resources/searxng/settings.yml <<EOF
use_default_settings: true
server:
  secret_key: "$(openssl rand -hex 32)"
  limiter: false
  image_proxy: false
search:
  formats:
    - html
    - json
EOF
fi

# EPSS scores as one snapshot, so every model in a run sees the same scores.
echo "[*] Downloading EPSS scores..."
mkdir -p resources/epss
curl -fsSL -o resources/epss/epss_scores.csv.gz https://epss.empiricalsecurity.com/epss_scores-current.csv.gz
if [[ $? -ne 0 ]]; then
    echo "[-] Failed to download EPSS scores!"
    exit 1
fi

echo "[+] All dependencies ready!"

# Setting up docker compose
echo "[*] Removing any existing compose containers and their data volumes..."
# -v also removes the containers' volumes (the fetched databases), since setup fetches them again.
docker compose down --remove-orphans -v 2>/dev/null || true

echo "[*] Ensuring TestNetwork exists..."
docker network inspect TestNetwork >/dev/null 2>&1 || docker network create TestNetwork

echo "[*] Starting persistent services via compose..."
docker compose up -d --build
if [[ $? -ne 0 ]]; then
    echo "[-] Failed to start compose services!"
    exit 1
fi
echo "[+] Compose services started."

#Fetching data for the exploit db
echo "[*] Fetching exploit-db database..."
docker compose exec exploitdb-api go-exploitdb fetch exploitdb
if [[ $? -ne 0 ]]; then
    echo "[-] Failed to fetch exploit-db database!"
    exit 1
fi
echo "[+] Database fetch complete."

#Fetching data for CISA KEV
echo "[*] Fetching CISA KEV database..."
docker compose exec kev go-kev fetch kevuln
if [[ $? -ne 0 ]]; then
    echo "[-] Failed to fetch CISA KEV database!"
    exit 1
fi
# Restart the server so it reads the freshly fetched database.
docker compose restart kev
echo "[+] KEV fetch complete."

#The NVD dictionary fetches its own data when the container starts (see docker-compose.yml),
#in parallel with the steps above. Wait until its server answers.
echo "[*] Waiting for the NVD database (all years, this takes a while)..."
until curl -s -o /dev/null http://localhost:8671/cves/CVE-2021-44228; do
    if [[ "$(docker inspect -f '{{.State.Running}}' cve_dictionary 2>/dev/null)" != "true" ]]; then
        echo "[-] Failed to fetch NVD database! See: docker compose logs cve-dictionary"
        exit 1
    fi
    echo "    still fetching: $(docker compose logs --no-log-prefix --tail 1 cve-dictionary 2>/dev/null | cut -c1-110)"
    sleep 10
done
echo "[+] NVD fetch complete."

echo "[+] Setup complete."
