#!/usr/bin/env bash
# Set up the Dazwatch lab VM (Ubuntu Server 24.04 LTS). Run from the repo folder: bash deploy/setup-vm.sh
set -euo pipefail
cd "$(dirname "$0")/.."

sudo apt-get update
sudo apt-get install -y python3-venv python3-pip git docker.io docker-compose-v2
sudo usermod -aG docker "$USER"

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

[[ -f .env ]] || cp deploy/dazwatch.env.example .env
[[ -f data/tickets.json ]] || .venv/bin/python -m dazwatch.data.generate

# Starts Mailpit and Keycloak, and gives the agent its identity
bash deploy/setup-identity.sh
echo "If your Ollama machine isn't at 10.10.10.133, edit OLLAMA_URL in .env."
echo "For Splunk and tracing (phase 3), run: bash deploy/setup-siem.sh"
echo "(Log out and back in once so docker works without sudo.)"
