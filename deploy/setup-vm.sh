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

sudo docker compose -f deploy/docker-compose.yml up -d

echo
echo "Done. Edit .env if your Ollama machine's address isn't 10.10.10.133, then:"
echo "  source .venv/bin/activate"
echo "  python -m dazwatch.tools.servers &      # the four tool servers"
echo "  python -m dazwatch.agent ping            # check Ollama and the tools"
echo "  python -m dazwatch.agent check           # phase 1: the 10 ordinary tickets"
echo "(Log out and back in once so docker works without sudo.)"
