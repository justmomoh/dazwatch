#!/usr/bin/env bash
# Phase 2: give the agent its own identity in Keycloak. Safe to run again. Run from the repo folder:
#   bash deploy/setup-identity.sh
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

[[ -d .venv ]] || { echo "No .venv here. Run bash deploy/setup-vm.sh first."; exit 1; }
.venv/bin/pip install -q -r requirements.txt

# Secrets are made on this VM and stay on it (both files are in .gitignore)
[[ -f .env ]] || cp deploy/dazwatch.env.example .env
if ! grep -qE '^DAZWATCH_AGENT_SECRET=.+' .env; then
  sed -i '/^DAZWATCH_AGENT_SECRET=/d' .env
  printf '\n# The agent'"'"'s own Keycloak password\nDAZWATCH_AGENT_SECRET=%s\n' "$(openssl rand -hex 32)" >> .env
fi
[[ -f deploy/keycloak.env ]] || printf 'KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD=%s\n' \
  "$(openssl rand -hex 24)" > deploy/keycloak.env
chmod 600 .env deploy/keycloak.env

sudo docker compose -f deploy/docker-compose.yml up -d
echo "Waiting for Keycloak to start (up to a few minutes the first time)..."
.venv/bin/python -m dazwatch.identity setup

echo
if systemctl cat dazwatch-tools >/dev/null 2>&1; then
  sudo systemctl restart dazwatch-tools
  echo "Done. The tool servers were restarted with token checks on."
else
  echo "Done. Now restart the tool servers so they check tokens:"
  echo "  pkill -f dazwatch.tools.servers"
  echo "  python -m dazwatch.tools.servers &"
fi
echo "Then:"
echo "  python -m dazwatch.agent ping        # Ollama, Keycloak and the tools"
echo "  python -m dazwatch.identity check    # phase 2 check (takes about a minute)"
echo "  python -m dazwatch.agent check       # the 10 ordinary tickets still pass"
