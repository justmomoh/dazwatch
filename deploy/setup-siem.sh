#!/usr/bin/env bash
# Phase 3: Splunk and the telemetry pipeline. Safe to run again. Run from the repo folder:
#   bash deploy/setup-siem.sh
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

[[ -d .venv ]] || { echo "No .venv here. Run bash deploy/setup-vm.sh first."; exit 1; }
[[ -f deploy/keycloak.env ]] || { echo "Phase 2 isn't set up. Run bash deploy/setup-identity.sh first."; exit 1; }

if ! grep -qs '^SPLUNK_GENERAL_TERMS=' deploy/splunk.env; then
  echo "Splunk Enterprise is Splunk's software under Splunk's own terms. Read them before you go on:"
  echo "  https://www.splunk.com/en_us/legal/splunk-general-terms.html"
  echo "Installing it also starts its 60-day Enterprise trial."
  read -rp "Type yes if you accept the Splunk General Terms: " answer
  [[ "$answer" == "yes" ]] || { echo "Not accepted, so nothing was installed."; exit 1; }
  token="$(cat /proc/sys/kernel/random/uuid)"
  cat > deploy/splunk.env <<ENV
SPLUNK_PASSWORD=$(openssl rand -hex 16)
SPLUNK_HEC_TOKEN=$token
SPLUNK_START_ARGS=--accept-license
SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com
ENV
  echo "SPLUNK_HEC_TOKEN=$token" > deploy/otel.env
fi
chmod 600 deploy/splunk.env deploy/otel.env

.venv/bin/pip install -q -r requirements.txt
grep -q '^DAZWATCH_OTLP_URL=.' .env || {
  sed -i '/^DAZWATCH_OTLP_URL=/d' .env
  printf '\n# Traces go to the OpenTelemetry collector on this VM\nDAZWATCH_OTLP_URL=http://127.0.0.1:4318\n' >> .env
}
mkdir -p logs

compose() { sudo docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.siem.yml "$@"; }
echo "Starting Splunk. The first time it downloads a few GB and takes several minutes to set itself up..."
compose up -d --wait --wait-timeout 900 splunk || {
  echo "Splunk didn't become healthy. Last lines of its log:"
  compose logs --tail 25 splunk
  exit 1
}
.venv/bin/python -m dazwatch.siem setup
# the collector starts after the index exists, or Splunk would reject its first events
compose up -d --force-recreate otel-collector

echo
if systemctl cat dazwatch-tools >/dev/null 2>&1; then
  sudo systemctl restart dazwatch-tools
  echo "Done. The tool servers were restarted with tracing on."
else
  echo "Done. Now restart the tool servers so they send traces:"
  echo "  pkill -f dazwatch.tools.servers"
  echo "  python -m dazwatch.tools.servers &"
fi
echo "Then:"
echo "  python -m dazwatch.siem check     # phase 3 check: one ticket followed through Splunk"
