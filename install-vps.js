#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v docker >/dev/null || { apt-get update && apt-get install -y docker.io; }
docker build -t nexproxy .
docker rm -f nexproxy 2>/dev/null || true
docker run -d --name nexproxy --restart always --log-opt max-size=5m --log-opt max-file=2 -p 80:3000 nexproxy
docker image prune -f
echo "NexProxy aktif di port 80"
