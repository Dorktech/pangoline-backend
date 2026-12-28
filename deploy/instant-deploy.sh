#!/usr/bin/env bash
set -euo pipefail
cd /opt/pangoline-backend
TAG="${1:-latest}"
BACKUP="/root/pangoline-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP"
cp -a .env docker-compose.yml docker-compose.prod.yml "$BACKUP/" 2>/dev/null || true
docker compose -f docker-compose.prod.yml images -q > "$BACKUP/previous-image.txt" || true
export PANGOLINE_IMAGE_TAG="$TAG"
docker compose -f docker-compose.prod.yml pull
docker compose -f docker-compose.prod.yml up -d
for i in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8787/health >/dev/null; then echo "Health OK tag=$TAG backup=$BACKUP"; docker image prune -f >/dev/null || true; exit 0; fi
  sleep 2
done
echo "Health failed, rolling back" >&2
PREV="$(cat "$BACKUP/previous-image.txt" || true)"
if [ -n "$PREV" ]; then docker tag "$PREV" ghcr.io/dorktech/pangoline-backend:rollback; PANGOLINE_IMAGE_TAG=rollback docker compose -f docker-compose.prod.yml up -d; fi
exit 1
