#!/bin/sh
# Usage: scripts/backup.sh [dbPath] [backupPath]
set -eu
cd "$(dirname "$0")/.."
exec node --experimental-sqlite scripts/backup.js "$@"
