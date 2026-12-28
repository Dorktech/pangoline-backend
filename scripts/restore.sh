#!/bin/sh
# Usage: scripts/restore.sh <backupPath> [dbPath] [--force]
set -eu
cd "$(dirname "$0")/.."
exec node --experimental-sqlite scripts/restore.js "$@"
