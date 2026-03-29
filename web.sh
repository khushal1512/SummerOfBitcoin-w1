#!/usr/bin/env bash
set -euo pipefail

###############################################################################
# web.sh — Bitcoin transaction web visualizer
###############################################################################

# 🚨 SAFETY NET: Ensure dependencies are installed
if [ ! -d "node_modules" ]; then
    echo "Installing dependencies..."
    npm install --silent
fi

PORT="${PORT:-3000}"
export PORT

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

mkdir -p "$SCRIPT_DIR/public"

echo "http://127.0.0.1:$PORT"
exec node "$SCRIPT_DIR/src/server.js"