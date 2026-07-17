#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
python -m PyInstaller --clean --noconfirm rmqtt-tls-manager.spec
chmod 0600 dist/rmqtt-tls-manager
echo "Built executable: packaging/dist/rmqtt-tls-manager"
