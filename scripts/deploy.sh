#!/usr/bin/env bash
# Upload dist/pqc/ to the web server. Usage:
#   DEPLOY_HOST=ubuntu@1.2.3.4 [DEPLOY_KEY=~/.ssh/key.pem] [WEBROOT=/var/www/thinkingdbx] ./scripts/deploy.sh
set -euo pipefail
: "${DEPLOY_HOST:?set DEPLOY_HOST, e.g. ubuntu@<ec2-host>}"
WEBROOT="${WEBROOT:-/var/www/thinkingdbx}"
cd "$(dirname "$0")/.."
python3 scripts/build_web.py >/dev/null
SSH=(ssh); [[ -n "${DEPLOY_KEY:-}" ]] && SSH+=(-i "$DEPLOY_KEY")
"${SSH[@]}" "$DEPLOY_HOST" "mkdir -p '$WEBROOT/pqc'"
rsync -az --delete -e "${SSH[*]}" dist/pqc/ "$DEPLOY_HOST:$WEBROOT/pqc/"
echo "Deployed to $DEPLOY_HOST:$WEBROOT/pqc/ - check https://thinkingdbx.com/pqc/"
