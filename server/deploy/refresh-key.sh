#!/bin/bash
# Load the INFERx key from SSM Parameter Store into /etc/pqc-triage.env and restart the triage service.
# Run as root on the web server (e.g. via SSM Run Command). The key is never printed.
set -euo pipefail
K=$(aws ssm get-parameter --region ap-south-1 --name /pqc/inferx-api-key --with-decryption --query Parameter.Value --output text)
[ -n "$K" ] || { echo "parameter empty"; exit 1; }
umask 077
grep -v '^QSCAN_LLM_API_KEY=' /etc/pqc-triage.env > /etc/pqc-triage.env.new || true
printf 'QSCAN_LLM_API_KEY=%s\n' "$K" >> /etc/pqc-triage.env.new
mv /etc/pqc-triage.env.new /etc/pqc-triage.env
chmod 600 /etc/pqc-triage.env
systemctl restart pqc-triage
sleep 2
echo "service: $(systemctl is-active pqc-triage)  health: $(curl -s 127.0.0.1:18790/health)"
