# Deploying thinkingdbx.com/pqc

Live at **https://thinkingdbx.com/pqc/** on an EC2 instance in ap-south-1, deployed over SSM. `<instance-id>` below is that instance.

## What runs where

| Piece | Location on the server | Notes |
|---|---|---|
| Static scanner + guide | `/var/www/pqc/` | Served via `alias`, kept out of the site's git working copy and `/var/www/thinkingdbx-live`. Reuses the site's `/lambda.css`, `/light-mode.css`, `/lambda.js`, `/nav-mobile.js`. |
| nginx locations | `/etc/nginx/snippets/pqc.conf` | Pulled into the thinkingdbx.com server block by one line: `include snippets/pqc.conf;` (placed before `location / {`). `^~` keeps the site's regex rules (deny `*.py`, 1-year immutable caching) off `/pqc/`. Sends the CSP as a header, so the scanning worker is covered too. |
| Rate limit zone | `/etc/nginx/conf.d/pqc-ratelimit.conf` | `pqc_ai`: 20 requests/min per IP, burst 10, for `/pqc/api/`. |
| AI triage proxy + website TLS check | `/opt/pqc-triage/` + `pqc-triage.service` | systemd, `DynamicUser`, listens on `127.0.0.1:18790` (8790 is taken by another app). |
| Triage config | `/etc/pqc-triage.env` (root, 0600) | `QSCAN_LLM_BASE_URL=https://inferx.thinkingdbx.com/v1`, `QSCAN_LLM_MODEL=inferx-auto`, and `QSCAN_LLM_API_KEY` once loaded. |
| API key | SSM Parameter Store `/pqc/inferx-api-key` (SecureString) | Loaded by `/opt/pqc-triage/refresh-key.sh`. Never stored in the repo or in SSM command history. |
| Config backup | `/root/thinkingdbx.com.nginx.bak-pqc-<timestamp>` | The site config before the `include` line was added. |

## Turning on AI review

1. Store the key (from your machine):
   ```bash
   aws ssm put-parameter --region ap-south-1 --name /pqc/inferx-api-key --type SecureString --overwrite --value "<INFERx key>"
   ```
2. Load it on the server:
   ```bash
   aws ssm send-command --region ap-south-1 --instance-ids <instance-id> --document-name AWS-RunShellScript --parameters 'commands=["/opt/pqc-triage/refresh-key.sh"]'
   ```
The page enables the "Review with AI" button automatically when `/pqc/api/health` reports the INFERx endpoint is reachable.

## Updating

1. Change code, run `python3 -m qscan examples/sample-repo`, then `python3 scripts/build_web.py`.
2. Preview locally with the site's shared files and the same CSP header nginx sends:
   `python3 scripts/build_web.py --site-assets <folder with lambda.css etc.>` then `python3 scripts/dev_server.py 8078`.
3. Deploy: tar `dist/pqc` (and `qscan/` + `server/` if the triage service changed), upload to a private S3 staging
   bucket, then over SSM: download with a presigned URL, verify the sha256, `rsync --delete` into `/var/www/pqc/`
   (and `/opt/pqc-triage/`, then `systemctl restart pqc-triage`). nginx needs no change for content updates.
   Any nginx change: back up, `nginx -t`, and only then reload.

## Rollback

```bash
# remove /pqc entirely
sed -i '/include snippets\/pqc.conf;/d' /etc/nginx/sites-available/thinkingdbx.com
rm -f /etc/nginx/snippets/pqc.conf /etc/nginx/conf.d/pqc-ratelimit.conf
nginx -t && systemctl reload nginx
systemctl disable --now pqc-triage
```
