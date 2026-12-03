# Deploying the web scanner to thinkingdbx.com/pqc

The site is static: HTML, CSS, JS and the qscan Python sources, which run in the visitor's browser via
Pyodide (WebAssembly). No backend, database or Python on the server.

## 1. Build

```bash
python3 scripts/build_web.py        # writes dist/pqc/
```

## 2. Upload

```bash
DEPLOY_HOST=ubuntu@<ec2-host> DEPLOY_KEY=~/.ssh/<key>.pem ./scripts/deploy.sh
```

This copies `dist/pqc/` to `/var/www/thinkingdbx/pqc/` (override with `WEBROOT=...`).
If nginx's `root` is a build folder such as `/var/www/thinkingdbx/dist`, set `WEBROOT` to that instead.
**Note:** if the main Vite site's deploy wipes that folder, `/pqc` goes with it. The `location` block below
with `alias` keeps it outside the Vite build entirely.

## 3. nginx

Add inside the `server { ... }` block for thinkingdbx.com, **above** any catch-all `location /`, then run
`sudo nginx -t && sudo systemctl reload nginx`:

```nginx
location = /pqc { return 301 /pqc/; }

location /pqc/ {
    alias /var/www/thinkingdbx/pqc/;
    index index.html;
    try_files $uri $uri/ =404;

    # Sent as a header so it also covers the scanning Web Worker:
    # the page and the worker can fetch only this site and the Pyodide/JSZip CDN, so code can't be uploaded anywhere.
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; connect-src 'self' https://cdn.jsdelivr.net; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'none'" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "no-referrer" always;

    location ~* \.(css|js|json|py)$ {
        add_header Cache-Control "no-cache";   # always revalidate, so deploys show up immediately
        add_header Content-Security-Policy "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; connect-src 'self' https://cdn.jsdelivr.net; worker-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'none'; frame-ancestors 'none'" always;
        add_header X-Content-Type-Options "nosniff" always;
    }
}
```

(nginx doesn't inherit `add_header` into nested locations that set their own, which is why the headers repeat.)

## 4. Check

- `https://thinkingdbx.com/pqc/` loads, the status line says **Scanner ready (45 rules)**, and **Try a sample project**
  shows 25 findings.
- `curl -sI https://thinkingdbx.com/pqc/assets/worker.js | grep -i content-security` shows the policy.
- Optional: link it from the main site's navigation.

## Updating

Change rules or playbooks in `qscan/`, run the tests (`python3 -m qscan examples/sample-repo`), rebuild, and redeploy.
The CLI and the website use the same Python files, so they stay in sync.
