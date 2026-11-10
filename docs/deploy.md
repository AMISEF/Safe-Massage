# Deploying Safe Massage on a server with a domain

This guide puts the messenger on a Linux server at `https://chat.example.com`.
Replace `chat.example.com` with your domain throughout.

## راهنمای کوتاه (فارسی)

۱. یک سرور لینوکسی با آی‌پی عمومی بگیرید و رکورد DNS از نوع A دامنه (مثلاً
`chat.example.com`) را به آی‌پی آن بدهید.
۲. Docker را روی سرور نصب کنید و این مخزن را روی سرور بیاورید.
۳. در پوشهٔ `deploy`:
`cp safemassage.env.example safemassage.env` و در آن
`SAFEMASSAGE_PUBLIC_ORIGIN=https://chat.example.com` را با دامنهٔ خودتان بنویسید.
۴. در فایل `deploy/Caddyfile` به‌جای `chat.example.com` دامنهٔ خودتان را بنویسید.
۵. `docker compose up -d --build` را اجرا کنید. Caddy گواهی HTTPS را خودش
می‌گیرد و تمدید می‌کند. پس از یکی دو دقیقه سایت روی دامنه باز می‌شود.

HTTPS اجباری است: مرورگرها بدون آن اجازهٔ کار با کلیدها و ذخیره‌سازی امن را
نمی‌دهند و امضای ورود به نشانی سایت گره خورده است.

---

## What you need

- A Linux server with a public IP address (1 vCPU and 1 GB RAM are enough
  for hundreds of users).
- A domain or subdomain whose DNS `A` (and `AAAA`, if the server has IPv6)
  record points at the server.
- Ports 80 and 443 open to the internet (80 is needed for the certificate).

HTTPS is required, not optional: browsers only allow some APIs the app uses
(the cross-tab session lock, notifications, the clipboard) on secure origins, and login
signatures are bound to the site's `https://` origin.

## Option A — Docker Compose with Caddy (recommended)

```bash
git clone <your repository> safemassage && cd safemassage/deploy
cp safemassage.env.example safemassage.env
nano safemassage.env      # set SAFEMASSAGE_PUBLIC_ORIGIN=https://chat.example.com
nano Caddyfile            # replace chat.example.com with your domain
docker compose up -d --build
docker compose logs -f safemassage
```

The image is built from source with the vendored dependencies (no module
downloads), runs as an unprivileged user on a read-only filesystem with no
capabilities, and keeps its database in the `safemassage-data` volume.

Update to a new version:

```bash
git pull && docker compose up -d --build
```

## Option B — a binary with systemd

Build on any machine with Go 1.25+:

```bash
scripts/build.sh linux/amd64          # or linux/arm64
scp dist/safemassage-server-linux-amd64 deploy/safemassage.service deploy/safemassage.env.example server:
```

On the server, follow the commands at the top of
[`deploy/safemassage.service`](../deploy/safemassage.service). The unit runs
the server as its own user, bound to `127.0.0.1:8080`, with a strict sandbox.
Put Caddy in front of it with [`deploy/Caddyfile`](../deploy/Caddyfile)
(`apt install caddy`, copy the file to `/etc/caddy/Caddyfile`,
`systemctl reload caddy`).

If you use nginx instead of Caddy, the parts that matter are:

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_buffering off;              # long-polling
    proxy_read_timeout 600s;          # long-polling and uploads
    client_max_body_size 30m;         # attachments
}
```

## Configuration

All settings are environment variables; see
[`deploy/safemassage.env.example`](../deploy/safemassage.env.example) and
`internal/server/config.go`.

| Variable | Meaning |
|----------|---------|
| `SAFEMASSAGE_PUBLIC_ORIGIN` | **Required in production.** The exact `https://` address users open. |
| `SAFEMASSAGE_TRUSTED_PROXY_HOPS` | Number of reverse proxies in front (Caddy alone = 1). Wrong values make every user share one rate-limit bucket, or let clients forge their address. |
| `SAFEMASSAGE_REGISTRATION` | `open`, `invite` (needs `SAFEMASSAGE_INVITE_CODE`) or `closed`. |
| `SAFEMASSAGE_ENVELOPE_TTL_HOURS`, `SAFEMASSAGE_BLOB_TTL_HOURS` | How long undelivered messages and attachments are kept (default 30 days). |
| `SAFEMASSAGE_TLS_CERT`, `SAFEMASSAGE_TLS_KEY` | Serve HTTPS directly instead of behind a proxy. |

## Operating it

- **Health check:** `GET /healthz` returns `ok`.
- **Backups:** the whole server state is the data directory
  (`safemassage.db` and `blobs/`). Stop the service, or copy it with
  `bbolt`-aware tooling. Its contents are ciphertext, public keys and
  profiles; losing it loses undelivered messages and the username directory,
  not anyone's conversations (those live on the users' devices).
- **The server secret** (in the database) signs login tokens. Deleting the
  database signs everyone out; their devices re-register automatically on the
  next start with the same identity and username prompt.
- **Logs** are JSON lines on stdout with method, route, status and duration
  only.

## Before opening it to the public

- Set `SAFEMASSAGE_PUBLIC_ORIGIN`.
- Decide on registration: `invite` keeps a private server private.
- Keep the server patched and Docker/Caddy updated.
- Read the limits in [messenger.md](messenger.md#limits-of-this-version),
  in particular that the protocol has not been independently audited.
