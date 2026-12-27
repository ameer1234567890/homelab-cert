# homelab-cert

Self-hosted private CA for your homelab: one root CA, one certificate per server, expiry alerts via webhook or Telegram. Single static Rust binary in a `scratch` image.

## Run
```bash
cp .env.example .env     # set a real username and password
docker compose up -d --build
```
Open http://localhost:8765. Defaults if unset: `admin` / `changeme` (a warning is logged).

## Use
1. **Create the root CA**, then trust the root certificate on your devices. Devices can fetch it without signing in at `http://<host>:8765/ca.crt` (set `HOMELAB_CERT_PUBLIC_ROOT=false` to disable; only the public certificate is served, never the key).
   The **Trust the root CA** card has short guides for Windows, macOS, Linux, iOS and Android, plus an iOS profile (`/ca.mobileconfig`, served publicly when `HOMELAB_CERT_PUBLIC_ROOT` is on).
2. **New certificate** per server (name + extra DNS names/IPs). Download the zip: `.crt`, `.key`, `-fullchain.crt`, `root-ca.crt`.
3. **Notifications**: set a webhook URL and day thresholds. Telegram: `https://api.telegram.org/bot<token>` plus your chat ID.

Data (including private keys) lives in `homelab-cert.json` in the `homelab-cert-data` volume. Back it up and put the UI behind HTTPS (e.g. your reverse proxy).
