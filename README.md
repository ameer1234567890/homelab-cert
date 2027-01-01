# homelab-cert

A small, self-hosted private certificate authority for your homelab. Create one root CA, issue a certificate for each server, install the root on your devices once, and get a message before anything expires.

Single static Rust binary, `scratch` Docker image, `amd64`, `arm64` and `arm/v7`.

## Features

- **Root CA** (ECDSA P-256 or RSA 4096) with regenerate, which re-signs every server certificate under the new root.
- **Server certificates** (ECDSA P-256 or RSA 2048) with names and IP addresses as SANs, download as certificate, key, full chain or a zip bundle, renew, and delete.
- **Expiry notifications** to Telegram or any webhook, with thresholds you choose (default 30, 14, 7 and 1 days) and a configurable check interval. Includes a **Check now** button, retries with backoff, and an alert when checks keep failing.
- **Trust guides** in the UI for Windows, macOS, Linux, iOS and Android, plus an iOS configuration profile.
- **Public root download** at `/ca.crt` (and `/ca.mobileconfig`) so devices can fetch the root without signing in.
- Modern responsive UI with a dark mode switch. Destructive actions need a typed confirmation.

## Quick start

```bash
mkdir homelab-cert && cd homelab-cert
curl -O https://raw.githubusercontent.com/ameer1234567890/homelab-cert/main/docker-compose.yml
curl -o .env https://raw.githubusercontent.com/ameer1234567890/homelab-cert/main/.env.example
# edit .env and set a real username and password
docker compose up -d
```

Open `http://<host>:8765`, sign in, and:

1. **Create the root CA** (Root CA card).
2. **Trust it on your devices** (Trust the root CA card).
3. **Create a certificate** for each server and install the files it gives you.

Images are published to Docker Hub (`ameer1234567890/homelab-cert`) and GitHub Container Registry (`ghcr.io/ameer1234567890/homelab-cert`).

## Configuration

Set these in `.env` (or the compose `environment` section).

| Variable | Default | Description |
|---|---|---|
| `HOMELAB_CERT_USER` | `admin` | Login username. |
| `HOMELAB_CERT_PASSWORD` | `changeme` | Login password. **Change it.** A warning is logged while the default is in use. |
| `HOMELAB_CERT_PORT` | `8765` | Host port in `docker-compose.yml`. The container always listens on 8080. |
| `HOMELAB_CERT_PUBLIC_ROOT` | `true` | Serve the root certificate at `/ca.crt` and `/ca.mobileconfig` without login. Set to `false` to disable. |
| `TZ` | `UTC` | Time zone for logs. |
| `DATA_DIR` | `/data` | Where state is stored inside the container. |
| `PORT` | `8080` | Port the app listens on inside the container. |

## Using the certificates

Each certificate can be downloaded as a **bundle (.zip)** containing `<name>.crt`, `<name>.key`, `<name>-fullchain.crt` and `root-ca.crt`. Servers should normally use the full chain.

nginx:

```nginx
ssl_certificate     /etc/ssl/homelab/nas.home.lan-fullchain.crt;
ssl_certificate_key /etc/ssl/homelab/nas.home.lan.key;
```

Caddy:

```
nas.home.lan {
    tls /etc/ssl/homelab/nas.home.lan-fullchain.crt /etc/ssl/homelab/nas.home.lan.key
    reverse_proxy 127.0.0.1:8080
}
```

Notes:

- A server name is always included as a SAN. Add extra DNS names and IPs (space or comma separated) in the form. Wildcards such as `*.nas.home.lan` work.
- A certificate's validity is capped at the root's expiry.
- **Renew** issues a new certificate **and a new private key** with the same names, so install the new files on the server.
- Certificates are valid for server and client authentication.

## Trusting the root

Every device that should trust your servers needs the root installed once. The **Trust the root CA** card has step-by-step instructions for each platform. Short version:

| Platform | How |
|---|---|
| Windows | Import `root-ca.crt` into *Trusted Root Certification Authorities* (Local Machine). |
| macOS | Add to the System keychain and set *Always Trust*. |
| Linux | Copy into the system trust store and run `update-ca-certificates` or `update-ca-trust`. |
| iOS | Open `http://<host>:8765/ca.mobileconfig` in Safari, install the profile, then enable full trust in *Settings, General, About, Certificate Trust Settings*. |
| Android | *Settings, Security, Install a certificate, CA certificate*. |

Firefox, and Chrome on Linux, keep their own stores. The guides cover that.

## Notifications

Open **Expiry notifications** in the UI.

- **Telegram:** create a bot with [@BotFather](https://t.me/BotFather), paste `https://api.telegram.org/bot<token>` as the webhook URL, and enter your chat ID.
- **Other webhooks** (Slack, Discord and similar): paste the URL. It receives a JSON `POST` with `text`, `content` and `message` fields.
- **Thresholds:** days before expiry at which you are notified. Each threshold fires once per certificate, plus once when it expires. Renewing resets the history. The root CA is checked too.
- **Interval:** how often to check, from every 5 minutes to every day (default hourly). **Check now** runs a check immediately.

When something goes wrong:

- A failed send is retried 3 times (after 2 and 4 seconds) for network errors and server errors, then again after 1, 2, 4 and so on minutes, never later than your interval. Thresholds are only marked as sent once a send succeeds.
- The status panel shows the last check, the last notification and the latest error.
- After 3 failed checks in a row a red banner appears. If the cause is not the webhook itself, an alert is also sent through the webhook, followed by a recovery message. A banner also appears if checks look overdue.

Error messages never contain your webhook URL or bot token.

## Data and backups

Everything lives in the `homelab-cert-data` volume (mounted at `/data`):

- `homelab-cert.json`: root CA, certificates, **private keys**, settings and notification state.
- `secret.key`: key used to sign login sessions.

Back this volume up, and treat it as sensitive. Private keys are stored unencrypted, and both files are created with `0600` permissions. Losing the root key means re-issuing everything and re-trusting the new root everywhere.

## Security notes

- Put the UI behind HTTPS (for example your reverse proxy) if anyone other than you can reach the network. Login credentials and the session cookie otherwise travel in plain text. The session cookie is `HttpOnly` and `SameSite=Strict`, and sessions last 7 days.
- Do not expose the app to the internet. The unauthenticated endpoints, `/ca.crt` and `/ca.mobileconfig`, only serve the public root certificate (never the key), but they do reveal that the service exists.
- Anyone who can sign in can download every private key, including the root key.

Public (no login) routes: `/` (the page itself), `/ca.crt`, `/ca.mobileconfig`, and `/api/login`. Everything else under `/api` requires a session.

## Building from source

The Dockerfile cross-compiles with the `rust-musl-cross` images, so no emulation is needed. You need BuildKit:

```bash
docker buildx build --load -t homelab-cert .
docker buildx build --platform linux/amd64,linux/arm64,linux/arm/v7 -t homelab-cert .   # multi-arch
```

Without Docker:

```bash
DATA_DIR=./data PORT=8080 HOMELAB_CERT_PASSWORD=dev cargo run --release
```

The footer shows the version, which is set at build time from the `APP_VERSION` build argument (`dev` for local builds).

### Tests

The same checks run on every push to `main`, on pull requests, and before every release:

- **Unit tests** (`cargo test`): input validation, SAN handling, certificate issuing, renewal, root regeneration, validity capping, sessions, the iOS profile, and the notification logic against a mock webhook.
- **End-to-end tests** (`tests/e2e.sh`) against the real container image: login and lockout, the public root download, the iOS profile, EC and RSA certificates verified with `openssl`, real TLS handshakes using the root as the only trust anchor, renew, root regeneration, settings validation, webhook delivery, and the retry and recovery path.
- **Cross-compile check** for `arm64` and `arm/v7`.

Run them locally:

```bash
cargo test
docker buildx build --load -t homelab-cert:test .
docker run -d --name hc --add-host=host.docker.internal:host-gateway -p 8765:8080 \
  -e HOMELAB_CERT_PASSWORD=ci-test-pass homelab-cert:test
HOOK_HOST=host.docker.internal bash tests/e2e.sh   # needs curl, jq, openssl, python3, unzip
```

### Releases

Releasing is one command:

```bash
git tag v1.2.3 && git push origin v1.2.3
```

`.github/workflows/build.yml` then:

1. Runs the **tests** (`.github/workflows/tests.yml`). If they fail, nothing is published.
2. Builds the multi-arch image and pushes it to Docker Hub and GHCR, tagged `1.2.3` (and `latest` for stable versions). The tag becomes the version shown in the UI footer.
3. **Only if that succeeds**, creates a GitHub Release named after the tag, with generated notes: the Docker pull commands, the merged pull requests grouped by label (see `.github/release.yml`), and the commits since the previous tag. Tags containing a hyphen, such as `v1.3.0-rc1`, are marked as pre-releases. Tags that are not versions are ignored.

The [Releases page](https://github.com/ameer1234567890/homelab-cert/releases) is the changelog. Label pull requests `security`, `feature`, `bug`, `dependencies` or `documentation` to sort them into sections, or `ignore-for-release` to leave them out.

A manual run of the workflow (with a tag name such as `latest`) runs the tests, then builds and pushes the image only. It does not create a release.

Required repository secrets: `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`.

### Layout

```
src/main.rs      server, crypto, checker, notifications, unit tests
tests/e2e.sh     end-to-end tests run against the container
static/index.html   the whole web UI (HTML, CSS and JS in one file)
Dockerfile       cross-compiling multi-arch build, scratch final image
docker-compose.yml
```

## License

MIT. See [LICENSE](LICENSE).
