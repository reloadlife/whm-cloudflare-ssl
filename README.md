# WHM Cloudflare SSL

Issue **real** SSL/TLS certificates (Let's Encrypt or ZeroSSL) for your domains from inside WHM and cPanel, using the **Cloudflare DNS-01** challenge and scoped Cloudflare API tokens — then install them onto your cPanel vhosts with one click.

DNS-01 means the domain never has to point at this server and **wildcard certificates** (`*.example.com`) just work. This project ships **two** plugins: a **WHM plugin** for the server administrator, and a **cPanel plugin** for each account user. It is the SSL companion to [whm-cloudflare-dns](https://github.com/reloadlife/whm-cloudflare-dns) and reuses the same scoped Cloudflare token.

See [CHANGELOG.md](CHANGELOG.md) for release history.

---

## Two plugins

| | **WHM plugin** | **cPanel plugin** |
|---|---|---|
| Audience | Server administrator (root) | Each cPanel account user |
| Issues for | **Any** zone the token can see | **Their own** domains' zones |
| Token | Reuses the root Cloudflare DNS token at `/var/cpanel/cloudflare/token` (or its own) | Reuses the user's `$HOME/.cloudflare/token` (or their own) |
| Cert store | `/var/cpanel/cloudflare-ssl` (root) | `$HOME/.cloudflare-ssl` (user) |
| Install method | `whmapi1 installssl` (any account) | UAPI `SSL::install_ssl` (own vhosts) |
| Egress-interface binding | Yes (root-only) | No — host admin handles routing |
| Auto-renew cron | Yes (root, daily) | Host-managed |

`install.sh` installs both plugins and the renew cron; `uninstall.sh` removes them.

---

## How it works

The plugin is a small, dependency-free **ACME v2 (RFC 8555) client written in pure PHP** — no `acme.sh`, no `certbot`, no Composer packages. It uses only the `openssl` and `curl` extensions that cPanel's PHP already bundles. To prove control of a domain it:

1. Creates an ACME order with the CA (Let's Encrypt / ZeroSSL) for your domains.
2. Publishes the required `_acme-challenge.<domain>` **TXT records** on Cloudflare (via the Cloudflare API, reusing the DNS plugin's client).
3. Asks the CA to validate, then finalizes with a freshly generated key + CSR.
4. Downloads the signed certificate chain, stores it, and (optionally) installs it.
5. Cleans up the challenge TXT records — even if something fails partway.

The ACME account key (RSA-2048) is generated on first use and stored so every issuance reuses the same account.

---

## Features

- Adds a **Cloudflare SSL** page to **WHM** (Plugins) and **cPanel** (Security section).
- Issues **single-domain, multi-domain (SAN), and wildcard** certificates via DNS-01.
- **Let's Encrypt** (production + staging) and **ZeroSSL** (via EAB credentials).
- **RSA-2048** or **ECDSA P-256** certificate keys.
- One-click **install** onto the matching cPanel account's vhost.
- **Download** raw PEM (`fullchain.pem`, `key.pem`, …) to install anywhere.
- **Automatic renewal** via a daily cron that renews certs within 30 days of expiry and re-installs them.
- **Reuses the Cloudflare DNS plugin's scoped token** — no second credential to manage.
- Optional **egress interface** binding (WHM/root-only) so ACME + Cloudflare calls route over a VPN/tunnel on networks where those endpoints are blocked on the default route.
- CSRF-protected forms; tokens and keys stored `0600` under root/user-only directories.

---

## Requirements

- **cPanel & WHM 11.x** on a supported Linux distribution.
- **root** access (WHM plugins run as root; the renew cron runs as root).
- cPanel's bundled **PHP** with the **`openssl`** and **`curl`** extensions (both ship by default).
- A domain whose authoritative DNS is **Cloudflare**, plus a **scoped Cloudflare API token** (see below). The companion [whm-cloudflare-dns](https://github.com/reloadlife/whm-cloudflare-dns) plugin's token is reused automatically if present.

---

## Installation

```bash
git clone https://github.com/reloadlife/whm-cloudflare-ssl.git
cd whm-cloudflare-ssl
sudo bash install.sh
```

Then:

- As **root**, open WHM → **Plugins** → **Cloudflare SSL**.
- As an **account user**, open cPanel → **Cloudflare SSL** (Security section).

---

## Cloudflare API token

DNS-01 needs the **same scope** as the DNS plugin, so if you already run [whm-cloudflare-dns](https://github.com/reloadlife/whm-cloudflare-dns) you don't need a new token — it's reused. Otherwise create a **scoped token** (never the Global API Key):

1. Cloudflare dashboard → **My Profile** → **API Tokens** → **Create Token** (custom).
2. Permissions: **Zone · DNS · Edit** and **Zone · Zone · Read**.
3. Scope it to the **specific zones** you'll issue certs for.
4. Create, copy, and paste it into the plugin's **Settings** (or configure the DNS plugin).

> ⚠️ **Use a scoped token, not the Global API Key.** A scoped token can be limited to DNS on selected zones and revoked independently.

---

## Usage

### Issue a certificate

1. Open the plugin → **Settings**, choose a **CA** (use **Let's Encrypt (staging)** first to test against the staging environment and avoid production rate limits) and a **key type**, then **Save & verify**.
2. Go to **Issue**, enter one or more domains (one per line; wildcards like `*.example.com` allowed — they all land on one cert as SANs), and click **Issue certificate**. The step-by-step progress is shown when it finishes.
3. On **Certificates**, each cert shows its domains, CA, key type, expiry, and days remaining. From there you can:
   - **install** it onto the matching cPanel vhost,
   - **download** `fullchain.pem` / `key.pem`,
   - **delete** it from the local store.

### Wildcards

A wildcard cert (`*.example.com`) is issued purely over DNS-01 — there's nothing to expose on port 80. Add both `example.com` and `*.example.com` to cover the apex and all subdomains on one certificate.

### Automatic renewal

`install.sh` adds `/etc/cron.d/cloudflare-ssl`, which runs `bin/renew.php` daily. It re-issues any **WHM-store** certificate within 30 days of expiry (using the same domains, CA, and key type) and re-installs it, appending to `/var/cpanel/cloudflare-ssl/renew.log`. Toggle it with the **Auto-renew** checkbox in Settings, or run it by hand:

```bash
/usr/local/cpanel/3rdparty/bin/php /usr/local/cpanel/whostmgr/docroot/cgi/cloudflare_ssl/bin/renew.php --force
```

Per-user cPanel certificates live under each account's `$HOME/.cloudflare-ssl` and are not touched by the root cron.

### Egress interface (WHM/root-only)

Some networks block the ACME CA (e.g. `acme-v02.api.letsencrypt.org`) and/or `api.cloudflare.com` on the default route but allow them through a VPN/tunnel. The **Egress interface** setting binds the plugin's outbound calls to a named interface (libcurl `CURLOPT_INTERFACE` `if!<name>` → `SO_BINDTODEVICE`, which needs root). Leave it blank to inherit the DNS plugin's setting, then fall back to direct routing. The per-user cPanel plugin can't bind interfaces — reaching those endpoints there is the host administrator's routing responsibility.

---

## Security notes

- **Token reuse.** The DNS-01 scope is identical to the DNS plugin's, so the SSL plugin reuses that token by default. Set a token in SSL **Settings** only to override.
- **Storage (WHM).** Issued certs, the ACME account key, config, and CSRF secret live under `/var/cpanel/cloudflare-ssl` (`0700`, root). Private keys are `0600`.
- **Storage (cPanel).** Per-user material lives under `$HOME/.cloudflare-ssl` (`0700`, user-owned). The plugin runs as the user, so isolation is natural.
- **Scope your token** to DNS-edit on the zones you manage, and never use the Global API Key.
- **Runs as root (WHM).** Anyone with WHM root can manage certs and the token. Treat WHM access accordingly.
- **No secrets in this repo.** Tokens, account keys, and certificates exist only on the server, never in source control.

---

## Uninstall

```bash
sudo bash uninstall.sh           # remove both plugins + cron, keep stored certs/config
sudo bash uninstall.sh --purge   # also wipe /var/cpanel/cloudflare-ssl
```

---

## Contributing

Issues and pull requests welcome. Keep changes focused, match the existing style, and add no dependencies beyond what cPanel's PHP already provides. Never commit tokens, account keys, certificates, or anything from `/var/cpanel/cloudflare-ssl`.

---

## License

[MIT](LICENSE) © 2026 afraa.shop
