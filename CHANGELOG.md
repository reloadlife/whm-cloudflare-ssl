# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2026-06-06

### Fixed

- **DNS-01 issuance for domains with both an apex and a wildcard SAN.** Stale
  `_acme-challenge` cleanup ran before every publish and deleted the sibling TXT
  value just written (apex and `*.domain` share one record name but need two
  coexisting values), and the challenge-answer step did not re-check
  authorization state — so a reused (already `valid`) authorization triggered
  `Unable to update challenge :: authorization must be pending`. Cleanup now runs
  once per record name before any publish, and each authorization is re-checked
  and only answered while still `pending`.
- **WHM certificate install (`whmapi1 installssl`).** Used the wrong parameter
  names (`cert`/`cabundle` instead of `crt`/`cab`) and passed multi-line PEM
  blobs as URI-escaped command-line values, which whmapi1 corrupted. This
  surfaced as *"A certificate and private key must be provided"* and *"did not
  find the Certificate Authority Bundle that matches this certificate"*. PEMs are
  now staged in private `0600` temp files and passed via the `@<file>` value
  form, with the correct `crt`/`key`/`cab` parameters.

## [1.0.0] - 2026-06-05

### Added

- Initial release: **WHM + cPanel plugins** that issue real SSL/TLS certificates
  via the **Cloudflare DNS-01** challenge and a scoped Cloudflare API token.
- **Pure-PHP ACME v2 (RFC 8555) client** — no `acme.sh`, `certbot`, or Composer
  dependencies; uses only cPanel PHP's bundled `openssl` + `curl`. RSA-2048
  account key, RS256-signed requests, External Account Binding (EAB) support.
- **Certificate authorities:** Let's Encrypt (production + staging) and ZeroSSL
  (via EAB credentials).
- **Single-domain, multi-domain (SAN), and wildcard** (`*.example.com`)
  certificates, with selectable **RSA-2048** or **ECDSA P-256** keys.
- **DNS-01 provisioning on Cloudflare:** publishes/cleans `_acme-challenge` TXT
  records, resolving the owning zone by walking parent labels (reuses the
  Cloudflare API client from whm-cloudflare-dns).
- **Token reuse:** the SSL plugin reuses the companion Cloudflare DNS plugin's
  scoped token (root `/var/cpanel/cloudflare/token`, per-user
  `$HOME/.cloudflare/token`) and can override it in Settings.
- **One-click install:** WHM uses `whmapi1 installssl`; cPanel uses UAPI
  `SSL::install_ssl`. Plus raw PEM downloads (`fullchain.pem`, `key.pem`, …).
- **Automatic renewal:** a daily root cron (`/etc/cron.d/cloudflare-ssl`,
  `bin/renew.php`) renews WHM-store certs within 30 days of expiry and
  re-installs them, logging to `renew.log`. Toggleable in Settings.
- Optional **egress-interface** binding (WHM/root-only) so ACME + Cloudflare
  calls route over a VPN/tunnel where those endpoints are blocked on the default
  route; inherits the DNS plugin's interface setting by default.
- **CSRF-protected** forms; certs, keys, and config stored `0600`/`0700` under
  root-only (`/var/cpanel/cloudflare-ssl`) or user-only (`$HOME/.cloudflare-ssl`)
  directories.
- `install.sh` / `uninstall.sh` with **AppConfig** (WHM) and `install_plugin`
  (cPanel) registration, plus cron install/removal.
- Licensed under **MIT**.

[Unreleased]: https://github.com/reloadlife/whm-cloudflare-ssl/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/reloadlife/whm-cloudflare-ssl/releases/tag/v1.0.0
