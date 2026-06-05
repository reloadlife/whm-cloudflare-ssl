#!/usr/bin/env bash
#
# install.sh — deploy the "Cloudflare SSL" WHM + cPanel plugins onto a
# cPanel & WHM server.
#
# What it does:
#   1. Copies the WHM plugin UI (whm/index.php + assets), the shared lib/ (ACME
#      client, Cloudflare client, issuer, cert store, …) and the cron renewer
#      (bin/renew.php) into WHM's CGI docroot.
#   2. Creates the runtime data dir /var/cpanel/cloudflare-ssl (0700, root) where
#      the plugin stores issued certs, the ACME account key, and config.
#   3. Registers the WHM plugin with AppConfig (WHM -> Plugins -> Cloudflare SSL).
#   4. Deploys the per-user cPanel plugin (cpanel/index.live.php + assets + lib)
#      into the active theme docroot and registers it with cPanel's plugin
#      system, so each user can issue certs for their own domains.
#   5. Installs a daily cron job (/etc/cron.d/cloudflare-ssl) that renews
#      WHM-store certificates nearing expiry.
#
# Must be run as root. Safe to re-run (idempotent).
#
# Usage:  sudo ./install.sh
#
# License: MIT
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"

PLUGIN_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/cloudflare_ssl"
DATA_DIR="/var/cpanel/cloudflare-ssl"
REGISTER_APPCONFIG="/usr/local/cpanel/bin/register_appconfig"
CONF_SRC="${REPO_ROOT}/whm/cloudflare_ssl.conf"

INSTALL_PLUGIN="/usr/local/cpanel/scripts/install_plugin"
CPANEL_THEME="${CPANEL_THEME:-jupiter}"
THEME_DOCROOT="/usr/local/cpanel/base/frontend/${CPANEL_THEME}"
CPANEL_PLUGIN_DIR="${THEME_DOCROOT}/cloudflare_ssl"
CPANEL_SRC="${REPO_ROOT}/cpanel"

CRON_FILE="/etc/cron.d/cloudflare-ssl"
# Prefer cPanel's bundled PHP (has openssl + curl); fall back to system php.
if [[ -x /usr/local/cpanel/3rdparty/bin/php ]]; then
  PHP_BIN="/usr/local/cpanel/3rdparty/bin/php"
else
  PHP_BIN="$(command -v php || true)"
fi

# --- Preflight ---------------------------------------------------------------
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: this installer must be run as root (try: sudo ./install.sh)" >&2
  exit 1
fi
if [[ ! -x "${REGISTER_APPCONFIG}" ]]; then
  echo "ERROR: ${REGISTER_APPCONFIG} not found — this does not look like a cPanel & WHM server." >&2
  exit 1
fi
for f in \
  "${REPO_ROOT}/whm/index.php" \
  "${REPO_ROOT}/whm/assets" \
  "${REPO_ROOT}/lib" \
  "${REPO_ROOT}/bin/renew.php" \
  "${CONF_SRC}" \
  "${CPANEL_SRC}/index.live.php" \
  "${CPANEL_SRC}/install.json" \
  "${CPANEL_SRC}/cloudflare_ssl.svg"; do
  [[ -e "${f}" ]] || { echo "ERROR: expected source path missing: ${f}" >&2; exit 1; }
done

echo "==> Installing whm-cloudflare-ssl"
echo "    repo:    ${REPO_ROOT}"
echo "    plugin:  ${PLUGIN_DIR}"

# --- Deploy WHM plugin -------------------------------------------------------
mkdir -p "${PLUGIN_DIR}/lib" "${PLUGIN_DIR}/assets" "${PLUGIN_DIR}/bin"
cp -f "${REPO_ROOT}/whm/index.php"   "${PLUGIN_DIR}/index.php"
cp -f "${REPO_ROOT}/lib/." "${PLUGIN_DIR}/lib/" 2>/dev/null || cp -Rf "${REPO_ROOT}/lib/." "${PLUGIN_DIR}/lib/"
cp -f "${REPO_ROOT}/whm/assets/." "${PLUGIN_DIR}/assets/" 2>/dev/null || cp -Rf "${REPO_ROOT}/whm/assets/." "${PLUGIN_DIR}/assets/"
cp -f "${REPO_ROOT}/bin/renew.php" "${PLUGIN_DIR}/bin/renew.php"

find "${PLUGIN_DIR}" -type d -exec chmod 0755 {} +
find "${PLUGIN_DIR}" -type f -exec chmod 0644 {} +

# --- Runtime data dir --------------------------------------------------------
mkdir -p "${DATA_DIR}"
chmod 0700 "${DATA_DIR}"
chown root:root "${DATA_DIR}"

# --- Register WHM plugin -----------------------------------------------------
cp -f "${CONF_SRC}" "${PLUGIN_DIR}/cloudflare_ssl.conf"
chmod 0644 "${PLUGIN_DIR}/cloudflare_ssl.conf"
echo "==> Registering WHM plugin with AppConfig"
"${REGISTER_APPCONFIG}" "${PLUGIN_DIR}/cloudflare_ssl.conf"

# --- Install renew cron ------------------------------------------------------
if [[ -n "${PHP_BIN}" ]]; then
  echo "==> Installing daily renew cron at ${CRON_FILE} (php: ${PHP_BIN})"
  cat > "${CRON_FILE}" <<CRON
# Cloudflare SSL — renew WHM-store certificates nearing expiry (daily 03:17 UTC).
# Managed by whm-cloudflare-ssl install.sh. Remove via uninstall.sh.
17 3 * * * root ${PHP_BIN} ${PLUGIN_DIR}/bin/renew.php --quiet >/dev/null 2>&1
CRON
  chmod 0644 "${CRON_FILE}"
else
  echo "NOTE: no PHP binary found — skipping renew cron. Renew manually with"
  echo "      php ${PLUGIN_DIR}/bin/renew.php"
fi

# --- Deploy + register per-user cPanel plugin --------------------------------
if [[ -x "${INSTALL_PLUGIN}" && -d "${THEME_DOCROOT}" ]]; then
  echo
  echo "==> Installing per-user cPanel plugin (theme: ${CPANEL_THEME})"
  echo "    plugin:  ${CPANEL_PLUGIN_DIR}"
  mkdir -p "${CPANEL_PLUGIN_DIR}/lib" "${CPANEL_PLUGIN_DIR}/assets"
  cp -f "${CPANEL_SRC}/index.live.php"     "${CPANEL_PLUGIN_DIR}/index.live.php"
  cp -f "${CPANEL_SRC}/cloudflare_ssl.svg" "${CPANEL_PLUGIN_DIR}/cloudflare_ssl.svg"
  cp -f "${REPO_ROOT}/lib/." "${CPANEL_PLUGIN_DIR}/lib/" 2>/dev/null || cp -Rf "${REPO_ROOT}/lib/." "${CPANEL_PLUGIN_DIR}/lib/"
  cp -f "${REPO_ROOT}/whm/assets/." "${CPANEL_PLUGIN_DIR}/assets/" 2>/dev/null || cp -Rf "${REPO_ROOT}/whm/assets/." "${CPANEL_PLUGIN_DIR}/assets/"

  find "${CPANEL_PLUGIN_DIR}" -type d -exec chmod 0755 {} +
  find "${CPANEL_PLUGIN_DIR}" -type f -exec chmod 0644 {} +

  CP_STAGING="$(mktemp -d)"
  cp -f "${CPANEL_SRC}/install.json"       "${CP_STAGING}/install.json"
  cp -f "${CPANEL_SRC}/cloudflare_ssl.svg" "${CP_STAGING}/cloudflare_ssl.svg"
  echo "==> Registering cPanel plugin with scripts/install_plugin"
  "${INSTALL_PLUGIN}" "${CP_STAGING}" --theme "${CPANEL_THEME}"
  rm -rf "${CP_STAGING}"
else
  echo
  echo "NOTE: skipping per-user cPanel plugin — ${INSTALL_PLUGIN} or theme docroot"
  echo "      ${THEME_DOCROOT} not found. (WHM plugin still installed.)"
fi

cat <<'EOF'

==> Success!

Cloudflare SSL plugins installed:
  - WHM plugin    (root) — WHM -> Plugins -> Cloudflare SSL
  - cPanel plugin (per-user) — under the Security section
  - Daily renew cron at /etc/cron.d/cloudflare-ssl

Next steps:
  1. Open WHM -> Plugins -> Cloudflare SSL -> Settings.
  2. If the companion Cloudflare DNS plugin is configured, its token is reused
     automatically; otherwise paste a SCOPED Cloudflare API token
     (Zone.DNS Edit + Zone.Zone Read).
  3. Pick a CA (use "Let's Encrypt (staging)" to test), then Issue a cert.

To uninstall later:  sudo ./uninstall.sh
EOF
