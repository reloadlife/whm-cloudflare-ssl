#!/usr/bin/env bash
#
# uninstall.sh — remove the "Cloudflare SSL" WHM + cPanel plugins.
#
# What it does:
#   1. Unregisters the WHM plugin from AppConfig and removes its deployed dir.
#   2. Removes the renew cron (/etc/cron.d/cloudflare-ssl).
#   3. Unregisters + removes the per-user cPanel plugin.
#   4. By default KEEPS /var/cpanel/cloudflare-ssl (issued certs, ACME account
#      key, config) so a reinstall keeps your certificates. Pass --purge to wipe.
#
# Per-user data under each account's $HOME/.cloudflare-ssl is NOT touched.
#
# Must be run as root. Idempotent.
#
# Usage:
#   sudo ./uninstall.sh            # remove plugins, keep stored certs/config
#   sudo ./uninstall.sh --purge    # also wipe /var/cpanel/cloudflare-ssl
#
# License: MIT
set -euo pipefail

APP_NAME="cloudflare_ssl"
PLUGIN_DIR="/usr/local/cpanel/whostmgr/docroot/cgi/cloudflare_ssl"
DATA_DIR="/var/cpanel/cloudflare-ssl"
CRON_FILE="/etc/cron.d/cloudflare-ssl"
UNREGISTER_APPCONFIG="/usr/local/cpanel/bin/unregister_appconfig"

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
UNINSTALL_PLUGIN="/usr/local/cpanel/scripts/uninstall_plugin"
CPANEL_THEME="${CPANEL_THEME:-jupiter}"
THEME_DOCROOT="/usr/local/cpanel/base/frontend/${CPANEL_THEME}"
CPANEL_PLUGIN_DIR="${THEME_DOCROOT}/cloudflare_ssl"
CPANEL_SRC="${REPO_ROOT}/cpanel"
ADDON_FEATURE_FILE="/usr/local/cpanel/whostmgr/addonfeatures/cloudflare_ssl"

PURGE=0
for arg in "$@"; do
  case "${arg}" in
    --purge) PURGE=1 ;;
    -h|--help) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "ERROR: unknown argument: ${arg}" >&2; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: this uninstaller must be run as root (try: sudo ./uninstall.sh)" >&2
  exit 1
fi

echo "==> Uninstalling whm-cloudflare-ssl"

# --- Unregister WHM plugin ---------------------------------------------------
if [[ -x "${UNREGISTER_APPCONFIG}" ]]; then
  echo "==> Unregistering WHM plugin from AppConfig"
  "${UNREGISTER_APPCONFIG}" "${APP_NAME}" || echo "    (not registered — continuing)"
else
  echo "    ${UNREGISTER_APPCONFIG} not found — skipping."
fi

# --- Remove renew cron -------------------------------------------------------
if [[ -f "${CRON_FILE}" ]]; then
  echo "==> Removing ${CRON_FILE}"
  rm -f "${CRON_FILE}"
fi

# --- Remove deployed WHM plugin ---------------------------------------------
if [[ -d "${PLUGIN_DIR}" ]]; then
  echo "==> Removing ${PLUGIN_DIR}"
  rm -rf "${PLUGIN_DIR}"
fi

# --- Unregister + remove per-user cPanel plugin ------------------------------
if [[ -x "${UNINSTALL_PLUGIN}" && -f "${CPANEL_SRC}/install.json" ]]; then
  echo "==> Unregistering cPanel plugin from theme ${CPANEL_THEME}"
  CP_STAGING="$(mktemp -d)"
  cp -f "${CPANEL_SRC}/install.json" "${CP_STAGING}/install.json"
  if [[ -f "${CPANEL_SRC}/cloudflare_ssl.svg" ]]; then
    cp -f "${CPANEL_SRC}/cloudflare_ssl.svg" "${CP_STAGING}/cloudflare_ssl.svg"
  elif [[ -f "${CPANEL_PLUGIN_DIR}/cloudflare_ssl.svg" ]]; then
    cp -f "${CPANEL_PLUGIN_DIR}/cloudflare_ssl.svg" "${CP_STAGING}/cloudflare_ssl.svg"
  fi
  "${UNINSTALL_PLUGIN}" "${CP_STAGING}" --theme "${CPANEL_THEME}" || echo "    (not registered — continuing)"
  rm -rf "${CP_STAGING}"
else
  echo "    ${UNINSTALL_PLUGIN} not found — skipping cPanel plugin unregister."
fi

if [[ -d "${CPANEL_PLUGIN_DIR}" ]]; then
  echo "==> Removing ${CPANEL_PLUGIN_DIR}"
  rm -rf "${CPANEL_PLUGIN_DIR}"
fi
if [[ -f "${ADDON_FEATURE_FILE}" ]]; then
  echo "==> Removing Feature Manager entry ${ADDON_FEATURE_FILE}"
  rm -f "${ADDON_FEATURE_FILE}"
fi

# --- Runtime data dir --------------------------------------------------------
if [[ "${PURGE}" -eq 1 ]]; then
  if [[ -d "${DATA_DIR}" ]]; then
    echo "==> --purge: removing ${DATA_DIR} (issued certs, ACME account key, config)"
    rm -rf "${DATA_DIR}"
  fi
else
  if [[ -d "${DATA_DIR}" ]]; then
    echo
    echo "NOTE: kept ${DATA_DIR} (issued certs, ACME account key, config)."
    echo "      To wipe it, run:  rm -rf ${DATA_DIR}   (or re-run with --purge)"
  fi
fi

echo
echo "NOTE: per-user data under each account's \$HOME/.cloudflare-ssl was left in place."
echo
echo "==> Done. Cloudflare SSL plugins (WHM + cPanel) removed."
