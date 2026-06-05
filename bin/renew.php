<?php
/**
 * Headless certificate renewer — run by cron on the WHM/root store.
 *
 * Walks /var/cpanel/cloudflare-ssl/certs, and for every certificate expiring
 * within the threshold it re-issues with the same domains / CA / key type, then
 * re-installs it onto the matching cPanel vhost. Each run appends to renew.log.
 *
 * Only the WHM (root) store is renewed here. Per-user cPanel certs live under
 * each account's $HOME/.cloudflare-ssl and would need a per-user cron; the
 * installer documents that. Auto-renew honours the `autorenew` config flag.
 *
 * Usage:
 *   php renew.php [--days=N] [--force] [--quiet]
 *
 * @license MIT
 */

require __DIR__ . '/../lib/SslContext.php';

const CONFIG_DIR      = '/var/cpanel/cloudflare-ssl';
const DNS_TOKEN_FILE  = '/var/cpanel/cloudflare/token';
const DNS_CONFIG_FILE = '/var/cpanel/cloudflare/config.json';

set_time_limit(0);

$opts   = getopt('', ['days::', 'force', 'quiet']);
$days   = isset($opts['days']) ? (int) $opts['days'] : 30;
$force  = isset($opts['force']);
$quiet  = isset($opts['quiet']);
$logFile = CONFIG_DIR . '/renew.log';

function logln($msg, $quiet, $logFile) {
    $line = '[' . gmdate('Y-m-d H:i:s') . ' UTC] ' . $msg;
    @file_put_contents($logFile, $line . "\n", FILE_APPEND);
    if (!$quiet) { fwrite(STDOUT, $line . "\n"); }
}

$ctx = new SslContext(CONFIG_DIR, DNS_TOKEN_FILE, DNS_CONFIG_FILE, true);
$config = $ctx->config();

if (!$force && empty($config['autorenew'])) {
    logln('Auto-renew disabled in config; nothing to do (use --force to override).', $quiet, $logFile);
    exit(0);
}
if ($ctx->tokenSource() === 'none') {
    logln('No Cloudflare token configured; cannot renew.', $quiet, $logFile);
    exit(1);
}

$store = $ctx->store();
$certs = $store->listCerts();
if (!$certs) {
    logln('No certificates in store.', $quiet, $logFile);
    exit(0);
}

$now = time();
$renewed = 0;
$failed  = 0;

foreach ($certs as $slug => $meta) {
    $exp = isset($meta['expires_at']) ? strtotime($meta['expires_at']) : 0;
    $remaining = $exp ? floor(($exp - $now) / 86400) : -1;
    if (!$force && $exp && $remaining > $days) {
        continue; // still fresh
    }

    $domains = $meta['domains'] ?? [];
    if (!$domains) {
        logln("SKIP $slug: no domains recorded in meta.", $quiet, $logFile);
        continue;
    }
    logln("RENEW $slug ({$remaining}d left): " . implode(', ', $domains), $quiet, $logFile);

    try {
        $logger = function ($l) use ($quiet, $logFile) { logln('  ' . $l, $quiet, $logFile); };
        $issuer = $ctx->issuer($logger);
        $opts2 = $ctx->issueOpts();
        $opts2['keyType'] = $meta['key_type'] ?? 'rsa';
        $issuer->issue($domains, $meta['ca'] ?? $config['ca'], $opts2);

        // Re-install onto the base vhost (best-effort; log but don't abort).
        $primary = ltrim($domains[0], '*.');
        try {
            $msg = CpanelSsl::installWhm($primary,
                $store->read($slug, 'cert.pem'),
                $store->read($slug, 'key.pem'),
                $store->read($slug, 'chain.pem'));
            logln("  installed onto $primary: $msg", $quiet, $logFile);
        } catch (Exception $e) {
            logln("  install onto $primary failed: " . $e->getMessage(), $quiet, $logFile);
        }
        $renewed++;
    } catch (Exception $e) {
        logln("  FAILED: " . $e->getMessage(), $quiet, $logFile);
        $failed++;
    }
}

logln("Done. renewed=$renewed failed=$failed.", $quiet, $logFile);
exit($failed > 0 ? 1 : 0);
