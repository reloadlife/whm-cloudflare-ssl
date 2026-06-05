<?php
/**
 * WHM Cloudflare SSL — issue Let's Encrypt / ZeroSSL certificates from inside
 * WHM using the Cloudflare DNS-01 challenge, then optionally install them onto
 * cPanel vhosts.
 *
 * Runs in WHM's authenticated root context. Reuses the companion
 * whm-cloudflare-dns plugin's Cloudflare API token by default (the DNS-01 scope
 * is identical), and inherits its egress-interface setting so ACME + Cloudflare
 * calls take the same tunnel on networks where those endpoints are blocked on
 * the default route. Stores issued certs + the ACME account key under
 * /var/cpanel/cloudflare-ssl.
 *
 * @license MIT
 */

require __DIR__ . '/lib/SslContext.php';

const CONFIG_DIR      = '/var/cpanel/cloudflare-ssl';
const DNS_TOKEN_FILE  = '/var/cpanel/cloudflare/token';
const DNS_CONFIG_FILE = '/var/cpanel/cloudflare/config.json';
const CSRF_FILE       = CONFIG_DIR . '/csrf.secret';

set_time_limit(0); // issuance polls the CA and can take up to ~2 minutes.

/* ----------------------------- helpers ----------------------------- */

function h($s) { return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8'); }

function csrf_secret() {
    if (!is_dir(CONFIG_DIR)) { @mkdir(CONFIG_DIR, 0700, true); }
    if (!is_file(CSRF_FILE)) {
        file_put_contents(CSRF_FILE, bin2hex(random_bytes(32)));
        @chmod(CSRF_FILE, 0600);
    }
    return trim((string) file_get_contents(CSRF_FILE));
}
function csrf_token() { return hash_hmac('sha256', 'whm-cf-ssl', csrf_secret()); }
function csrf_field() { return '<input type="hidden" name="csrf" value="' . h(csrf_token()) . '">'; }
function csrf_check() {
    if (!hash_equals(csrf_token(), $_POST['csrf'] ?? '')) {
        http_response_code(400);
        exit('Invalid CSRF token. Reload the page and try again.');
    }
}

$FLASH = ['ok' => '', 'err' => '', 'log' => []];
function flash_ok($m)  { global $FLASH; $FLASH['ok']  = $m; }
function flash_err($m) { global $FLASH; $FLASH['err'] = $m; }

/* ----------------------------- bootstrap ----------------------------- */

$ctx = new SslContext(CONFIG_DIR, DNS_TOKEN_FILE, DNS_CONFIG_FILE, true);
$config = $ctx->config();
$action = $_GET['action'] ?? 'certs';

/* ----------------- raw download (must precede any output) ------------ */

if (($_GET['action'] ?? '') === 'download') {
    $slug = basename($_GET['slug'] ?? '');
    $file = basename($_GET['file'] ?? '');
    $allowed = ['key.pem', 'cert.pem', 'chain.pem', 'fullchain.pem'];
    $data = in_array($file, $allowed, true) ? $ctx->store()->read($slug, $file) : null;
    if ($data === null) { http_response_code(404); exit('Not found.'); }
    header('Content-Type: application/x-pem-file');
    header('Content-Disposition: attachment; filename="' . $slug . '-' . $file . '"');
    echo $data;
    exit;
}

/* ----------------------------- POST handlers ----------------------------- */

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    csrf_check();
    $do = $_POST['do'] ?? '';
    try {
        if ($do === 'save_settings') {
            $newToken = trim($_POST['token'] ?? '');
            if ($newToken !== '' && strpos($newToken, '*') === false) {
                $ctx->saveToken($newToken);
            }
            $ctx->saveConfig([
                'ca'        => $_POST['ca'] ?? 'le-prod',
                'key_type'  => ($_POST['key_type'] ?? 'rsa') === 'ec' ? 'ec' : 'rsa',
                'email'     => trim($_POST['email'] ?? ''),
                'interface' => trim($_POST['interface'] ?? ''),
                'eab_kid'   => trim($_POST['eab_kid'] ?? ''),
                'eab_hmac'  => trim($_POST['eab_hmac'] ?? ''),
                'autorenew' => !empty($_POST['autorenew']),
            ]);
            $config = $ctx->config();
            $ctx->cloudflare()->verifyToken(); // fail fast if the token is bad
            flash_ok('Settings saved. Cloudflare token verified.');
            $action = 'certs';
        } elseif ($do === 'issue') {
            $domains = preg_split('/[\s,]+/', trim($_POST['domains'] ?? ''), -1, PREG_SPLIT_NO_EMPTY);
            $logger = function ($line) { global $FLASH; $FLASH['log'][] = $line; };
            $meta = $ctx->issuer($logger)->issue($domains, $config['ca'], $ctx->issueOpts());
            flash_ok('Certificate issued for ' . implode(', ', $meta['domains'] ?? $domains)
                . ' — expires ' . h($meta['expires_at'] ?? '?') . '.');
            $action = 'certs';
        } elseif ($do === 'install') {
            $slug = basename($_POST['slug'] ?? '');
            $meta = $ctx->store()->get($slug);
            if (!$meta) { throw new Exception('Certificate not found.'); }
            $domain = $_POST['domain'] ?? ($meta['domains'][0] ?? '');
            $domain = ltrim($domain, '*.'); // install onto the base vhost for wildcards
            $msg = CpanelSsl::installWhm(
                $domain,
                $ctx->store()->read($slug, 'cert.pem'),
                $ctx->store()->read($slug, 'key.pem'),
                $ctx->store()->read($slug, 'chain.pem')
            );
            flash_ok('Installed onto ' . h($domain) . ': ' . h($msg));
            $action = 'certs';
        } elseif ($do === 'delete') {
            $ctx->store()->delete(basename($_POST['slug'] ?? ''));
            flash_ok('Certificate removed from local store.');
            $action = 'certs';
        }
    } catch (Exception $e) {
        flash_err($e->getMessage());
        if ($do === 'save_settings') { $action = 'settings'; }
        elseif ($do === 'issue')     { $action = 'issue'; }
    }
}

/* ----------------------------- views ----------------------------- */

function render_header() {
    global $FLASH, $ctx;
    echo '<!doctype html><html><head><meta charset="utf-8"><title>Cloudflare SSL</title>';
    echo '<link rel="stylesheet" href="assets/style.css"></head><body><div class="wrap">';
    echo '<header><h1>🔒 Cloudflare SSL</h1><nav>';
    echo '<a href="?action=certs">Certificates</a> <a href="?action=issue">Issue</a> <a href="?action=settings">Settings</a>';
    echo '</nav></header>';
    if ($FLASH['ok'])  { echo '<div class="flash ok">'  . h($FLASH['ok'])  . '</div>'; }
    if ($FLASH['err']) { echo '<div class="flash err">' . h($FLASH['err']) . '</div>'; }
    if ($FLASH['log']) {
        echo '<pre class="card mono log">' . h(implode("\n", $FLASH['log'])) . '</pre>';
    }
    if ($ctx->tokenSource() === 'none' && ($_GET['action'] ?? '') !== 'settings') {
        echo '<div class="flash err">No Cloudflare API token available. <a href="?action=settings">Add one in Settings</a> '
           . '(or configure the Cloudflare DNS plugin).</div>';
    }
}

function render_footer() {
    global $ctx;
    $iface = $ctx->iface();
    echo '<footer>whm-cloudflare-ssl · ACME DNS-01 · token: ' . h($ctx->tokenSource())
       . ' · egress: ' . ($iface ? h($iface) : 'direct') . '</footer></div></body></html>';
}

function view_settings() {
    global $ctx, $config;
    $hasOwn = $ctx->ownToken() !== '';
    $dns = $ctx->dnsToken() !== '';
    echo '<h2>Settings</h2>';
    echo '<form method="post" class="card">' . csrf_field();
    echo '<input type="hidden" name="do" value="save_settings">';

    echo '<label>Cloudflare API Token <span class="hint">(scoped: Zone.DNS Edit + Zone.Zone Read)</span></label>';
    echo '<input type="password" name="token" autocomplete="off" placeholder="'
       . ($hasOwn ? '•••••••• (leave blank to keep current)'
                  : ($dns ? 'leave blank to reuse the Cloudflare DNS plugin token' : 'paste token')) . '">';
    if (!$hasOwn && $dns) {
        echo '<p class="hint">Currently reusing the <b>Cloudflare DNS</b> plugin token. Paste one here only to override it.</p>';
    }

    echo '<label>Certificate Authority</label><select name="ca">';
    foreach (Issuer::CAS as $key => $ca) {
        echo '<option value="' . h($key) . '"' . ($config['ca'] === $key ? ' selected' : '') . '>' . h($ca['name']) . '</option>';
    }
    echo '</select>';

    echo '<label>Key type</label><select name="key_type">';
    foreach (['rsa' => 'RSA 2048', 'ec' => 'ECDSA P-256'] as $k => $lbl) {
        echo '<option value="' . $k . '"' . ($config['key_type'] === $k ? ' selected' : '') . '>' . $lbl . '</option>';
    }
    echo '</select>';

    echo '<label>Contact email <span class="hint">(optional — for CA expiry notices)</span></label>';
    echo '<input type="text" name="email" value="' . h($config['email']) . '" placeholder="you@example.com">';

    echo '<label>Egress interface <span class="hint">(optional — bind ACME + Cloudflare calls to a VPN/tunnel iface; '
       . 'blank = inherit the DNS plugin\'s setting, then direct)</span></label>';
    echo '<input type="text" name="interface" value="' . h($config['interface']) . '" placeholder="e.g. internet">';

    echo '<label>ZeroSSL EAB Key ID <span class="hint">(only for ZeroSSL)</span></label>';
    echo '<input type="text" name="eab_kid" value="' . h($config['eab_kid']) . '" placeholder="EAB kid">';
    echo '<label>ZeroSSL EAB HMAC Key</label>';
    echo '<input type="password" name="eab_hmac" autocomplete="off" placeholder="'
       . ($config['eab_hmac'] ? '•••••••• (leave blank to keep current)' : 'EAB HMAC key') . '">';

    echo '<label class="chk"><input type="checkbox" name="autorenew"' . ($config['autorenew'] ? ' checked' : '')
       . '> Auto-renew certificates nearing expiry (via cron)</label>';

    echo '<button type="submit">Save &amp; verify</button></form>';
    echo '<p class="hint">Let\'s Encrypt needs no account credentials. For ZeroSSL, create EAB credentials in the '
       . 'ZeroSSL dashboard (Developer → EAB) and paste them above. Use the <b>staging</b> CA to test safely.</p>';
}

function view_issue() {
    global $config;
    echo '<h2>Issue a certificate</h2>';
    echo '<form method="post" class="card">' . csrf_field();
    echo '<input type="hidden" name="do" value="issue">';
    echo '<label>Domains <span class="hint">(one per line or space/comma separated; wildcards like '
       . '<span class="mono">*.example.com</span> are allowed — all go on one cert as SANs)</span></label>';
    echo '<textarea name="domains" rows="4" style="width:100%;font-family:ui-monospace,monospace" '
       . 'placeholder="example.com&#10;*.example.com" required></textarea>';
    echo '<p class="hint">CA: <b>' . h(Issuer::CAS[$config['ca']]['name']) . '</b> · key: <b>'
       . h(strtoupper($config['key_type'])) . '</b> (change in Settings). Issuance can take up to a minute.</p>';
    echo '<button type="submit">Issue certificate</button></form>';
}

function view_certs() {
    global $ctx;
    echo '<h2>Certificates</h2>';
    $certs = $ctx->store()->listCerts();
    if (!$certs) {
        echo '<p>No certificates yet. <a href="?action=issue">Issue one</a>.</p>';
        return;
    }
    echo '<table><tr><th>Domains</th><th>CA</th><th>Key</th><th>Expires</th><th>Status</th><th></th></tr>';
    $now = time();
    foreach ($certs as $slug => $m) {
        $exp = isset($m['expires_at']) ? strtotime($m['expires_at']) : 0;
        $days = $exp ? floor(($exp - $now) / 86400) : null;
        $status = $days === null ? '—'
            : ($days < 0 ? '🔴 expired' : ($days <= 30 ? '🟠 ' . $days . 'd' : '🟢 ' . $days . 'd'));
        $domains = implode(', ', $m['domains'] ?? [$slug]);
        $primary = ltrim($m['domains'][0] ?? $slug, '*.');
        echo '<tr><td class="mono">' . h($domains) . '</td><td>' . h($m['ca_name'] ?? $m['ca'] ?? '?')
           . '</td><td>' . h(strtoupper($m['key_type'] ?? 'rsa')) . '</td><td>'
           . h($m['expires_at'] ? substr($m['expires_at'], 0, 10) : '?') . '</td><td>' . $status . '</td><td>';

        // Install
        echo '<form method="post" class="inline" onsubmit="return confirm(\'Install this cert onto ' . h($primary) . '?\')">'
           . csrf_field() . '<input type="hidden" name="do" value="install"><input type="hidden" name="slug" value="' . h($slug) . '">'
           . '<input type="hidden" name="domain" value="' . h($primary) . '"><button class="btn">install</button></form>';
        // Downloads
        foreach (['fullchain.pem' => 'fullchain', 'key.pem' => 'key'] as $f => $lbl) {
            echo ' <a class="btn ghost" href="?action=download&slug=' . h($slug) . '&file=' . $f . '">' . $lbl . '</a>';
        }
        // Delete
        echo ' <form method="post" class="inline" onsubmit="return confirm(\'Remove this cert from the local store?\')">'
           . csrf_field() . '<input type="hidden" name="do" value="delete"><input type="hidden" name="slug" value="' . h($slug)
           . '"><button class="btn danger">delete</button></form>';
        echo '</td></tr>';
    }
    echo '</table>';
    echo '<p class="hint">“install” deploys the cert onto the matching cPanel account\'s vhost via WHM. '
       . 'Downloads give you the raw PEM files to install anywhere.</p>';
}

/* ----------------------------- dispatch ----------------------------- */

render_header();
switch ($action) {
    case 'settings': view_settings(); break;
    case 'issue':    view_issue();    break;
    case 'certs':
    default:         view_certs();    break;
}
render_footer();
