<?php
/**
 * cPanel Cloudflare SSL — issue Let's Encrypt / ZeroSSL certificates for YOUR
 * OWN domains from inside cPanel, using the Cloudflare DNS-01 challenge, and
 * install them onto your own vhosts.
 *
 * Per-user (LiveAPI) counterpart to the WHM plugin. The ".live.php" extension
 * makes cpsrvd run this AS the logged-in cPanel user, so isolation is natural:
 * you supply your own scoped Cloudflare token (or reuse the one the Cloudflare
 * DNS cPanel plugin already stored in your home dir), and you can only ever
 * touch the zones that token grants.
 *
 * Differences from whm/index.php, kept minimal so the two stay in sync:
 *   - CONFIG_DIR is $HOME/.cloudflare-ssl; the reused DNS token is $HOME/.cloudflare.
 *   - No egress-interface binding (needs root). Reaching the ACME CA +
 *     api.cloudflare.com is the host administrator's routing responsibility.
 *   - Install uses UAPI SSL::install_ssl (runs as the user) instead of whmapi1.
 *   - Renders inside cPanel chrome via LiveAPI header()/footer().
 *
 * @license MIT
 */

require_once '/usr/local/cpanel/php/cpanel.php';
require __DIR__ . '/lib/SslContext.php';

set_time_limit(0);

$cpanel = new CPANEL();

function home_dir($cpanel) {
    $home = getenv('HOME');
    if ($home === false || $home === '') {
        $home = trim((string) $cpanel->cpanelprint('$homedir'));
    }
    return rtrim($home, '/');
}

define('CONFIG_DIR',      home_dir($cpanel) . '/.cloudflare-ssl');
define('DNS_TOKEN_FILE',  home_dir($cpanel) . '/.cloudflare/token');
define('DNS_CONFIG_FILE', home_dir($cpanel) . '/.cloudflare/config.json');
define('CSRF_FILE',       CONFIG_DIR . '/csrf.secret');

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
function csrf_token() { return hash_hmac('sha256', 'cpanel-cf-ssl', csrf_secret()); }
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

// allowInterface=false — a per-user plugin can't bind a network device.
$ctx = new SslContext(CONFIG_DIR, DNS_TOKEN_FILE, DNS_CONFIG_FILE, false);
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

/* ----------------------------- install helper ----------------------------- */

/** Install a cert for the current user via UAPI SSL::install_ssl. */
function install_user_ssl($cpanel, $domain, $cert, $key, $cabundle) {
    $res = $cpanel->uapi('SSL', 'install_ssl', [
        'domain'   => $domain,
        'cert'     => $cert,
        'key'      => $key,
        'cabundle' => $cabundle,
    ]);
    $r = $res['cpanelresult']['result'] ?? null;
    if (!is_array($r) || empty($r['status'])) {
        $errs = $r['errors'] ?? ($res['cpanelresult']['error'] ?? ['Unknown install error.']);
        throw new Exception(is_array($errs) ? implode('; ', $errs) : (string) $errs);
    }
    $msgs = $r['messages'] ?? [];
    return is_array($msgs) && $msgs ? implode('; ', $msgs) : 'Installed.';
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
                'eab_kid'   => trim($_POST['eab_kid'] ?? ''),
                'eab_hmac'  => trim($_POST['eab_hmac'] ?? ''),
                'autorenew' => !empty($_POST['autorenew']),
            ]);
            $config = $ctx->config();
            $ctx->cloudflare()->verifyToken();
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
            $domain = ltrim($_POST['domain'] ?? ($meta['domains'][0] ?? ''), '*.');
            $msg = install_user_ssl($cpanel, $domain,
                $ctx->store()->read($slug, 'cert.pem'),
                $ctx->store()->read($slug, 'key.pem'),
                $ctx->store()->read($slug, 'chain.pem'));
            flash_ok('Installed onto ' . h($domain) . ': ' . h($msg));
            $action = 'certs';
        } elseif ($do === 'delete') {
            $ctx->store()->delete(basename($_POST['slug'] ?? ''));
            flash_ok('Certificate removed from your local store.');
            $action = 'certs';
        }
    } catch (Exception $e) {
        flash_err($e->getMessage());
        if ($do === 'save_settings') { $action = 'settings'; }
        elseif ($do === 'issue')     { $action = 'issue'; }
    }
}

/* ----------------------------- views ----------------------------- */

function asset_base() {
    $self = $_SERVER['SCRIPT_NAME'] ?? '/frontend/jupiter/cloudflare_ssl/index.live.php';
    return rtrim(str_replace('\\', '/', dirname($self)), '/');
}

function render_header() {
    global $FLASH, $ctx, $cpanel;
    print $cpanel->header('Cloudflare SSL');
    $base = asset_base();
    echo '<link rel="stylesheet" href="' . h($base) . '/assets/style.css">';
    echo '<div class="wrap">';
    echo '<header><h1>🔒 Cloudflare SSL</h1><nav>';
    echo '<a href="?action=certs">Certificates</a> <a href="?action=issue">Issue</a> <a href="?action=settings">Settings</a>';
    echo '</nav></header>';
    if ($FLASH['ok'])  { echo '<div class="flash ok">'  . h($FLASH['ok'])  . '</div>'; }
    if ($FLASH['err']) { echo '<div class="flash err">' . h($FLASH['err']) . '</div>'; }
    if ($FLASH['log']) {
        echo '<pre class="card mono log">' . h(implode("\n", $FLASH['log'])) . '</pre>';
    }
    if ($ctx->tokenSource() === 'none' && ($_GET['action'] ?? '') !== 'settings') {
        echo '<div class="flash err">No Cloudflare API token available. <a href="?action=settings">Add one in Settings</a>.</div>';
    }
}

function render_footer() {
    global $cpanel;
    echo '<footer>cpanel-cloudflare-ssl · ACME DNS-01 · your scoped token · egress: host-managed</footer>';
    echo '</div>';
    print $cpanel->footer();
    $cpanel->end();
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
                  : ($dns ? 'leave blank to reuse your Cloudflare DNS plugin token' : 'paste your token')) . '">';
    if (!$hasOwn && $dns) {
        echo '<p class="hint">Currently reusing your <b>Cloudflare DNS</b> plugin token. Paste one here only to override it.</p>';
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

    echo '<label>Contact email <span class="hint">(optional)</span></label>';
    echo '<input type="text" name="email" value="' . h($config['email']) . '" placeholder="you@example.com">';

    echo '<label>ZeroSSL EAB Key ID <span class="hint">(only for ZeroSSL)</span></label>';
    echo '<input type="text" name="eab_kid" value="' . h($config['eab_kid']) . '" placeholder="EAB kid">';
    echo '<label>ZeroSSL EAB HMAC Key</label>';
    echo '<input type="password" name="eab_hmac" autocomplete="off" placeholder="'
       . ($config['eab_hmac'] ? '•••••••• (leave blank to keep current)' : 'EAB HMAC key') . '">';

    echo '<label class="chk"><input type="checkbox" name="autorenew"' . ($config['autorenew'] ? ' checked' : '')
       . '> Auto-renew certificates nearing expiry (if the host runs the renew cron)</label>';

    echo '<button type="submit">Save &amp; verify</button></form>';
    echo '<p class="hint">Your token is stored privately under your home directory and is never shared with other accounts '
       . 'or with the server administrator. Use the <b>staging</b> CA to test safely.</p>';
}

function view_issue() {
    global $config;
    echo '<h2>Issue a certificate</h2>';
    echo '<form method="post" class="card">' . csrf_field();
    echo '<input type="hidden" name="do" value="issue">';
    echo '<label>Domains <span class="hint">(one per line or space/comma separated; wildcards like '
       . '<span class="mono">*.example.com</span> allowed — all go on one cert)</span></label>';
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
        echo '<form method="post" class="inline" onsubmit="return confirm(\'Install this cert onto ' . h($primary) . '?\')">'
           . csrf_field() . '<input type="hidden" name="do" value="install"><input type="hidden" name="slug" value="' . h($slug) . '">'
           . '<input type="hidden" name="domain" value="' . h($primary) . '"><button class="btn">install</button></form>';
        foreach (['fullchain.pem' => 'fullchain', 'key.pem' => 'key'] as $f => $lbl) {
            echo ' <a class="btn ghost" href="?action=download&slug=' . h($slug) . '&file=' . $f . '">' . $lbl . '</a>';
        }
        echo ' <form method="post" class="inline" onsubmit="return confirm(\'Remove this cert from your local store?\')">'
           . csrf_field() . '<input type="hidden" name="do" value="delete"><input type="hidden" name="slug" value="' . h($slug)
           . '"><button class="btn danger">delete</button></form>';
        echo '</td></tr>';
    }
    echo '</table>';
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
