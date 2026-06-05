<?php
/**
 * Shared bootstrap for the SSL plugin: config + token loading and object wiring.
 *
 * Used by the WHM UI, the cPanel UI, and the cron renewer so that token reuse,
 * config shape, egress-interface fallback, and dependency wiring live in exactly
 * one place.
 *
 * Token reuse: the DNS-01 challenge needs the same Cloudflare scope the
 * companion whm-cloudflare-dns plugin already stores. So we read that plugin's
 * token by default and only fall back to our own Settings token if it is set.
 *
 * Interface fallback (WHM only): if our config doesn't pin an egress interface,
 * we inherit the DNS plugin's, so ACME + Cloudflare calls take the same tunnel
 * the admin already configured. The cPanel context disables interface binding
 * entirely (needs root).
 *
 * @license MIT
 */
require_once __DIR__ . '/CloudflareClient.php';
require_once __DIR__ . '/AcmeClient.php';
require_once __DIR__ . '/Dns01.php';
require_once __DIR__ . '/CertStore.php';
require_once __DIR__ . '/CpanelSsl.php';
require_once __DIR__ . '/Issuer.php';

class SslContext
{
    /** @var string our config/data dir */            private $dir;
    /** @var string our own (optional) token file */  private $tokenFile;
    /** @var string companion DNS plugin token file */ private $dnsTokenFile;
    /** @var string companion DNS plugin config file */private $dnsConfigFile;
    /** @var bool whether egress-interface binding is allowed (WHM yes, cPanel no) */
    private $allowInterface;
    /** @var array */ private $config;

    public function __construct($dir, $dnsTokenFile, $dnsConfigFile, $allowInterface = true)
    {
        $this->dir            = rtrim($dir, '/');
        $this->tokenFile      = $this->dir . '/token';
        $this->dnsTokenFile   = $dnsTokenFile;
        $this->dnsConfigFile  = $dnsConfigFile;
        $this->allowInterface = $allowInterface;
        $this->ensureDir();
        $this->config = $this->loadConfig();
    }

    /* --------------------------- paths / fs --------------------------- */

    public function dir() { return $this->dir; }

    private function ensureDir()
    {
        if (!is_dir($this->dir)) { @mkdir($this->dir, 0700, true); }
        @chmod($this->dir, 0700);
    }

    /* ---------------------------- config ----------------------------- */

    public function defaults()
    {
        return [
            'ca'        => 'le-prod',
            'key_type'  => 'rsa',
            'email'     => '',
            'interface' => '',     // blank => inherit DNS plugin's (WHM only)
            'eab_kid'   => '',
            'eab_hmac'  => '',
            'autorenew' => true,
        ];
    }

    public function loadConfig()
    {
        $cfg = $this->defaults();
        $file = $this->dir . '/config.json';
        if (is_file($file)) {
            $j = json_decode((string) file_get_contents($file), true);
            if (is_array($j)) { $cfg = array_merge($cfg, $j); }
        }
        return $cfg;
    }

    public function config() { return $this->config; }

    public function saveConfig(array $cfg)
    {
        $this->ensureDir();
        $merged = array_merge($this->defaults(), $cfg);
        file_put_contents($this->dir . '/config.json', json_encode($merged, JSON_PRETTY_PRINT));
        @chmod($this->dir . '/config.json', 0600);
        $this->config = $merged;
    }

    /* ----------------------------- token ----------------------------- */

    /** Our own token, if the admin/user set one here (else ''). */
    public function ownToken()
    {
        return is_file($this->tokenFile) ? trim((string) file_get_contents($this->tokenFile)) : '';
    }

    public function saveToken($t)
    {
        $this->ensureDir();
        file_put_contents($this->tokenFile, trim($t));
        @chmod($this->tokenFile, 0600);
    }

    /** DNS plugin's token, if present (else ''). */
    public function dnsToken()
    {
        return is_file($this->dnsTokenFile) ? trim((string) file_get_contents($this->dnsTokenFile)) : '';
    }

    /** The token we will actually use: own overrides DNS plugin's. */
    public function token()
    {
        $own = $this->ownToken();
        return $own !== '' ? $own : $this->dnsToken();
    }

    /** Where the active token came from, for the UI ('own' | 'dns' | 'none'). */
    public function tokenSource()
    {
        if ($this->ownToken() !== '') { return 'own'; }
        if ($this->dnsToken() !== '') { return 'dns'; }
        return 'none';
    }

    /* --------------------------- interface --------------------------- */

    /** Egress interface to bind (or null): our config, else DNS plugin's. */
    public function iface()
    {
        if (!$this->allowInterface) { return null; }
        if (!empty($this->config['interface'])) { return $this->config['interface']; }
        if (is_file($this->dnsConfigFile)) {
            $j = json_decode((string) file_get_contents($this->dnsConfigFile), true);
            if (is_array($j) && !empty($j['interface'])) { return $j['interface']; }
        }
        return null;
    }

    /* --------------------------- wiring ------------------------------ */

    public function cloudflare()
    {
        $token = $this->token();
        if ($token === '') { throw new Exception('No Cloudflare API token configured.'); }
        return new CloudflareClient($token, $this->iface());
    }

    public function store() { return new CertStore($this->dir); }

    public function issuer($logger = null)
    {
        return new Issuer($this->cloudflare(), $this->store(), $this->dir . '/account', $this->iface(), $logger);
    }

    /** EAB credentials array for the configured CA, or null. */
    public function eab()
    {
        if (!empty($this->config['eab_kid']) && !empty($this->config['eab_hmac'])) {
            return ['kid' => $this->config['eab_kid'], 'hmac' => $this->config['eab_hmac']];
        }
        return null;
    }

    /** Options array for Issuer::issue() built from current config. */
    public function issueOpts()
    {
        return [
            'keyType' => $this->config['key_type'],
            'email'   => $this->config['email'] ?: null,
            'eab'     => $this->eab(),
        ];
    }
}
