<?php
/**
 * Certificate key + CSR generation and on-disk storage.
 *
 * Generates the certificate's own key pair (separate from the ACME account
 * key) and a CSR carrying every requested domain as a SubjectAltName, then
 * stores the issued material under a per-certificate directory:
 *
 *   <base>/certs/<slug>/
 *     key.pem        private key (0600)
 *     cert.pem       leaf certificate
 *     chain.pem      intermediate chain
 *     fullchain.pem  leaf + chain
 *     meta.json      { domains, ca, key_type, issued_at, expires_at }
 *
 * The <slug> is derived from the primary domain so re-issuing the same cert
 * overwrites in place (renewal-friendly).
 *
 * @license MIT
 */
class CertStore
{
    /** @var string base data dir (…/certs lives under here) */
    private $base;

    public function __construct($baseDir)
    {
        $this->base = rtrim($baseDir, '/');
    }

    private function certsDir() { return $this->base . '/certs'; }

    /** Filesystem-safe id for a primary domain ("*.x.com" → "wildcard.x.com"). */
    public static function slug($primaryDomain)
    {
        $s = strtolower($primaryDomain);
        $s = str_replace('*.', 'wildcard.', $s);
        $s = preg_replace('/[^a-z0-9._-]/', '_', $s);
        return $s;
    }

    /**
     * Generate a key pair + CSR for the given domains.
     * @param string[] $domains  first entry is the CN; all become SANs
     * @param string   $keyType  'rsa' (2048) or 'ec' (P-256)
     * @return array ['keyPem'=>..., 'csrDer'=>...]
     */
    public function makeCsr(array $domains, $keyType = 'rsa')
    {
        // A throwaway openssl.cnf carrying the SAN list — openssl_csr_new reads
        // SAN only from a config file's req_extensions, not from the DN array.
        $san = [];
        foreach ($domains as $d) { $san[] = 'DNS:' . $d; }
        $conf = "[req]\ndistinguished_name=dn\nreq_extensions=v3_req\nprompt=no\n"
              . "[dn]\nCN=" . substr($domains[0], 0, 64) . "\n"
              . "[v3_req]\nsubjectAltName=" . implode(',', $san) . "\n";

        $tmp = tempnam(sys_get_temp_dir(), 'cfssl_cnf_');
        file_put_contents($tmp, $conf);

        try {
            // Key generation/export use the system openssl defaults — passing the
            // minimal SAN-only cnf here can break export on some openssl builds.
            // The custom cnf is given ONLY to openssl_csr_new, which needs it for
            // the subjectAltName req_extensions.
            if ($keyType === 'ec') {
                $keyArgs = ['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1'];
            } else {
                $keyArgs = ['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048];
            }
            $pkey = openssl_pkey_new($keyArgs);
            if ($pkey === false) {
                throw new Exception('Failed to generate certificate key: ' . openssl_error_string());
            }

            $csr = openssl_csr_new(['commonName' => substr($domains[0], 0, 64)], $pkey, [
                'config'         => $tmp,
                'digest_alg'     => 'sha256',
                'req_extensions' => 'v3_req',
            ]);
            if ($csr === false) {
                throw new Exception('Failed to generate CSR: ' . openssl_error_string());
            }

            openssl_csr_export($csr, $csrPem);
            openssl_pkey_export($pkey, $keyPem);
        } finally {
            @unlink($tmp);
        }

        return ['keyPem' => $keyPem, 'csrDer' => self::pemToDer($csrPem, 'CERTIFICATE REQUEST')];
    }

    /** Strip PEM armor for a given label and base64-decode to DER. */
    public static function pemToDer($pem, $label)
    {
        $pem = preg_replace('/-----BEGIN ' . $label . '-----|-----END ' . $label . '-----|\s+/', '', $pem);
        return base64_decode($pem);
    }

    /** Split a full PEM chain into [leaf, intermediates]. */
    public static function splitChain($fullchainPem)
    {
        if (!preg_match_all('/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s', $fullchainPem, $m)) {
            throw new Exception('No certificates found in ACME response.');
        }
        $certs = $m[0];
        $leaf  = array_shift($certs);
        return [trim($leaf) . "\n", $certs ? implode("\n", array_map('trim', $certs)) . "\n" : ''];
    }

    /**
     * Persist an issued certificate. Returns the directory it was written to.
     * @param array $meta extra metadata (ca, key_type, …)
     */
    public function save(array $domains, $keyPem, $fullchainPem, array $meta = [])
    {
        list($leaf, $chain) = self::splitChain($fullchainPem);
        $dir = $this->certsDir() . '/' . self::slug($domains[0]);
        if (!is_dir($dir)) { mkdir($dir, 0700, true); }
        @chmod($this->certsDir(), 0700);

        $expires = self::certExpiry($leaf);
        $meta = array_merge([
            'domains'    => $domains,
            'issued_at'  => gmdate('c'),
            'expires_at' => $expires ? gmdate('c', $expires) : null,
        ], $meta);

        file_put_contents("$dir/key.pem", $keyPem);
        file_put_contents("$dir/cert.pem", $leaf);
        file_put_contents("$dir/chain.pem", $chain);
        file_put_contents("$dir/fullchain.pem", $fullchainPem);
        file_put_contents("$dir/meta.json", json_encode($meta, JSON_PRETTY_PRINT));
        @chmod("$dir/key.pem", 0600);
        foreach (['cert.pem', 'chain.pem', 'fullchain.pem', 'meta.json'] as $f) { @chmod("$dir/$f", 0600); }

        return $dir;
    }

    /** UNIX expiry timestamp of a leaf cert PEM, or null. */
    public static function certExpiry($leafPem)
    {
        $info = @openssl_x509_parse($leafPem);
        return ($info && isset($info['validTo_time_t'])) ? (int) $info['validTo_time_t'] : null;
    }

    /** List stored certs as [slug => meta(+paths)], newest expiry first. */
    public function listCerts()
    {
        $out = [];
        $dir = $this->certsDir();
        if (!is_dir($dir)) { return $out; }
        foreach (scandir($dir) as $slug) {
            if ($slug === '.' || $slug === '..') { continue; }
            $metaFile = "$dir/$slug/meta.json";
            if (!is_file($metaFile)) { continue; }
            $meta = json_decode((string) file_get_contents($metaFile), true) ?: [];
            $meta['slug'] = $slug;
            $meta['dir']  = "$dir/$slug";
            $out[$slug] = $meta;
        }
        uasort($out, function ($a, $b) {
            return strcmp($a['expires_at'] ?? '', $b['expires_at'] ?? '');
        });
        return $out;
    }

    public function get($slug)
    {
        $metaFile = $this->certsDir() . '/' . $slug . '/meta.json';
        if (!is_file($metaFile)) { return null; }
        $meta = json_decode((string) file_get_contents($metaFile), true) ?: [];
        $meta['slug'] = $slug;
        $meta['dir']  = $this->certsDir() . '/' . $slug;
        return $meta;
    }

    public function read($slug, $file)
    {
        $path = $this->certsDir() . '/' . $slug . '/' . $file;
        return is_file($path) ? (string) file_get_contents($path) : null;
    }

    public function delete($slug)
    {
        $dir = $this->certsDir() . '/' . basename($slug);
        if (!is_dir($dir)) { return; }
        foreach (scandir($dir) as $f) {
            if ($f !== '.' && $f !== '..') { @unlink("$dir/$f"); }
        }
        @rmdir($dir);
    }
}
