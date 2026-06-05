<?php
/**
 * Minimal pure-PHP ACME v2 (RFC 8555) client for the DNS-01 challenge.
 *
 * No external tools (no acme.sh / certbot). Uses only the openssl + curl
 * extensions bundled with cPanel's PHP. The account key is RSA-2048 and all
 * requests are signed with RS256 — chosen over ES256 deliberately so signing is
 * a single openssl_sign() call (PKCS#1 v1.5) with no DER→raw conversion, which
 * removes the most error-prone part of a hand-rolled ACME client.
 *
 * Like CloudflareClient, requests can be bound to a specific network interface
 * (CURLOPT_INTERFACE "if!<name>" => SO_BINDTODEVICE) so issuance works on
 * servers where the ACME CA endpoint is only reachable through a VPN/tunnel
 * (e.g. sanctioned networks where acme-v02.api.letsencrypt.org is blocked on the
 * default route). Interface binding needs root — WHM plugins run as root.
 *
 * Supported CAs: any ACME v2 directory. Let's Encrypt needs no external account.
 * ZeroSSL (and other EAB-gated CAs) are supported via External Account Binding
 * (HMAC) supplied to register().
 *
 * @license MIT
 */
class AcmeClient
{
    /** Well-known ACME directory URLs. */
    const DIR_LE_PROD    = 'https://acme-v02.api.letsencrypt.org/directory';
    const DIR_LE_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';
    const DIR_ZEROSSL    = 'https://acme.zerossl.com/v2/DV90';

    /** @var string ACME directory URL */
    private $directoryUrl;
    /** @var string|null egress interface, or null for default routing */
    private $iface;
    /** @var resource|OpenSSLAsymmetricKey RSA account private key */
    private $accountKey;
    /** @var array directory resource (newNonce, newAccount, newOrder, …) */
    private $dir = [];
    /** @var string|null most recent Replay-Nonce */
    private $nonce = null;
    /** @var string|null account URL (kid) once registered */
    private $kid = null;
    /** @var array cached JWK for the account key */
    private $jwk = [];

    /**
     * @param string $directoryUrl  ACME directory URL (see DIR_* constants)
     * @param string $accountKeyPem PEM of the RSA account key (use generateAccountKey())
     * @param string|null $iface    network interface to bind egress to, or null
     */
    public function __construct($directoryUrl, $accountKeyPem, $iface = null)
    {
        $this->directoryUrl = $directoryUrl;
        $this->iface = ($iface !== null && $iface !== '') ? $iface : null;
        $this->accountKey = openssl_pkey_get_private($accountKeyPem);
        if ($this->accountKey === false) {
            throw new Exception('Invalid ACME account key.');
        }
        $det = openssl_pkey_get_details($this->accountKey);
        if (empty($det['rsa'])) {
            throw new Exception('ACME account key must be RSA.');
        }
        // JWK member order is significant for the thumbprint (must be sorted: e,kty,n).
        $this->jwk = [
            'e'   => self::b64u($det['rsa']['e']),
            'kty' => 'RSA',
            'n'   => self::b64u($det['rsa']['n']),
        ];
    }

    /** Generate a fresh RSA-2048 account key (PEM). Caller stores it 0600. */
    public static function generateAccountKey()
    {
        $res = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => 2048,
        ]);
        if ($res === false) {
            throw new Exception('Failed to generate ACME account key: ' . openssl_error_string());
        }
        openssl_pkey_export($res, $pem);
        return $pem;
    }

    /* ------------------------------------------------------------------ *
     *  base64url + low-level HTTP
     * ------------------------------------------------------------------ */

    public static function b64u($bin)
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    public static function b64uDecode($s)
    {
        $s = strtr($s, '-_', '+/');
        $pad = strlen($s) % 4;
        if ($pad) { $s .= str_repeat('=', 4 - $pad); }
        return base64_decode($s);
    }

    /**
     * Raw HTTP request. Returns [int code, array headers (lowercased keys), string body].
     * @throws Exception on transport error.
     */
    private function http($method, $url, array $headers = [], $body = null)
    {
        $ch = curl_init($url);
        $respHeaders = [];
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT        => 45,
            CURLOPT_USERAGENT      => 'whm-cloudflare-ssl/1.0 (php-acme)',
            CURLOPT_NOBODY         => ($method === 'HEAD'),
            CURLOPT_HEADERFUNCTION => function ($c, $line) use (&$respHeaders) {
                $i = strpos($line, ':');
                if ($i !== false) {
                    $k = strtolower(trim(substr($line, 0, $i)));
                    $respHeaders[$k] = trim(substr($line, $i + 1));
                }
                return strlen($line);
            },
        ]);
        if ($this->iface !== null) {
            curl_setopt($ch, CURLOPT_INTERFACE, 'if!' . $this->iface);
        }
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $raw  = curl_exec($ch);
        $err  = curl_error($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false) {
            throw new Exception('Network error reaching ACME CA: ' . $err
                . ($this->iface ? " (via interface {$this->iface})" : ''));
        }
        // Capture a fresh nonce whenever the server hands one back.
        if (isset($respHeaders['replay-nonce'])) {
            $this->nonce = $respHeaders['replay-nonce'];
        }
        return [$code, $respHeaders, $raw];
    }

    /* ------------------------------------------------------------------ *
     *  ACME plumbing
     * ------------------------------------------------------------------ */

    private function directory()
    {
        if (!$this->dir) {
            list($code, $_h, $body) = $this->http('GET', $this->directoryUrl, ['Accept: application/json']);
            $this->dir = json_decode($body, true);
            if ($code >= 400 || !is_array($this->dir) || empty($this->dir['newNonce'])) {
                throw new Exception("Could not load ACME directory (HTTP $code).");
            }
        }
        return $this->dir;
    }

    private function nonce()
    {
        if ($this->nonce === null) {
            $dir = $this->directory();
            $this->http('HEAD', $dir['newNonce']);
            if ($this->nonce === null) {
                throw new Exception('ACME CA did not return a nonce.');
            }
        }
        return $this->nonce;
    }

    /** JWK SHA-256 thumbprint (base64url) — used for key authorizations. */
    public function thumbprint()
    {
        $json = '{"e":"' . $this->jwk['e'] . '","kty":"RSA","n":"' . $this->jwk['n'] . '"}';
        return self::b64u(hash('sha256', $json, true));
    }

    /**
     * Send a signed (JWS) ACME request and JSON-decode the reply.
     * $payload: array for a JSON body, '' for POST-as-GET, or null to omit.
     * Retries once on a badNonce. Returns [int code, array headers, mixed json|raw].
     */
    private function signed($url, $payload, $useJwk = false, $retry = true)
    {
        $protected = ['alg' => 'RS256', 'nonce' => $this->nonce(), 'url' => $url];
        if ($useJwk) { $protected['jwk'] = $this->jwk; }
        else         { $protected['kid'] = $this->kid; }

        $protected64 = self::b64u(json_encode($protected));
        $payload64   = ($payload === '') ? '' : self::b64u(json_encode($payload));

        openssl_sign($protected64 . '.' . $payload64, $sig, $this->accountKey, OPENSSL_ALGO_SHA256);
        $jws = json_encode([
            'protected' => $protected64,
            'payload'   => $payload64,
            'signature' => self::b64u($sig),
        ]);

        list($code, $headers, $body) = $this->http('POST', $url, [
            'Content-Type: application/jose+json',
            'Accept: application/json',
        ], $jws);

        $json = json_decode($body, true);
        if ($code >= 400) {
            $type = is_array($json) && isset($json['type']) ? $json['type'] : '';
            if ($retry && strpos($type, 'badNonce') !== false) {
                return $this->signed($url, $payload, $useJwk, false);
            }
            $detail = is_array($json) && isset($json['detail']) ? $json['detail'] : "ACME error (HTTP $code).";
            // Surface sub-problems (per-identifier failures) when present.
            if (is_array($json) && !empty($json['subproblems'])) {
                foreach ($json['subproblems'] as $sp) {
                    if (isset($sp['detail'])) { $detail .= ' · ' . $sp['detail']; }
                }
            }
            throw new Exception($detail);
        }
        return [$code, $headers, $json !== null ? $json : $body];
    }

    /* ------------------------------------------------------------------ *
     *  Public ACME operations
     * ------------------------------------------------------------------ */

    /**
     * Register (or look up) the ACME account. Idempotent: onlyReturnExisting is
     * not used, so the CA returns the existing account for a known key.
     *
     * @param string|null $email contact email, or null
     * @param array|null  $eab   ['kid'=>..., 'hmac'=>base64url] for EAB CAs (ZeroSSL)
     * @return string account URL (kid)
     */
    public function register($email = null, $eab = null)
    {
        $dir = $this->directory();
        $payload = ['termsOfServiceAgreed' => true];
        if ($email) { $payload['contact'] = ['mailto:' . $email]; }
        if ($eab && !empty($eab['kid']) && !empty($eab['hmac'])) {
            $payload['externalAccountBinding'] = $this->eabBinding($dir['newAccount'], $eab);
        }

        list($_code, $headers, $_json) = $this->signed($dir['newAccount'], $payload, true);
        if (empty($headers['location'])) {
            throw new Exception('ACME CA did not return an account URL.');
        }
        $this->kid = $headers['location'];
        return $this->kid;
    }

    /** Build the External Account Binding JWS (HS256) for EAB-gated CAs. */
    private function eabBinding($newAccountUrl, $eab)
    {
        $protected = self::b64u(json_encode([
            'alg' => 'HS256', 'kid' => $eab['kid'], 'url' => $newAccountUrl,
        ]));
        $payload = self::b64u(json_encode($this->jwk));
        $key = self::b64uDecode($eab['hmac']);
        $sig = self::b64u(hash_hmac('sha256', $protected . '.' . $payload, $key, true));
        return ['protected' => $protected, 'payload' => $payload, 'signature' => $sig];
    }

    /**
     * Create a new order for the given DNS identifiers (may include wildcards).
     * @return array ['url'=>orderUrl, 'order'=>orderObject]
     */
    public function newOrder(array $domains)
    {
        $dir = $this->directory();
        $identifiers = [];
        foreach ($domains as $d) {
            $identifiers[] = ['type' => 'dns', 'value' => $d];
        }
        list($_code, $headers, $order) = $this->signed($dir['newOrder'], ['identifiers' => $identifiers], false);
        if (empty($headers['location'])) {
            throw new Exception('ACME CA did not return an order URL.');
        }
        return ['url' => $headers['location'], 'order' => $order];
    }

    /** Fetch an authorization (or order/challenge) resource via POST-as-GET. */
    public function fetch($url)
    {
        list($_code, $_headers, $json) = $this->signed($url, '', false);
        return $json;
    }

    /**
     * Extract the dns-01 challenge from an authorization object.
     * @return array ['domain'=>fqdn, 'wildcard'=>bool, 'url'=>chalUrl,
     *                'recordName'=>_acme-challenge fqdn, 'recordValue'=>TXT value]
     */
    public function dns01($authz)
    {
        $chal = null;
        foreach ($authz['challenges'] as $c) {
            if ($c['type'] === 'dns-01') { $chal = $c; break; }
        }
        if (!$chal) {
            throw new Exception('No dns-01 challenge offered for ' . ($authz['identifier']['value'] ?? '?'));
        }
        $domain   = $authz['identifier']['value'];
        $keyAuth  = $chal['token'] . '.' . $this->thumbprint();
        $txtValue = self::b64u(hash('sha256', $keyAuth, true));
        return [
            'domain'      => $domain,
            'wildcard'    => !empty($authz['wildcard']),
            'url'         => $chal['url'],
            'recordName'  => '_acme-challenge.' . $domain,
            'recordValue' => $txtValue,
        ];
    }

    /** Tell the CA a dns-01 challenge is ready to be validated. */
    public function answerChallenge($chalUrl)
    {
        // Empty JSON object payload {} signals "I'm ready".
        return $this->signed($chalUrl, new stdClass(), false);
    }

    /**
     * Poll a resource URL until its status leaves $pending. Returns the final
     * object. Throws on 'invalid' or timeout.
     */
    public function pollStatus($url, $what = 'authorization', $maxWait = 120)
    {
        $waited = 0;
        $delay = 3;
        while ($waited < $maxWait) {
            $obj = $this->fetch($url);
            $status = $obj['status'] ?? '';
            if ($status === 'valid') { return $obj; }
            if ($status === 'invalid') {
                $err = '';
                if (!empty($obj['challenges'])) {
                    foreach ($obj['challenges'] as $c) {
                        if (isset($c['error']['detail'])) { $err = $c['error']['detail']; }
                    }
                }
                if (!$err && isset($obj['error']['detail'])) { $err = $obj['error']['detail']; }
                throw new Exception("ACME $what failed" . ($err ? ": $err" : '.'));
            }
            sleep($delay);
            $waited += $delay;
            if ($delay < 8) { $delay++; }
        }
        throw new Exception("Timed out waiting for ACME $what to validate.");
    }

    /** Finalize the order with a DER-encoded CSR (string). */
    public function finalize($finalizeUrl, $csrDer)
    {
        list($_c, $_h, $order) = $this->signed($finalizeUrl, ['csr' => self::b64u($csrDer)], false);
        return $order;
    }

    /** Download the issued certificate chain (PEM) via POST-as-GET. */
    public function downloadCertificate($certUrl)
    {
        list($_code, $_headers, $body) = $this->signed($certUrl, '', false);
        // POST-as-GET on the certificate URL returns PEM, not JSON.
        return is_string($body) ? $body : '';
    }
}
