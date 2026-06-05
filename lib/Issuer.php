<?php
/**
 * End-to-end certificate issuance / renewal orchestrator.
 *
 * Ties together AcmeClient (ACME protocol), Dns01 (Cloudflare TXT records via
 * CloudflareClient) and CertStore (key/CSR/storage). One public method, issue(),
 * runs the whole DNS-01 dance and always cleans up its challenge records — even
 * when issuance fails partway. Shared by the WHM UI, the cPanel UI, and the cron
 * renewer, so the issuance logic lives in exactly one place.
 *
 * The ACME account key is persisted (per CA) so every run reuses the same ACME
 * account. It is generated on first use.
 *
 * @license MIT
 */
class Issuer
{
    /** @var array CA presets: directory URL + whether EAB is required. */
    const CAS = [
        'le-prod'    => ['name' => "Let's Encrypt",          'dir' => AcmeClient::DIR_LE_PROD,    'eab' => false],
        'le-staging' => ["name" => "Let's Encrypt (staging)", 'dir' => AcmeClient::DIR_LE_STAGING, 'eab' => false],
        'zerossl'    => ['name' => 'ZeroSSL',                 'dir' => AcmeClient::DIR_ZEROSSL,    'eab' => true],
    ];

    /** @var CloudflareClient */ private $cf;
    /** @var CertStore */        private $store;
    /** @var string */           private $accountKeyDir;
    /** @var string|null */      private $iface;
    /** @var callable|null */    private $logger;

    /**
     * @param CloudflareClient $cf            for DNS-01 TXT records
     * @param CertStore        $store         where issued certs are saved
     * @param string           $accountKeyDir dir holding per-CA account keys
     * @param string|null      $iface         egress interface for ACME, or null
     * @param callable|null    $logger        fn(string $line) progress sink
     */
    public function __construct(CloudflareClient $cf, CertStore $store, $accountKeyDir, $iface = null, $logger = null)
    {
        $this->cf = $cf;
        $this->store = $store;
        $this->accountKeyDir = rtrim($accountKeyDir, '/');
        $this->iface = $iface;
        $this->logger = $logger;
    }

    private function log($line)
    {
        if ($this->logger) { call_user_func($this->logger, $line); }
    }

    /** Load (or create + persist) the RSA account key for a CA. */
    private function accountKey($caKey)
    {
        if (!is_dir($this->accountKeyDir)) { mkdir($this->accountKeyDir, 0700, true); }
        @chmod($this->accountKeyDir, 0700);
        $path = $this->accountKeyDir . '/' . $caKey . '.key';
        if (!is_file($path)) {
            file_put_contents($path, AcmeClient::generateAccountKey());
            @chmod($path, 0600);
            $this->log("Generated new ACME account key for $caKey.");
        }
        return (string) file_get_contents($path);
    }

    /**
     * Issue (or renew) a certificate for $domains.
     *
     * @param string[] $domains  domains/SANs (first is the CN); wildcards allowed
     * @param string   $caKey    one of array_keys(self::CAS)
     * @param array    $opts      ['keyType'=>'rsa'|'ec', 'email'=>?, 'eab'=>['kid'=>,'hmac'=>]]
     * @return array meta of the stored certificate
     */
    public function issue(array $domains, $caKey, array $opts = [])
    {
        if (!isset(self::CAS[$caKey])) {
            throw new Exception("Unknown CA '$caKey'.");
        }
        $ca = self::CAS[$caKey];
        $domains = array_values(array_unique(array_map('strtolower', array_map('trim', $domains))));
        if (!$domains) { throw new Exception('No domains given.'); }
        $this->validateDomains($domains);
        if ($ca['eab'] && empty($opts['eab']['kid'])) {
            throw new Exception(self::CAS[$caKey]['name'] . ' requires EAB credentials (configure them in Settings).');
        }

        $acme = new AcmeClient($ca['dir'], $this->accountKey($caKey), $this->iface);
        $dns  = new Dns01($this->cf);

        $this->log('Registering ACME account with ' . $ca['name'] . '…');
        $acme->register($opts['email'] ?? null, $opts['eab'] ?? null);

        $this->log('Creating order for: ' . implode(', ', $domains));
        $order = $acme->newOrder($domains);

        try {
            // 1. Publish a TXT record for every pending authorization.
            $challenges = [];
            foreach ($order['order']['authorizations'] as $authzUrl) {
                $authz = $acme->fetch($authzUrl);
                if (($authz['status'] ?? '') === 'valid') {
                    $this->log('  ' . ($authz['identifier']['value'] ?? '?') . ' already authorized.');
                    continue;
                }
                $c = $acme->dns01($authz);
                $c['authzUrl'] = $authzUrl;
                $dns->cleanupStale($c['recordName']);
                $this->log('  publishing ' . $c['recordName'] . ' TXT for ' . $c['domain']);
                $dns->publish($c['recordName'], $c['recordValue']);
                $challenges[] = $c;
            }

            // 2. Let Cloudflare's edge settle, then tell the CA to validate.
            if ($challenges) {
                $this->log('Waiting for DNS to propagate…');
                sleep(12);
                foreach ($challenges as $c) {
                    $acme->answerChallenge($c['url']);
                }
                foreach ($challenges as $c) {
                    $this->log('  validating ' . $c['domain'] . '…');
                    $acme->pollStatus($c['authzUrl'], 'authorization');
                }
            }

            // 3. CSR → finalize → poll order → download chain.
            $this->log('Generating key + CSR (' . ($opts['keyType'] ?? 'rsa') . ')…');
            $csr = $this->store->makeCsr($domains, $opts['keyType'] ?? 'rsa');

            $this->log('Finalizing order…');
            $finalized = $acme->finalize($order['order']['finalize'], $csr['csrDer']);

            $orderObj = $finalized;
            if (($orderObj['status'] ?? '') !== 'valid') {
                $orderObj = $acme->pollStatus($order['url'], 'order');
            }
            if (empty($orderObj['certificate'])) {
                throw new Exception('CA did not return a certificate URL.');
            }

            $this->log('Downloading certificate…');
            $fullchain = $acme->downloadCertificate($orderObj['certificate']);

            $meta = $this->store->save($domains, $csr['keyPem'], $fullchain, [
                'ca'       => $caKey,
                'ca_name'  => $ca['name'],
                'key_type' => $opts['keyType'] ?? 'rsa',
            ]);
            $this->log('Issued. Stored at ' . $meta);
            return $this->store->get(CertStore::slug($domains[0]));
        } finally {
            $this->log('Cleaning up challenge records…');
            $dns->cleanup();
        }
    }

    /** Reject obviously malformed names early (before any network calls). */
    private function validateDomains(array $domains)
    {
        foreach ($domains as $d) {
            $check = ltrim($d, '*.');
            if ($d === '' || strpos($d, ' ') !== false
                || !preg_match('/^([a-z0-9-]+\.)+[a-z]{2,}$/', $check)) {
                throw new Exception("Invalid domain: '$d'");
            }
            if (strpos($d, '*') !== false && strpos($d, '*.') !== 0) {
                throw new Exception("Wildcard must be the leftmost label: '$d'");
            }
        }
    }
}
