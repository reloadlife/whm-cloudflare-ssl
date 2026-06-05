<?php
/**
 * Minimal Cloudflare API v4 client for DNS management.
 *
 * Supports binding outbound requests to a specific network interface
 * (CURLOPT_INTERFACE with "if!<name>" => SO_BINDTODEVICE) so the plugin
 * works on servers where api.cloudflare.com is only reachable through a
 * VPN/tunnel interface (e.g. sanctioned networks). Requires root for
 * interface binding — WHM plugins run as root, so that's fine.
 *
 * @license MIT
 */
class CloudflareClient
{
    /** @var string */
    private $token;
    /** @var string|null interface name to bind egress to, or null for default routing */
    private $iface;
    /** @var string */
    private $base = 'https://api.cloudflare.com/client/v4';

    public function __construct($token, $iface = null)
    {
        $this->token = trim($token);
        $this->iface = ($iface !== null && $iface !== '') ? $iface : null;
    }

    /**
     * @throws Exception on network or API error
     * @return array decoded JSON response
     */
    private function request($method, $path, $body = null)
    {
        $ch = curl_init($this->base . $path);
        $headers = [
            'Authorization: Bearer ' . $this->token,
            'Content-Type: application/json',
            'Accept: application/json',
        ];
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_CONNECTTIMEOUT => 15,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_USERAGENT      => 'whm-cloudflare-dns/1.0',
        ]);
        if ($this->iface !== null) {
            // "if!" forces bind-to-device (SO_BINDTODEVICE), not just source IP.
            curl_setopt($ch, CURLOPT_INTERFACE, 'if!' . $this->iface);
        }
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body));
        }

        $raw  = curl_exec($ch);
        $err  = curl_error($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($raw === false) {
            throw new Exception('Network error reaching Cloudflare API: ' . $err
                . ($this->iface ? " (via interface {$this->iface})" : ''));
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            throw new Exception("Invalid Cloudflare response (HTTP $code).");
        }
        if (empty($data['success'])) {
            $msg = isset($data['errors'][0]['message'])
                ? $data['errors'][0]['message']
                : "Cloudflare API error (HTTP $code).";
            throw new Exception($msg);
        }
        return $data;
    }

    /** Verify the token is valid + active. */
    public function verifyToken()
    {
        return $this->request('GET', '/user/tokens/verify');
    }

    /** List zones the token can see (paginated, returns all). */
    public function listZones()
    {
        $zones = [];
        $page = 1;
        do {
            $r = $this->request('GET', "/zones?per_page=50&page=$page");
            $zones = array_merge($zones, $r['result']);
            $total = isset($r['result_info']['total_pages']) ? (int) $r['result_info']['total_pages'] : 1;
            $page++;
        } while ($page <= $total);
        return $zones;
    }

    /** Find a zone id by exact domain name (returns null if not found). */
    public function zoneIdForName($name)
    {
        $r = $this->request('GET', '/zones?name=' . urlencode($name));
        return isset($r['result'][0]['id']) ? $r['result'][0]['id'] : null;
    }

    public function listRecords($zoneId)
    {
        $records = [];
        $page = 1;
        do {
            $r = $this->request('GET', "/zones/$zoneId/dns_records?per_page=100&page=$page");
            $records = array_merge($records, $r['result']);
            $total = isset($r['result_info']['total_pages']) ? (int) $r['result_info']['total_pages'] : 1;
            $page++;
        } while ($page <= $total);
        return $records;
    }

    public function createRecord($zoneId, array $rec)
    {
        return $this->request('POST', "/zones/$zoneId/dns_records", $rec);
    }

    public function updateRecord($zoneId, $recId, array $rec)
    {
        return $this->request('PUT', "/zones/$zoneId/dns_records/$recId", $rec);
    }

    public function deleteRecord($zoneId, $recId)
    {
        return $this->request('DELETE', "/zones/$zoneId/dns_records/$recId");
    }
}
