<?php
/**
 * DNS-01 challenge provisioning on Cloudflare.
 *
 * Bridges AcmeClient (which says "publish this TXT") and CloudflareClient (which
 * actually writes records). Resolves which Cloudflare zone owns a name by
 * walking up the labels — so a challenge for sub.example.com, *.example.com, or
 * example.com all map to the correct zone even when the token can see many
 * zones. Tracks every record it creates so it can clean them all up afterwards,
 * even if issuance fails partway.
 *
 * @license MIT
 */
class Dns01
{
    /** @var CloudflareClient */
    private $cf;
    /** @var array<string,string> domain-suffix => zoneId, memoised */
    private $zoneCache = [];
    /** @var array<int,array{zoneId:string,recordId:string}> records we created */
    private $created = [];

    public function __construct(CloudflareClient $cf)
    {
        $this->cf = $cf;
    }

    /**
     * Find the Cloudflare zone id that is authoritative for $fqdn by trying the
     * name and each parent suffix (a.b.example.com → b.example.com → example.com).
     * @throws Exception when no visible zone matches.
     */
    public function zoneIdFor($fqdn)
    {
        $name = ltrim($fqdn, '*.');           // wildcards live in the base zone
        $labels = explode('.', $name);
        for ($i = 0; $i < count($labels) - 1; $i++) {
            $candidate = implode('.', array_slice($labels, $i));
            if (isset($this->zoneCache[$candidate])) {
                return $this->zoneCache[$candidate];
            }
            $id = $this->cf->zoneIdForName($candidate);
            if ($id !== null) {
                $this->zoneCache[$candidate] = $id;
                return $id;
            }
        }
        throw new Exception("No Cloudflare zone found for '$fqdn' (is the domain on this token's account?).");
    }

    /**
     * Publish a TXT record for a challenge. Records sharing a name (apex +
     * wildcard both use _acme-challenge.example.com) coexist as separate TXT
     * values — Cloudflare allows multiple TXT records with the same name.
     */
    public function publish($recordName, $recordValue)
    {
        $zoneId = $this->zoneIdFor($recordName);
        $res = $this->cf->createRecord($zoneId, [
            'type'    => 'TXT',
            'name'    => $recordName,
            'content' => $recordValue,
            'ttl'     => 60,
        ]);
        $this->created[] = ['zoneId' => $zoneId, 'recordId' => $res['result']['id']];
    }

    /**
     * Best-effort: also delete any stale _acme-challenge TXT records left over
     * from a previous interrupted run, so duplicates don't accumulate.
     */
    public function cleanupStale($recordName)
    {
        try {
            $zoneId = $this->zoneIdFor($recordName);
            foreach ($this->cf->listRecords($zoneId) as $r) {
                if (($r['type'] ?? '') === 'TXT' && rtrim($r['name'], '.') === rtrim($recordName, '.')) {
                    try { $this->cf->deleteRecord($zoneId, $r['id']); } catch (Exception $e) { /* ignore */ }
                }
            }
        } catch (Exception $e) {
            // Non-fatal: stale cleanup is opportunistic.
        }
    }

    /** Remove every TXT record this instance created. Safe to call on failure. */
    public function cleanup()
    {
        foreach ($this->created as $rec) {
            try { $this->cf->deleteRecord($rec['zoneId'], $rec['recordId']); } catch (Exception $e) { /* ignore */ }
        }
        $this->created = [];
    }
}
