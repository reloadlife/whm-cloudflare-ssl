<?php
/**
 * Install an issued certificate into cPanel's SSL store so a vhost actually
 * serves it.
 *
 * WHM (root) side uses `whmapi1 installssl`, which finds the cPanel account that
 * owns the domain and installs the cert onto its vhost. PEM blobs (with their
 * newlines) are passed as single shell-quoted arguments via escapeshellarg.
 *
 * The cPanel (per-user) side does NOT use this class — it calls UAPI
 * SSL::install_ssl through LiveAPI ($cpanel->uapi) directly, because the running
 * process is already the user and LiveAPI passes arrays cleanly.
 *
 * @license MIT
 */
class CpanelSsl
{
    const WHMAPI1 = '/usr/local/cpanel/bin/whmapi1';

    /**
     * Install a cert onto the vhost for $domain (WHM/root context).
     * @throws Exception with the API's error message on failure.
     */
    public static function installWhm($domain, $certPem, $keyPem, $chainPem)
    {
        if (!is_executable(self::WHMAPI1)) {
            throw new Exception('whmapi1 not found — cannot install (is this a cPanel server?).');
        }
        $cmd = self::WHMAPI1 . ' --output=json installssl'
             . ' domain=' . escapeshellarg($domain)
             . ' cert=' . escapeshellarg($certPem)
             . ' key=' . escapeshellarg($keyPem)
             . ' cabundle=' . escapeshellarg($chainPem)
             . ' 2>&1';

        $out = shell_exec($cmd);
        $json = json_decode((string) $out, true);
        if (!is_array($json)) {
            throw new Exception('Unexpected whmapi1 response: ' . trim((string) $out));
        }
        // whmapi1 envelope: metadata.result = 1 on success, reason carries the message.
        $ok = isset($json['metadata']['result']) ? (int) $json['metadata']['result'] : 0;
        if ($ok !== 1) {
            $reason = $json['metadata']['reason'] ?? 'Unknown installssl error.';
            throw new Exception($reason);
        }
        return $json['metadata']['reason'] ?? 'Installed.';
    }
}
