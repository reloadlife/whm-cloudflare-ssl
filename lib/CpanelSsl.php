<?php
/**
 * Install an issued certificate into cPanel's SSL store so a vhost actually
 * serves it.
 *
 * WHM (root) side uses `whmapi1 installssl`, which finds the cPanel account that
 * owns the domain and installs the cert onto its vhost.
 *
 * Two non-obvious whmapi1 contracts:
 *   - installssl's parameters are `crt`, `key`, `cab` — NOT cert/cabundle. Wrong
 *     names are silently dropped and the API reports the cert/key as missing.
 *   - whmapi1 treats every "uri-value" as URI-escaped, so a raw multi-line PEM on
 *     the command line is corrupted ("Invalid base64"). A value beginning with
 *     "@" is instead read verbatim from that file path, with no escaping — the
 *     only reliable way to hand it PEM blobs. We stage each PEM in a private 0600
 *     temp file and pass `crt=@<file>` etc.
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

        // Stage each PEM in a private temp file; pass it as crt=@<file> so whmapi1
        // reads it verbatim instead of mangling newlines as a URI-escaped argv.
        $files = [];
        try {
            $cmd = self::WHMAPI1 . ' --output=json installssl'
                 . ' domain=' . escapeshellarg($domain)
                 . ' crt=' . escapeshellarg('@' . self::stage($files, $certPem))
                 . ' key=' . escapeshellarg('@' . self::stage($files, $keyPem));
            if (trim((string) $chainPem) !== '') {
                $cmd .= ' cab=' . escapeshellarg('@' . self::stage($files, $chainPem));
            }
            $cmd .= ' 2>&1';

            $out = shell_exec($cmd);
        } finally {
            foreach ($files as $f) { @unlink($f); }
        }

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

    /**
     * Write $pem to a fresh 0600 temp file, record its path in $files for cleanup,
     * and return the path. @throws Exception if the temp file can't be created.
     */
    private static function stage(array &$files, $pem)
    {
        $path = tempnam(sys_get_temp_dir(), 'cfssl_');
        if ($path === false) {
            throw new Exception('Could not create a temporary file for the certificate.');
        }
        $files[] = $path;
        @chmod($path, 0600);
        file_put_contents($path, $pem);
        return $path;
    }
}
