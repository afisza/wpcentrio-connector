<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Object storage naming and the host allow-list of slice 3 (SLICE-3 §1–§3).
 *
 * Keys in the bucket: {prefix}{name}, prefix = "skeleton/<org_id>/<site_id>/" (UUIDs as in M, lower case).
 *   name = "o/<64 hex>"       an object (pack of encrypted chunk records, or one manifest part); hex = SHA-256 of its bytes
 *   name = "sets/<n>.json"    the set root of set n (canonical JSON, SetRoot)
 * Hosts are "host" or "host:port" (no scheme). An allow-list entry is an exact host[:port] or "*.<suffix>"
 * matching exactly one more DNS label. Plain http is accepted only for loopback hosts (dev receiver).
 */
final class Storage
{
    public const R2_HOSTS = '*.eu.r2.cloudflarestorage.com';
    public const DEV_HOST = '127.0.0.1:8131';
    public const PREFIX_ROOT = 'skeleton/';

    private const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';

    /** Prefix of one site: "skeleton/<org_id>/<site_id>/". */
    public static function prefix(string $orgId, string $siteId): string
    {
        if (!Uuid::isCanonical($orgId) || !Uuid::isCanonical($siteId)) {
            throw new ProtocolException('storage prefix: ids must be canonical UUIDs');
        }
        return self::PREFIX_ROOT . $orgId . '/' . $siteId . '/';
    }

    /**
     * A prefix is accepted when it is "<segments>/<org_id>/<site_id>/" with safe segments; with ids given,
     * it must end with exactly these ids.
     */
    public static function isPrefix(string $prefix, ?string $orgId = null, ?string $siteId = null): bool
    {
        if (strlen($prefix) > 255 || preg_match('#\A(?:[a-z0-9][a-z0-9_-]{0,62}/)+\z#', $prefix) !== 1) {
            return false;
        }
        $parts = explode('/', rtrim($prefix, '/'));
        if (count($parts) < 3) {
            return false;
        }
        $site = $parts[count($parts) - 1];
        $org = $parts[count($parts) - 2];
        if (!Uuid::isCanonical($site) || !Uuid::isCanonical($org)) {
            return false;
        }
        return ($orgId === null || $orgId === $org) && ($siteId === null || $siteId === $site);
    }

    public static function objectName(string $sha256Hex): string
    {
        if (preg_match('/\A[0-9a-f]{64}\z/', $sha256Hex) !== 1) {
            throw new ProtocolException('object name: 64 lower-case hex');
        }
        return 'o/' . $sha256Hex;
    }

    public static function rootName(int $setNo): string
    {
        if ($setNo < 1 || $setNo > Bytes::U32_MAX) {
            throw new ProtocolException('set_no out of range');
        }
        return 'sets/' . $setNo . '.json';
    }

    public static function isObjectName(string $name): bool
    {
        return preg_match('#\Ao/[0-9a-f]{64}\z#', $name) === 1;
    }

    public static function isRootName(string $name): bool
    {
        return preg_match('#\Asets/[1-9][0-9]{0,9}\.json\z#', $name) === 1 && (int) substr($name, 5, -5) <= Bytes::U32_MAX;
    }

    public static function isName(string $name): bool
    {
        return self::isObjectName($name) || self::isRootName($name);
    }

    /** "host" or "host:port", lower case, no scheme. */
    public static function isHost(string $host): bool
    {
        return preg_match('/\A(?:' . self::LABEL . '\.)*' . self::LABEL . '(?::[1-9][0-9]{0,4})?\z/', $host) === 1;
    }

    /** @param string[] $allowList entries "host[:port]" or "*.suffix" */
    public static function hostAllowed(string $host, array $allowList): bool
    {
        if (!self::isHost($host)) {
            return false;
        }
        foreach ($allowList as $entry) {
            $entry = (string) $entry;
            if ($entry === $host) {
                return true;
            }
            if (strncmp($entry, '*.', 2) === 0 && strpos($host, ':') === false) {
                $suffix = substr($entry, 1); // ".eu.r2.cloudflarestorage.com"
                $len = strlen($suffix);
                if (strlen($host) > $len && substr($host, -$len) === $suffix
                    && preg_match('/\A' . self::LABEL . '\z/', substr($host, 0, -$len)) === 1) {
                    return true;
                }
            }
        }
        return false;
    }

    public static function isLoopback(string $host): bool
    {
        $h = (string) preg_replace('/:[0-9]+\z/', '', $host);
        return $h === '127.0.0.1' || $h === 'localhost';
    }

    /** Percent-encoding of a key per path segment (SigV4 canonical URI). */
    public static function encodeKey(string $key): string
    {
        return implode('/', array_map('rawurlencode', explode('/', $key)));
    }

    /**
     * Check a pre-signed URL the App handed to the site: scheme (https; http only for a loopback host),
     * host equal to $host and allowed, no user info or fragment, path "/<bucket>/<prefix><name>".
     * @param string[] $allowList
     */
    public static function checkUrl(string $url, string $host, string $prefix, string $name, array $allowList): bool
    {
        if (strlen($url) > 8192 || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            return false;
        }
        $u = parse_url($url);
        if (!is_array($u) || !isset($u['scheme'], $u['host'], $u['path']) || isset($u['user']) || isset($u['pass']) || isset($u['fragment'])) {
            return false;
        }
        $scheme = strtolower((string) $u['scheme']);
        $urlHost = strtolower((string) $u['host']) . (isset($u['port']) ? ':' . (int) $u['port'] : '');
        if (($scheme === 'https' && isset($u['port']) && (int) $u['port'] === 443)) {
            $urlHost = strtolower((string) $u['host']);
        }
        if ($urlHost !== $host || !self::hostAllowed($host, $allowList)) {
            return false;
        }
        if ($scheme !== 'https' && !($scheme === 'http' && self::isLoopback($host))) {
            return false;
        }
        $tail = '/' . self::encodeKey($prefix . $name);
        $path = (string) $u['path'];
        if (strlen($path) <= strlen($tail) || substr($path, -strlen($tail)) !== $tail) {
            return false;
        }
        $bucket = substr($path, 0, -strlen($tail));
        return preg_match('#\A/[a-z0-9][a-z0-9.-]{1,62}\z#', $bucket) === 1;
    }
}
