<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * The `host` field of SECURITY_ARCHITECTURE §4.1 / SLICE-1 §4.1:
 * lower-case A-label, no trailing dot, `www.` kept, `:port` only when it is
 * not the default port of the scheme (443 for https, 80 for http).
 */
final class Host
{
    private const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';

    /** Host of a URL, normalised. Throws on anything that is not a plain http(s) URL. */
    public static function normalize(string $url): string
    {
        $url = trim($url);
        if ($url === '' || preg_match('/[\x00-\x20\x7f]/', $url) === 1) {
            throw new ProtocolException('invalid URL');
        }
        // Own parser: parse_url() mangles some UTF-8 bytes of IDN hosts.
        if (preg_match('#\A([A-Za-z][A-Za-z0-9+.-]*)://([^/?\#]*)#', $url, $m) !== 1) {
            throw new ProtocolException('URL needs scheme and host');
        }
        $scheme = strtolower($m[1]);
        if ($scheme !== 'http' && $scheme !== 'https') {
            throw new ProtocolException('scheme must be http or https');
        }
        $authority = $m[2];
        if (strpos($authority, '@') !== false) {
            throw new ProtocolException('URL must not contain credentials');
        }
        $p = [];
        if (preg_match('/\A(\[[^\]]*\]|[^:]*)(?::([0-9]{1,5}))?\z/', $authority, $hm) !== 1) {
            throw new ProtocolException('invalid authority');
        }
        if (isset($hm[2]) && $hm[2] !== '') {
            $p['port'] = (int) $hm[2];
        }
        $host = $hm[1];
        if (substr($host, -1) === '.') {
            $host = substr($host, 0, -1);
        }
        if ($host === '') {
            throw new ProtocolException('empty host');
        }
        if ($host[0] === '[') {
            $host = strtolower($host);
            if (preg_match('/\A\[[0-9a-f:.]+\]\z/', $host) !== 1) {
                throw new ProtocolException('invalid IPv6 literal');
            }
        } else {
            $host = self::toAscii($host);
        }
        $port = isset($p['port']) ? (int) $p['port'] : null;
        $default = $scheme === 'https' ? 443 : 80;
        if ($port !== null && $port !== $default) {
            if ($port < 1 || $port > 65535) {
                throw new ProtocolException('invalid port');
            }
            $host .= ':' . $port;
        }
        if (!self::isCanonical($host)) {
            throw new ProtocolException('host is not a valid domain');
        }
        return $host;
    }

    /** True when $host already has the canonical form (used by strict decoders). */
    public static function isCanonical(string $host): bool
    {
        if (strlen($host) > 261) {
            return false;
        }
        $port = '(?::(?:[1-9][0-9]{0,4}))?';
        if (preg_match('/\A\[[0-9a-f:.]+\]' . $port . '\z/', $host) === 1) {
            return self::portOk($host);
        }
        if (preg_match('/\A' . self::LABEL . '(?:\.' . self::LABEL . ')*' . $port . '\z/', $host) !== 1) {
            return false;
        }
        $name = explode(':', $host)[0];
        return strlen($name) <= 253 && self::portOk($host);
    }

    /**
     * Stored binding of a paired site (SECURITY_ARCHITECTURE §4.7):
     * SHA-256(LP(site_id) || LP(home) || LP(siteurl)) over the full raw values.
     */
    public static function bindingHash(string $siteId, string $home, string $siteurl): string
    {
        return Bytes::sha256(Bytes::lp($siteId) . Bytes::lp($home) . Bytes::lp($siteurl));
    }

    private static function portOk(string $host): bool
    {
        $pos = strrpos($host, ':');
        if ($pos === false || substr($host, -1) === ']') {
            return true;
        }
        $n = (int) substr($host, $pos + 1);
        return $n >= 1 && $n <= 65535;
    }

    private static function toAscii(string $host): string
    {
        if (preg_match('/[^\x00-\x7f]/', $host) !== 1) {
            return strtolower($host);
        }
        if (preg_match('//u', $host) !== 1) {
            throw new ProtocolException('host is not UTF-8');
        }
        if (function_exists('idn_to_ascii') && defined('INTL_IDNA_VARIANT_UTS46')) {
            $info = [];
            $out = idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46, $info);
            if (!is_string($out) || (isset($info['errors']) && $info['errors'] !== 0)) {
                throw new ProtocolException('IDN conversion failed');
            }
            return strtolower($out);
        }
        // Fallback without ext-intl: lower-case + RFC 3492 per label (no full UTS 46 mapping).
        $lower = function_exists('mb_strtolower') ? mb_strtolower($host, 'UTF-8') : strtolower($host);
        $labels = explode('.', $lower);
        foreach ($labels as $i => $label) {
            if (preg_match('/[^\x00-\x7f]/', $label) === 1) {
                $labels[$i] = 'xn--' . Punycode::encode($label);
            }
        }
        return implode('.', $labels);
    }
}
