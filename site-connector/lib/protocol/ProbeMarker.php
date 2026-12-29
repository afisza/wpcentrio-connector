<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Verification probe marker (SLICE-2 §2, connector rule "Probe marker").
 *
 * While a probe key is active on the site, a GET of the home URL with the query
 * `{slug}_probe=<nonce>` (nonce = 32 lower-case hex characters) answers with the
 * header `{header_prefix}-Marker: <marker>` where
 *   marker = first 32 characters of hex(HMAC-SHA-256(key = probe_key raw 32 B, message = nonce as ASCII hex text)).
 * The marker proves that PHP of this site answered this very request (not a page cache).
 */
final class ProbeMarker
{
    public const NONCE_HEX = 32;
    public const MARKER_HEX = 32;

    public static function isNonce(string $nonceHex): bool
    {
        return preg_match('/\A[0-9a-f]{32}\z/', $nonceHex) === 1;
    }

    public static function isKey(string $probeKeyHex): bool
    {
        return preg_match('/\A[0-9a-f]{64}\z/', $probeKeyHex) === 1;
    }

    /** New random nonce (32 hex). */
    public static function nonce(): string
    {
        return bin2hex(random_bytes(16));
    }

    /** New random probe key (64 hex = 32 bytes). */
    public static function key(): string
    {
        return bin2hex(random_bytes(32));
    }

    public static function marker(string $probeKeyHex, string $nonceHex): string
    {
        if (!self::isKey($probeKeyHex) || !self::isNonce($nonceHex)) {
            throw new ProtocolException('probe marker: key 64 hex, nonce 32 hex');
        }
        return substr(hash_hmac('sha256', $nonceHex, (string) hex2bin($probeKeyHex)), 0, self::MARKER_HEX);
    }

    /** Constant-time check of a marker header value. */
    public static function check(string $probeKeyHex, string $nonceHex, string $headerValue): bool
    {
        if (preg_match('/\A[0-9a-f]{32}\z/', trim($headerValue)) !== 1) {
            return false;
        }
        return hash_equals(self::marker($probeKeyHex, $nonceHex), trim($headerValue));
    }
}
