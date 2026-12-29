<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Encoding primitives of SECURITY_ARCHITECTURE §4.1:
 * U32, U64 big-endian; LP(x) = U32(len) || x with len <= 65 535.
 */
final class Bytes
{
    public const LP_MAX = 65535;
    public const U32_MAX = 4294967295;

    public static function u32(int $n): string
    {
        if ($n < 0 || $n > self::U32_MAX) {
            throw new ProtocolException('U32 out of range');
        }
        return pack('N', $n);
    }

    /** U64 big-endian. PHP ints are signed, so the usable range is 0 .. 2^63-1. */
    public static function u64(int $n): string
    {
        self::require64bit();
        if ($n < 0) {
            throw new ProtocolException('U64 out of range');
        }
        return pack('J', $n);
    }

    public static function lp(string $x): string
    {
        $len = strlen($x);
        if ($len > self::LP_MAX) {
            throw new ProtocolException('LP field longer than 65535 bytes');
        }
        return pack('N', $len) . $x;
    }

    /** base64url without padding (RFC 4648 §5). */
    public static function b64u(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    /**
     * Strict base64url decoding: alphabet [A-Za-z0-9_-] only, no padding,
     * no whitespace, canonical (re-encoding gives the same text).
     */
    public static function fromB64u(string $text): string
    {
        if ($text === '') {
            return '';
        }
        if (preg_match('/\A[A-Za-z0-9_-]+\z/', $text) !== 1 || strlen($text) % 4 === 1) {
            throw new ProtocolException('invalid base64url');
        }
        $raw = base64_decode(strtr($text, '-_', '+/'), true);
        if ($raw === false || self::b64u($raw) !== $text) {
            throw new ProtocolException('non-canonical base64url');
        }
        return $raw;
    }

    /** Lower-case hex to raw bytes, strict; optional exact byte length. */
    public static function fromHex(string $hex, ?int $length = null): string
    {
        if (preg_match('/\A(?:[0-9a-f]{2})*\z/', $hex) !== 1) {
            throw new ProtocolException('invalid hex');
        }
        $raw = (string) hex2bin($hex);
        if ($length !== null && strlen($raw) !== $length) {
            throw new ProtocolException('hex has wrong length');
        }
        return $raw;
    }

    public static function sha256(string $data): string
    {
        return hash('sha256', $data, true);
    }

    public static function require64bit(): void
    {
        if (PHP_INT_SIZE !== 8) {
            throw new ProtocolException('64-bit PHP required');
        }
    }
}
