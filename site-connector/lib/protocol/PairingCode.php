<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * One-time pairing code shown in wp-admin: XXXX-XXXX-XXXX-XXXX-XXXX-XXXX.
 * Alphabet: Crockford base32 (no I, L, O, U); 24 symbols = 120 bits from a CSPRNG.
 * On input O is read as 0 and I, L as 1; spaces and dashes are ignored; case is ignored.
 */
final class PairingCode
{
    public const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
    public const LENGTH = 24;

    /** New code, formatted in six groups of four. */
    public static function generate(): string
    {
        $raw = random_bytes(15); // 120 bits = 24 symbols x 5 bits
        $bits = '';
        for ($i = 0; $i < 15; $i++) {
            $bits .= str_pad(decbin(ord($raw[$i])), 8, '0', STR_PAD_LEFT);
        }
        $out = '';
        for ($i = 0; $i < self::LENGTH; $i++) {
            $out .= self::ALPHABET[bindec(substr($bits, $i * 5, 5))];
        }
        return self::format($out);
    }

    /** Canonical 24-character form used as HMAC key. Throws on malformed input. */
    public static function normalize(string $code): string
    {
        $c = strtoupper(str_replace([' ', '-', "\t"], '', $code));
        $c = strtr($c, ['O' => '0', 'I' => '1', 'L' => '1']);
        if (strlen($c) !== self::LENGTH || strspn($c, self::ALPHABET) !== self::LENGTH) {
            throw new ProtocolException('pairing code: malformed');
        }
        return $c;
    }

    public static function format(string $code): string
    {
        return implode('-', str_split(self::normalize($code), 4));
    }
}
