<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Field rules shared by decoders (SECURITY_ARCHITECTURE §4.1 "text").
 * @internal
 */
final class Text
{
    /** UTF-8, no control characters, no BOM, length in bytes within bounds. */
    public static function check(string $s, int $min, int $max, string $what): string
    {
        $len = strlen($s);
        if ($len < $min || $len > $max) {
            throw new ProtocolException($what . ': bad length');
        }
        if (preg_match('//u', $s) !== 1) {
            throw new ProtocolException($what . ': not UTF-8');
        }
        if (preg_match('/[\x00-\x1f\x7f]|\xc2[\x80-\x9f]|\A\xef\xbb\xbf/', $s) === 1) {
            throw new ProtocolException($what . ': control characters');
        }
        if (class_exists('Normalizer', false) && !\Normalizer::isNormalized($s, \Normalizer::FORM_C)) {
            throw new ProtocolException($what . ': not NFC');
        }
        return $s;
    }

    public static function uuid(string $s, string $what): string
    {
        if (!Uuid::isCanonical($s)) {
            throw new ProtocolException($what . ': not a canonical UUID');
        }
        return $s;
    }

    public static function host(string $s): string
    {
        if (!Host::isCanonical($s)) {
            throw new ProtocolException('host: not canonical');
        }
        return $s;
    }

    public static function len(string $s, int $n, string $what): string
    {
        if (strlen($s) !== $n) {
            throw new ProtocolException($what . ': must be ' . $n . ' bytes');
        }
        return $s;
    }

    public static function uint(int $v, int $max, string $what): int
    {
        if ($v < 0 || $v > $max) {
            throw new ProtocolException($what . ': out of range');
        }
        return $v;
    }
}
