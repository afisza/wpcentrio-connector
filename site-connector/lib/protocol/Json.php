<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Canonical JSON (RFC 8785 subset): object keys sorted by byte value (equal to
 * UTF-16 order for ASCII keys), no whitespace, strings escaped minimally,
 * integers only (|n| <= 2^53), no floats.
 *
 * Objects: \stdClass, or PHP arrays that are not lists. An empty PHP array is
 * "[]"; use new \stdClass() for "{}". Decode with Json::decode() (objects as
 * \stdClass) so that "{}" and "[]" survive a round trip.
 */
final class Json
{
    private const MAX_SAFE_INT = 9007199254740992;

    /** @param mixed $value */
    public static function canonical($value): string
    {
        if ($value === null) {
            return 'null';
        }
        if ($value === true) {
            return 'true';
        }
        if ($value === false) {
            return 'false';
        }
        if (is_int($value)) {
            if ($value > self::MAX_SAFE_INT || $value < -self::MAX_SAFE_INT) {
                throw new ProtocolException('integer above 2^53 must be a string');
            }
            return (string) $value;
        }
        if (is_float($value)) {
            throw new ProtocolException('floats are not allowed in canonical JSON');
        }
        if (is_string($value)) {
            return self::string($value);
        }
        if ($value instanceof \stdClass) {
            return self::object(get_object_vars($value));
        }
        if (is_array($value)) {
            if ($value === [] || self::isList($value)) {
                $parts = [];
                foreach ($value as $v) {
                    $parts[] = self::canonical($v);
                }
                return '[' . implode(',', $parts) . ']';
            }
            return self::object($value);
        }
        throw new ProtocolException('unsupported JSON value');
    }

    /**
     * Strict decode: objects as \stdClass, depth limit, valid UTF-8, no
     * duplicate keys check beyond what ext-json does.
     * @return mixed
     */
    public static function decode(string $json, int $depth = 32)
    {
        if ($json === '' || preg_match('//u', $json) !== 1) {
            throw new ProtocolException('JSON must be non-empty UTF-8');
        }
        $v = json_decode($json, false, $depth, JSON_BIGINT_AS_STRING);
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new ProtocolException('invalid JSON');
        }
        return $v;
    }

    /** Hex SHA-256 of the canonical form. */
    public static function digest($value): string
    {
        return hash('sha256', self::canonical($value));
    }

    private static function object(array $map): string
    {
        $keys = array_map('strval', array_keys($map));
        sort($keys, SORT_STRING);
        $parts = [];
        foreach ($keys as $k) {
            $parts[] = self::string($k) . ':' . self::canonical($map[$k]);
        }
        return '{' . implode(',', $parts) . '}';
    }

    private static function string(string $s): string
    {
        if (preg_match('//u', $s) !== 1) {
            throw new ProtocolException('string is not valid UTF-8');
        }
        $out = '"';
        $len = strlen($s);
        for ($i = 0; $i < $len; $i++) {
            $c = $s[$i];
            $o = ord($c);
            if ($c === '"') {
                $out .= '\\"';
            } elseif ($c === '\\') {
                $out .= '\\\\';
            } elseif ($o < 0x20) {
                switch ($o) {
                    case 0x08: $out .= '\\b'; break;
                    case 0x09: $out .= '\\t'; break;
                    case 0x0a: $out .= '\\n'; break;
                    case 0x0c: $out .= '\\f'; break;
                    case 0x0d: $out .= '\\r'; break;
                    default: $out .= sprintf('\\u%04x', $o);
                }
            } else {
                $out .= $c;
            }
        }
        return $out . '"';
    }

    private static function isList(array $a): bool
    {
        $i = 0;
        foreach ($a as $k => $_) {
            if ($k !== $i++) {
                return false;
            }
        }
        return true;
    }
}
