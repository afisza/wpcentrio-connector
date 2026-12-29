<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * RFC 3492 encoder for one label (used only when ext-intl is missing).
 * @internal
 */
final class Punycode
{
    private const BASE = 36;
    private const TMIN = 1;
    private const TMAX = 26;
    private const SKEW = 38;
    private const DAMP = 700;
    private const INITIAL_BIAS = 72;
    private const INITIAL_N = 128;

    public static function encode(string $label): string
    {
        $cps = self::codePoints($label);
        $output = '';
        foreach ($cps as $cp) {
            if ($cp < 0x80) {
                $output .= chr($cp);
            }
        }
        $b = strlen($output);
        $h = $b;
        if ($b > 0) {
            $output .= '-';
        }
        $n = self::INITIAL_N;
        $delta = 0;
        $bias = self::INITIAL_BIAS;
        $total = count($cps);
        while ($h < $total) {
            $m = PHP_INT_MAX;
            foreach ($cps as $cp) {
                if ($cp >= $n && $cp < $m) {
                    $m = $cp;
                }
            }
            $delta += ($m - $n) * ($h + 1);
            $n = $m;
            foreach ($cps as $cp) {
                if ($cp < $n) {
                    $delta++;
                }
                if ($cp === $n) {
                    $q = $delta;
                    for ($k = self::BASE;; $k += self::BASE) {
                        $t = $k <= $bias ? self::TMIN : ($k >= $bias + self::TMAX ? self::TMAX : $k - $bias);
                        if ($q < $t) {
                            break;
                        }
                        $output .= self::digit($t + ($q - $t) % (self::BASE - $t));
                        $q = intdiv($q - $t, self::BASE - $t);
                    }
                    $output .= self::digit($q);
                    $bias = self::adapt($delta, $h + 1, $h === $b);
                    $delta = 0;
                    $h++;
                }
            }
            $delta++;
            $n++;
        }
        return $output;
    }

    private static function adapt(int $delta, int $numPoints, bool $first): int
    {
        $delta = $first ? intdiv($delta, self::DAMP) : intdiv($delta, 2);
        $delta += intdiv($delta, $numPoints);
        $k = 0;
        while ($delta > intdiv((self::BASE - self::TMIN) * self::TMAX, 2)) {
            $delta = intdiv($delta, self::BASE - self::TMIN);
            $k += self::BASE;
        }
        return $k + intdiv((self::BASE - self::TMIN + 1) * $delta, $delta + self::SKEW);
    }

    private static function digit(int $d): string
    {
        return chr($d < 26 ? $d + 97 : $d + 22);
    }

    /** @return int[] */
    private static function codePoints(string $s): array
    {
        $chars = preg_split('//u', $s, -1, PREG_SPLIT_NO_EMPTY);
        if ($chars === false) {
            throw new ProtocolException('invalid UTF-8');
        }
        $out = [];
        foreach ($chars as $c) {
            $b = array_values(unpack('C*', $c));
            $len = count($b);
            if ($len === 1) {
                $out[] = $b[0];
            } elseif ($len === 2) {
                $out[] = (($b[0] & 0x1f) << 6) | ($b[1] & 0x3f);
            } elseif ($len === 3) {
                $out[] = (($b[0] & 0x0f) << 12) | (($b[1] & 0x3f) << 6) | ($b[2] & 0x3f);
            } else {
                $out[] = (($b[0] & 0x07) << 18) | (($b[1] & 0x3f) << 12) | (($b[2] & 0x3f) << 6) | ($b[3] & 0x3f);
            }
        }
        return $out;
    }
}
