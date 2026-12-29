<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Slice 10: failure limits of the panel-login receive route (WordPress-free, unit-tested offline by
 * connector/tests/login-limit-test.php).
 *
 * The Origin check stops browsers, not scripts: anyone can POST forged requests with random op_ids. A single site-wide
 * counter (20 an hour) let one client keep the route closed for everybody. Now:
 *  - per client (REMOTE_ADDR only; IPv6 grouped by /64, the usual allocation of one client): 100 failures in 60 min (D57; 20 before 0.9.0) close
 *    the route for that client for 15 min;
 *  - site-wide: 1000 failures in 60 min (from any number of clients) close it for everybody for 15 min.
 * A closed route answers exactly like WordPress without the connector, for both kinds of lock (no oracle). Clients are
 * stored as the first 16 hex characters of SHA-256 of the address (no raw address in the option).
 *
 * State (option {key}_login_fail): {f: [[t, client], …] (last 60 min, at most MAX_ENTRIES), ip: {client: until}, site: until|null}.
 */
final class LoginLimit
{
    public const IP_FAILURES = 100;
    public const SITE_FAILURES = 1000;
    public const WINDOW = 3600;
    public const LOCK_SECONDS = 900;
    public const MAX_ENTRIES = 1200;

    /** Client key of an address: IPv4 as is, IPv6 by its /64, anything else "none"; then sha256, 16 hex. */
    public static function clientKey(string $ip): string
    {
        $bin = filter_var($ip, FILTER_VALIDATE_IP) !== false ? @inet_pton($ip) : false;
        if (!is_string($bin)) {
            $norm = 'none';
        } elseif (strlen($bin) === 16) {
            // IPv4-mapped IPv6 (::ffff:a.b.c.d) is the IPv4 client
            if (substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
                $norm = '4:' . bin2hex(substr($bin, 12));
            } else {
                $norm = '6:' . bin2hex(substr($bin, 0, 8));
            }
        } else {
            $norm = '4:' . bin2hex($bin);
        }
        return substr(hash('sha256', $norm), 0, 16);
    }

    /**
     * A clean state from whatever the option holds (older 0.8.0 dev builds kept a plain list of timestamps: dropped).
     * @param mixed $raw
     * @return array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int}
     */
    public static function normalize($raw): array
    {
        $s = ['f' => [], 'ip' => [], 'site' => null];
        if (!is_array($raw)) {
            return $s;
        }
        foreach ((array) ($raw['f'] ?? []) as $e) {
            if (is_array($e) && isset($e[0], $e[1]) && is_int($e[0]) && is_string($e[1]) && preg_match('/\A[0-9a-f]{16}\z/', $e[1]) === 1) {
                $s['f'][] = [$e[0], $e[1]];
            }
        }
        foreach ((array) ($raw['ip'] ?? []) as $k => $until) {
            if (is_string($k) && preg_match('/\A[0-9a-f]{16}\z/', $k) === 1 && is_int($until)) {
                $s['ip'][$k] = $until;
            }
        }
        $s['site'] = isset($raw['site']) && is_int($raw['site']) ? $raw['site'] : null;
        return $s;
    }

    /**
     * One failed receive of $client at $now: pruned to the window, then the client's and the site's locks are set when
     * their counts reach the limits (a lock already running is not extended).
     * @param array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} $s
     * @return array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int}
     */
    public static function record(array $s, string $client, int $now): array
    {
        $s = self::prune($s, $now);
        $s['f'][] = [$now, $client];
        if (count($s['f']) > self::MAX_ENTRIES) {
            $s['f'] = array_slice($s['f'], -self::MAX_ENTRIES);
        }
        $mine = 0;
        foreach ($s['f'] as $e) {
            if ($e[1] === $client) {
                $mine++;
            }
        }
        if ($mine >= self::IP_FAILURES && self::clientLockedUntil($s, $client, $now) === null) {
            $s['ip'][$client] = $now + self::LOCK_SECONDS;
        }
        if (count($s['f']) >= self::SITE_FAILURES && self::siteLockedUntil($s, $now) === null) {
            $s['site'] = $now + self::LOCK_SECONDS;
        }
        return $s;
    }

    /** @param array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} $s */
    public static function clientLockedUntil(array $s, string $client, int $now): ?int
    {
        $u = $s['ip'][$client] ?? null;
        return $u !== null && $u > $now ? $u : null;
    }

    /** @param array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} $s */
    public static function siteLockedUntil(array $s, int $now): ?int
    {
        return $s['site'] !== null && $s['site'] > $now ? $s['site'] : null;
    }

    /** Route closed for this client (its own lock or the site's): the later end, or null. @param array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} $s */
    public static function lockedFor(array $s, string $client, int $now): ?int
    {
        $a = self::clientLockedUntil($s, $client, $now);
        $b = self::siteLockedUntil($s, $now);
        return $a === null ? $b : ($b === null ? $a : max($a, $b));
    }

    /**
     * @param array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} $s
     * @return array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int}
     */
    public static function prune(array $s, int $now): array
    {
        $s['f'] = array_values(array_filter($s['f'], static function (array $e) use ($now): bool {
            return $e[0] > $now - self::WINDOW && $e[0] <= $now + 60;
        }));
        $s['ip'] = array_filter($s['ip'], static function (int $until) use ($now): bool {
            return $until > $now;
        });
        if ($s['site'] !== null && $s['site'] <= $now) {
            $s['site'] = null;
        }
        return $s;
    }
}
