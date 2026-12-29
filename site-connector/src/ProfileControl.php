<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Connector side of the guard's profile mode (SLICE-5 §6.5, SLICE-5-INTERFACES §3.7): `diagnose` scope profile arms it
 * (option {key}_profile, not autoloaded) and reads it back. The guard (mu-plugin) profiles only requests that carry
 * "<Prefix>-Profile: <i>.<hex HMAC-SHA-256(K, "NWP-PROFILE/1\n<profile_id>\n<i>")>" with K = the 32 bytes the "key" hex
 * encodes, i in 1..requests, each i once, before expires_at; it writes its measurements into the same option (≤ 64 KiB) and
 * never into the response. At most one profile per minute (D57; 10 minutes before 0.9.0; armed or finished, option {key}_profile_last → E_RATE).
 * Nothing here selects code to run: the request only says which of the armed slots it fills.
 */
final class ProfileControl
{
    public const RATE_S = 60;

    public static function option(): string
    {
        return Config::key('profile');
    }

    public static function lastOption(): string
    {
        return Config::key('profile_last');
    }

    /** @param array<string,mixed> $p parsed "profile" object @return array<string,mixed> */
    public static function run(array $p, int $now): array
    {
        return $p['action'] === 'arm' ? self::arm($p, $now) : self::read((string) $p['profile_id'], $now);
    }

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private static function arm(array $p, int $now): array
    {
        $last = (int) get_option(self::lastOption(), 0);
        $cur = self::fresh();
        if ($now - $last < self::RATE_S || (is_array($cur) && ($cur['state'] ?? '') === 'armed' && (int) ($cur['expires_at'] ?? 0) > $now)) {
            throw new Refuse('E_RATE', 'one profile per minute');
        }
        $why = GuardControl::install();
        if ($why !== null) {
            throw new Refuse('E_ENV', 'guard: ' . $why);
        }
        $expires = $now + (int) $p['ttl_s'];
        $opt = ['state' => 'armed', 'profile_id' => (string) $p['profile_id'], 'key' => strtolower((string) $p['key']), 'requests' => (int) $p['requests'],
            'armed_at' => $now, 'expires_at' => $expires, 'used' => [], 'results' => []];
        delete_option(self::option());
        add_option(self::option(), $opt, '', false);
        update_option(self::lastOption(), $now, false);
        return ['profile' => ['profile_id' => (string) $p['profile_id'], 'state' => 'armed', 'expires_at' => gmdate('Y-m-d\TH:i:s\Z', $expires),
            'header' => Config::wireHeader('Profile'), 'requests' => (int) $p['requests']]];
    }

    /** The option as stored now (bypassing the request's option cache: the guard writes it from other requests). @return mixed */
    private static function fresh()
    {
        global $wpdb;
        wp_cache_delete(self::option(), 'options');
        $v = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::option()));
        return $v === null ? null : maybe_unserialize($v);
    }

    /** @return array<string,mixed> */
    private static function read(string $profileId, int $now): array
    {
        $opt = self::fresh();
        if (!is_array($opt) || ($opt['profile_id'] ?? '') !== $profileId) {
            return ['profile' => ['profile_id' => $profileId, 'state' => 'unknown', 'requests' => []]];
        }
        $results = [];
        foreach ((array) ($opt['results'] ?? []) as $r) {
            if (is_array($r)) {
                $results[] = self::request($r);
            }
        }
        usort($results, static function (array $a, array $b): int {
            return $a['i'] <=> $b['i'];
        });
        $state = (string) ($opt['state'] ?? '');
        if ($state !== 'done') {
            $state = (int) ($opt['expires_at'] ?? 0) <= $now ? 'expired' : 'armed';
        }
        if ($state === 'done') {
            delete_option(self::option());
            update_option(self::lastOption(), max((int) get_option(self::lastOption(), 0), (int) ($opt['finished_at'] ?? $now)), false);
        }
        return ['profile' => ['profile_id' => $profileId, 'state' => $state, 'requests' => $results]];
    }

    /** One measured request as the guard stored it, typed (ints, ASCII). @param array<string,mixed> $r @return array<string,mixed> */
    private static function request(array $r): array
    {
        $comps = [];
        foreach ((array) ($r['components'] ?? []) as $c) {
            if (!is_array($c)) {
                continue;
            }
            $comps[] = ['component' => DbSite::ascii((string) ($c['component'] ?? 'other'), 120), 'load_ms' => (int) ($c['load_ms'] ?? 0),
                'hooks_ms' => (int) ($c['hooks_ms'] ?? 0), 'callbacks' => (int) ($c['callbacks'] ?? 0), 'queries' => (int) ($c['queries'] ?? 0)];
        }
        return ['i' => (int) ($r['i'] ?? 0), 'path' => DbSite::ascii((string) ($r['path'] ?? ''), 200), 'total_ms' => (int) ($r['total_ms'] ?? 0),
            'peak_kb' => (int) ($r['peak_kb'] ?? 0), 'queries' => (int) ($r['queries'] ?? 0), 'attributed_ms' => (int) ($r['attributed_ms'] ?? 0),
            'components' => $comps];
    }
}
