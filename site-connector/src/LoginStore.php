<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Slice 10 (connector 0.8.0): data of the panel login on this site (SLICE-10-INTERFACES §1.3).
 *  - table {prefix}{key}_logins: one row per site.login op_id (tickets, their use, the session they created, refusals);
 *    it is the local log of §5.1 / §9 and is purged after 90 days;
 *  - option {key}_login: {enabled, enabled_by, enabled_at, org_id, require_site_2fa}; the switch counts only for the org_id
 *    of the current pairing (a switch from an earlier pairing is off);
 *  - option {key}_login_fail: failed receives of the last 60 min per client and the locks (LoginLimit), also for unknown op_ids;
 *  - option {key}_login_live: 1 while a panel session may still be open (lets LoginSessions skip its check otherwise);
 *  - option {key}_login_clock: clock offset in seconds, honoured by dev builds only (connector/tests/login-prep.php clock).
 * Never stores the verifier v, a cookie or a session token: only SHA-256 values.
 */
final class LoginStore
{
    public const KEEP_DAYS = 90;
    public const MAX_PENDING = 3;
    public const MAX_TICKET_FAILURES = 3;
    public const SESSION_SECONDS = 43200;   // D57 (connector 0.9.0): 12 h, 60 min before
    public const STATES = ['pending', 'used', 'burned', 'expired', 'refused'];

    public static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . Config::key('logins');
    }

    /** Connector clock: time(), shifted by the dev-only offset of login-prep.php. */
    public static function now(): int
    {
        $t = time();
        if (Config::loaded() && Config::profile() === 'dev') {
            $t += (int) get_option(Config::key('login_clock'), 0);
        }
        return $t;
    }

    public static function iso(int $t): string
    {
        return gmdate('Y-m-d\TH:i:s\Z', $t);
    }

    /** dbDelta schema (called from WpStore::createTable). */
    public static function createTable(): void
    {
        global $wpdb;
        $t = self::table();
        $collate = $wpdb->get_charset_collate();
        dbDelta("CREATE TABLE {$t} (
  op_id char(36) NOT NULL,
  user_id bigint(20) unsigned NOT NULL,
  login varchar(60) NOT NULL,
  actor varchar(80) NOT NULL,
  actor_label varchar(240) NOT NULL,
  target varchar(16) NOT NULL,
  verifier_hash binary(32) NOT NULL,
  state enum('pending','used','burned','expired','refused') NOT NULL,
  failures tinyint(3) unsigned NOT NULL DEFAULT 0,
  created_at bigint(20) unsigned NOT NULL,
  exp_at bigint(20) unsigned NOT NULL,
  used_at bigint(20) unsigned NULL,
  ip varchar(45) NULL,
  ua_sha256 binary(32) NULL,
  session_sha256 binary(32) NULL,
  session_exp bigint(20) unsigned NULL,
  ended_at bigint(20) unsigned NULL,
  ended_reason varchar(32) NULL,
  refuse_reason varchar(32) NULL,
  PRIMARY KEY  (op_id),
  KEY state_exp (state,exp_at),
  KEY user_id (user_id),
  KEY session_sha256 (session_sha256),
  KEY created_at (created_at)
) {$collate};");
    }

    // ------------------------------------------------------------------ settings

    /** @return array{enabled:bool,org_id:string,enabled_by:int,enabled_at:int,require_site_2fa:bool,locked_until:?int} */
    public static function settings(): array
    {
        $o = get_option(Config::key('login'));
        $o = is_array($o) ? $o : [];
        $org = isset($o['org_id']) && is_string($o['org_id']) ? $o['org_id'] : '';
        $paired = LoginPolicy::orgId();
        return [
            // the switch belongs to the pairing it was turned on in: after unpair + pairing with another org it is off
            'enabled' => ($o['enabled'] ?? false) === true && $org !== '' && $paired !== '' && hash_equals($paired, $org),
            'org_id' => $org,
            'enabled_by' => (int) ($o['enabled_by'] ?? 0),
            'enabled_at' => (int) ($o['enabled_at'] ?? 0),
            'require_site_2fa' => ($o['require_site_2fa'] ?? false) === true,
            'locked_until' => isset($o['locked_until']) && is_int($o['locked_until']) ? $o['locked_until'] : null,
        ];
    }

    /** @param array<string,mixed> $s */
    public static function saveSettings(array $s): void
    {
        update_option(Config::key('login'), $s, true);
    }

    /** @return array{f:array<int,array{0:int,1:string}>,ip:array<string,int>,site:?int} */
    private static function limitState(): array
    {
        return LoginLimit::normalize(get_option(Config::key('login_fail')));
    }

    /** Site-wide lock of the receive route (LoginLimit: 1000 failures in 60 min from any clients), else null. */
    public static function lockedUntil(int $now): ?int
    {
        return LoginLimit::siteLockedUntil(self::limitState(), $now);
    }

    /** The route is closed for this client (its own 20 failures, or the site-wide lock), else null. */
    public static function lockedFor(int $now, string $client): ?int
    {
        return LoginLimit::lockedFor(self::limitState(), $client, $now);
    }

    /**
     * One failed receive (unknown op_id, bad v, used/expired/burned ticket, account re-check) of a client (LoginLimit::clientKey):
     * 20 of one client in 60 min close the route for that client, 200 of all clients close it for everybody, 15 min each.
     */
    public static function recordFailure(int $now, string $client): void
    {
        $k = Config::key('login_fail');
        $before = self::limitState();
        $after = LoginLimit::record($before, $client, $now);
        update_option($k, $after, false);
        if (LoginLimit::siteLockedUntil($before, $now) === null && LoginLimit::siteLockedUntil($after, $now) !== null) {
            error_log('site connector: panel login route closed for everybody for 15 min after ' . count($after['f']) . ' failed receives in 60 min');
        }
    }

    public static function failuresInWindow(int $now): int
    {
        return count(LoginLimit::prune(self::limitState(), $now)['f']);
    }

    // ------------------------------------------------------------------ tickets

    /**
     * New ticket (state pending) or a refused command (state refused, refuse_reason). No commit here: SiteLogin runs inside
     * the transaction it opened.
     * @param array{op_id:string,user_id:int,login:string,actor:string,actor_label:string,target:string,h:string,exp:int} $t
     */
    public static function insert(array $t, int $now, string $state = 'pending', ?string $reason = null): bool
    {
        global $wpdb;
        $tbl = self::table();
        $r = $wpdb->query($wpdb->prepare(
            "INSERT INTO {$tbl} (op_id, user_id, login, actor, actor_label, target, verifier_hash, state, failures, created_at, exp_at, refuse_reason)"
            . ' VALUES (%s, %d, %s, %s, %s, %s, UNHEX(%s), %s, 0, %d, %d, ' . ($reason === null ? 'NULL' : '%s') . ')',
            ...array_merge([$t['op_id'], $t['user_id'], $t['login'], $t['actor'], $t['actor_label'], $t['target'], $t['h'], $state, $now, $t['exp']],
                $reason === null ? [] : [$reason])
        ));
        return $r === 1;
    }

    /** @return array<string,mixed>|null row with verifier_hash / session_sha256 as hex */
    public static function find(string $opId): ?array
    {
        global $wpdb;
        $tbl = self::table();
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT op_id, user_id, login, actor, actor_label, target, HEX(verifier_hash) AS h, state, failures, created_at, exp_at, used_at, ip,"
            . " HEX(session_sha256) AS session_hex, session_exp, ended_at, ended_reason, refuse_reason FROM {$tbl} WHERE op_id = %s LIMIT 1", $opId), ARRAY_A);
        return is_array($row) ? self::row($row) : null;
    }

    /** @param array<string,mixed> $r @return array<string,mixed> */
    private static function row(array $r): array
    {
        foreach (['user_id', 'failures', 'created_at', 'exp_at'] as $k) {
            if (isset($r[$k])) {
                $r[$k] = (int) $r[$k];
            }
        }
        foreach (['used_at', 'session_exp', 'ended_at'] as $k) {
            if (array_key_exists($k, $r)) {
                $r[$k] = $r[$k] === null ? null : (int) $r[$k];
            }
        }
        if (isset($r['h'])) {
            $r['h'] = strtolower((string) $r['h']);
        }
        if (array_key_exists('session_hex', $r)) {
            $r['session_hex'] = $r['session_hex'] === null ? null : strtolower((string) $r['session_hex']);
        }
        return $r;
    }

    /** A pending ticket past exp becomes expired (no effect on other states). */
    public static function expire(string $opId, int $now): void
    {
        global $wpdb;
        $tbl = self::table();
        $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET state = 'expired', refuse_reason = 'expired' WHERE op_id = %s AND state = 'pending' AND exp_at < %d", $opId, $now));
    }

    /** Wrong v: failures + 1; the third failure burns the ticket. */
    public static function wrongVerifier(string $opId): void
    {
        global $wpdb;
        $tbl = self::table();
        // single-table UPDATE assigns left to right: state sees the incremented failures
        $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET failures = failures + 1, state = IF(failures >= %d, 'burned', state),"
            . " refuse_reason = IF(failures >= %d, 'burned', 'bad_verifier') WHERE op_id = %s AND state = 'pending'",
            self::MAX_TICKET_FAILURES, self::MAX_TICKET_FAILURES, $opId));
    }

    /** Atomic use: exactly one request turns pending into used. */
    public static function consume(string $opId, int $now, string $ip, string $uaHash): bool
    {
        global $wpdb;
        $tbl = self::table();
        $n = $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET state = 'used', used_at = %d, ip = %s, ua_sha256 = UNHEX(%s)"
            . " WHERE op_id = %s AND state = 'pending' AND exp_at >= %d", $now, $ip, $uaHash, $opId, $now));
        return $n === 1;
    }

    /** A used ticket whose account failed the re-check (state refused, no session). */
    public static function refuseUsed(string $opId, string $reason): void
    {
        global $wpdb;
        $wpdb->update(self::table(), ['state' => 'refused', 'refuse_reason' => substr($reason, 0, 32)], ['op_id' => $opId, 'state' => 'used'],
            ['%s', '%s'], ['%s', '%s']);
    }

    public static function setSession(string $opId, string $tokenSha256Hex, int $exp): void
    {
        global $wpdb;
        $tbl = self::table();
        $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET session_sha256 = UNHEX(%s), session_exp = %d WHERE op_id = %s", $tokenSha256Hex, $exp, $opId));
        update_option(Config::key('login_live'), 1, true);
    }

    /** @return array<string,mixed>|null the panel session row of a session token hash (hex) */
    public static function bySession(string $tokenSha256Hex): ?array
    {
        global $wpdb;
        $tbl = self::table();
        $row = $wpdb->get_row($wpdb->prepare(
            "SELECT op_id, user_id, login, actor, actor_label, target, state, created_at, exp_at, used_at, ip, session_exp, ended_at, ended_reason"
            . " FROM {$tbl} WHERE session_sha256 = UNHEX(%s) LIMIT 1", $tokenSha256Hex), ARRAY_A);
        return is_array($row) ? self::row($row) : null;
    }

    /**
     * Sessions not ended yet (optionally of one user / one op_id), with the session hash as hex.
     * @return array<int,array<string,mixed>>
     */
    public static function openSessions(?int $userId = null, ?string $opId = null): array
    {
        global $wpdb;
        $tbl = self::table();
        $sql = "SELECT op_id, user_id, login, actor, actor_label, used_at, ip, session_exp, HEX(session_sha256) AS session_hex FROM {$tbl}"
            . ' WHERE session_sha256 IS NOT NULL AND ended_at IS NULL';
        $args = [];
        if ($userId !== null) {
            $sql .= ' AND user_id = %d';
            $args[] = $userId;
        }
        if ($opId !== null) {
            $sql .= ' AND op_id = %s';
            $args[] = $opId;
        }
        $sql .= ' ORDER BY used_at DESC LIMIT 1000';
        $rows = $wpdb->get_results($args === [] ? $sql : $wpdb->prepare($sql, ...$args), ARRAY_A);
        return array_map([self::class, 'row'], is_array($rows) ? $rows : []);
    }

    public static function markEnded(string $opId, int $now, string $reason): void
    {
        global $wpdb;
        $tbl = self::table();
        $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET ended_at = %d, ended_reason = %s WHERE op_id = %s AND ended_at IS NULL", $now, substr($reason, 0, 32), $opId));
    }

    public static function pendingCount(int $now): int
    {
        global $wpdb;
        $tbl = self::table();
        return (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$tbl} WHERE state = 'pending' AND exp_at >= %d", $now));
    }

    /** Logins with a session since $since. */
    public static function loginsSince(int $since): int
    {
        global $wpdb;
        $tbl = self::table();
        return (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$tbl} WHERE used_at >= %d AND session_sha256 IS NOT NULL", $since));
    }

    public static function activeSessions(int $now): int
    {
        global $wpdb;
        $tbl = self::table();
        return (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$tbl} WHERE session_sha256 IS NOT NULL AND ended_at IS NULL AND session_exp > %d", $now));
    }

    /** Last login time with a session of a WordPress account, or null. */
    public static function lastLogin(int $userId): ?int
    {
        global $wpdb;
        $tbl = self::table();
        $v = $wpdb->get_var($wpdb->prepare("SELECT MAX(used_at) FROM {$tbl} WHERE user_id = %d AND session_sha256 IS NOT NULL", $userId));
        return $v === null ? null : (int) $v;
    }

    /** Has this panel person logged in to this account before (other than $exceptOpId)? */
    public static function actorSeenOn(int $userId, string $actor, string $exceptOpId): bool
    {
        global $wpdb;
        $tbl = self::table();
        return $wpdb->get_var($wpdb->prepare("SELECT 1 FROM {$tbl} WHERE user_id = %d AND actor = %s AND op_id <> %s AND session_sha256 IS NOT NULL LIMIT 1",
            $userId, $actor, $exceptOpId)) !== null;
    }

    /** @return array<int,array<string,mixed>> newest first (the wp-admin log: 200 entries) */
    public static function recent(int $limit = 200): array
    {
        global $wpdb;
        $tbl = self::table();
        $rows = $wpdb->get_results($wpdb->prepare("SELECT op_id, user_id, login, actor, actor_label, state, created_at, used_at, ip, session_exp, ended_at,"
            . " ended_reason, refuse_reason, session_sha256 IS NOT NULL AS has_session FROM {$tbl} ORDER BY created_at DESC LIMIT %d", $limit), ARRAY_A);
        return array_map([self::class, 'row'], is_array($rows) ? $rows : []);
    }

    /** Rows older than 90 days go (sessions of 60 min are long over by then). */
    public static function purge(int $now): void
    {
        global $wpdb;
        $tbl = self::table();
        $suppress = $wpdb->suppress_errors(true);
        $wpdb->query($wpdb->prepare("DELETE FROM {$tbl} WHERE created_at < %d", $now - self::KEEP_DAYS * 86400));
        $wpdb->suppress_errors($suppress);
    }

    public static function tableExists(): bool
    {
        global $wpdb;
        $t = self::table();
        return $wpdb->get_var($wpdb->prepare('SHOW TABLES LIKE %s', $wpdb->esc_like($t))) === $t;
    }
}
