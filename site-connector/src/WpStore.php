<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Cert;

/** Store on WordPress: state option, key/state files, nonce table, grant table, MySQL named lock. */
final class WpStore implements Store
{
    /** Rows of the nonce table (operations, receipts, recorded refusals) are kept this long, then removed. */
    private const KEEP_S = 31 * 86400;

    private ?string $lastOpId = null;
    private ?string $lockName = null;

    public static function table(): string
    {
        global $wpdb;
        return $wpdb->prefix . Config::key('nonces');
    }

    /** Used rollback grants (single use, shared by the command route and the local guard). */
    public static function grantTable(): string
    {
        global $wpdb;
        return $wpdb->prefix . Config::key('grants');
    }

    /** @return array<string,mixed>|null */
    public static function state(): ?array
    {
        $s = get_option(Config::key('state'));
        return is_array($s) && !empty($s['paired']) ? $s : null;
    }

    /** @param array<string,mixed> $s */
    public static function saveState(array $s): void
    {
        update_option(Config::key('state'), $s, false);
    }

    public static function files(?array $s = null): StateFiles
    {
        $s = $s ?? self::state();
        return new StateFiles((string) ($s['file_mode'] ?? StateFiles::NONE), (string) ($s['file_dir'] ?? ''));
    }

    public function trust(): ?Trust
    {
        $s = self::state();
        if ($s === null) {
            return null;
        }
        $keys = self::files($s)->readKeys();
        if ($keys === null || ($keys['status'] ?? '') !== 'active' || ($keys['installation_id'] ?? '') !== ($s['installation_id'] ?? null)) {
            return null; // without S nothing can be answered: behave as unpaired
        }
        try {
            $root = Config::rootPub();
            $certA = Cert::decode((string) base64_decode((string) $s['cert_a'], true));
            $certB = Cert::decode((string) base64_decode((string) $s['cert_b'], true));
            // The database is less trusted than the code: re-check the certification on every load.
            if ($certA->half !== 'A' || $certB->half !== 'B'
                || !$certA->verify((string) base64_decode((string) $s['cert_a_sig'], true), $root)
                || !$certB->verify((string) base64_decode((string) $s['cert_b_sig'], true), $root)) {
                return null;
            }
        } catch (\Throwable $e) {
            return null;
        }
        $t = new Trust();
        $t->siteId = (string) $s['site_id'];
        $t->orgId = (string) $s['org_id'];
        $t->host = (string) $s['host'];
        $t->homeHash = (string) base64_decode((string) $s['home_hash'], true);
        $t->certA = $certA;
        $t->certB = $certB;
        $t->sSk = (string) base64_decode((string) $keys['s_sk'], true);
        $t->sPub = (string) base64_decode((string) $keys['s_pub'], true);
        $t->installationId = (string) $s['installation_id'];
        $t->counter = (int) $s['counter'];
        $t->safeMode = isset($s['safe_mode']) && is_string($s['safe_mode']) ? $s['safe_mode'] : null;
        $t->paused = !empty($s['paused']);
        $t->adminUserId = (int) ($s['admin_user_id'] ?? 0);
        return $t;
    }

    public function fileState(): ?array
    {
        $s = self::state();
        return $s === null ? null : self::files($s)->readState();
    }

    public function currentHome(): string
    {
        return self::rawOption('home');
    }

    public function currentSiteurl(): string
    {
        return self::rawOption('siteurl');
    }

    /** Option value straight from the table: no filters, no constants (WP_HOME), no cache. */
    public static function rawOption(string $name): string
    {
        global $wpdb;
        $v = $wpdb->get_var($wpdb->prepare("SELECT option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $name));
        return is_string($v) ? $v : '';
    }

    public function isMultisite(): bool
    {
        return is_multisite();
    }

    public function enterSafeMode(string $reason): void
    {
        $s = self::state();
        if ($s === null) {
            return;
        }
        $s['safe_mode'] = $reason;
        self::saveState($s);
        $files = self::files($s);
        $f = $files->readState();
        if ($f !== null) {
            $f['safe_mode'] = $reason;
            $files->writeState($f);
        }
    }

    public function lock(): bool
    {
        global $wpdb;
        $name = 'pc_' . substr(hash('sha256', DB_NAME . '|' . $wpdb->prefix . '|' . Config::slug()), 0, 40);
        $got = $wpdb->get_var($wpdb->prepare('SELECT GET_LOCK(%s, 0)', $name));
        if ((string) $got === '1') {
            $this->lockName = $name;
            return true;
        }
        return false;
    }

    public function unlock(): void
    {
        global $wpdb;
        if ($this->lockName !== null) {
            $wpdb->get_var($wpdb->prepare('SELECT RELEASE_LOCK(%s)', $this->lockName));
            $this->lockName = null;
        }
    }

    public function findOp(string $opId): ?array
    {
        global $wpdb;
        $t = self::table();
        $row = $wpdb->get_row($wpdb->prepare("SELECT body_hash, state, http_status, response FROM {$t} WHERE op_id = %s LIMIT 1", $opId), ARRAY_A);
        if (!is_array($row)) {
            return null;
        }
        return [
            'body_hash' => (string) hex2bin((string) $row['body_hash']),
            'state' => (string) $row['state'],
            'http_status' => (int) $row['http_status'],
            'response' => $row['response'] === null ? null : (string) $row['response'],
        ];
    }

    public function insertOp(array $row): string
    {
        global $wpdb;
        $t = self::table();
        $nonce = bin2hex($row['nonce']);
        if ($wpdb->get_var($wpdb->prepare("SELECT 1 FROM {$t} WHERE nonce = %s LIMIT 1", $nonce)) !== null) {
            return 'dup_nonce';
        }
        $suppress = $wpdb->suppress_errors(true);
        $withGrant = isset($row['grant_hash']);
        if ($withGrant) {
            $wpdb->query('START TRANSACTION');
        }
        $ok = $wpdb->insert($t, [
            'nonce' => $nonce,
            'op_id' => $row['op_id'],
            'op_kind' => $row['op_kind'],
            'op_class' => $row['op_class'],
            'm_hash' => bin2hex($row['m_hash']),
            'body_hash' => bin2hex($row['body_hash']),
            'state' => 'accepted',
            'http_status' => 0,
            'created_at' => $row['created_at'],
            'nonce_expires_at' => $row['nonce_expires_at'],
        ], ['%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%d', '%d']);
        $err = (string) $wpdb->last_error;
        if ($ok === 1 && $withGrant) {
            $g = $wpdb->insert(self::grantTable(), [
                'grant_hash' => bin2hex($row['grant_hash']), 'op_id' => $row['op_id'], 'used_by' => 'command',
                'used_at' => $row['created_at'],
            ], ['%s', '%s', '%s', '%d']);
            if ($g !== 1) {
                $gerr = (string) $wpdb->last_error;
                $wpdb->query('ROLLBACK');
                $wpdb->suppress_errors($suppress);
                return stripos($gerr, 'duplicate') !== false ? 'dup_grant' : 'error';
            }
            $wpdb->query('COMMIT');
        } elseif ($withGrant) {
            $wpdb->query('ROLLBACK');
        }
        $wpdb->suppress_errors($suppress);
        if ($ok === 1) {
            $this->lastOpId = $row['op_id'];
            self::prune((int) $row['created_at']);
            return 'ok';
        }
        if (stripos($err, 'duplicate') !== false) {
            return stripos($err, 'op_id') !== false ? 'dup_op' : 'dup_nonce';
        }
        return 'error';
    }

    public function finishOp(string $opId, string $state, int $httpStatus, string $responseJson): void
    {
        global $wpdb;
        $wpdb->update(self::table(), ['state' => $state, 'http_status' => $httpStatus, 'response' => $responseJson],
            ['op_id' => $opId], ['%s', '%d', '%s'], ['%s']);
    }

    /** Operations, and refusals recorded by noteRefused, are kept for at least 30 days (receipts), then removed. */
    private static function prune(int $now): void
    {
        global $wpdb;
        $wpdb->query($wpdb->prepare('DELETE FROM ' . self::table() . ' WHERE created_at < %d', $now - self::KEEP_S));
    }

    /**
     * Round 4 (connector 0.8.7): a row of the nonce table with state REFUSED_EARLY — op_id and nonce are unique there, so a
     * later command with either is refused (check 14: E_REPLAY; check 15: dup). Not counted by the emergency fuse (accepted or
     * done only) nor as contact (lastAccepted). Written while paused too, so it prunes the table itself (insertOp does not run).
     */
    public function noteRefused(array $row, int $httpStatus, string $responseJson, int $maxPerHour): bool
    {
        global $wpdb;
        try {
            $known = $this->findOp($row['op_id']);
            if ($known !== null) {
                return $known['state'] === Store::REFUSED_EARLY;
            }
            $t = self::table();
            // the hour's records, listed by class so the (op_class, created_at) index serves the range
            $recent = $wpdb->get_var($wpdb->prepare(
                "SELECT COUNT(*) FROM {$t} WHERE op_class IN ('R0','R1','R2','R3','R4') AND created_at >= %d AND state = %s",
                (int) $row['created_at'] - 3600, Store::REFUSED_EARLY
            ));
            if (!is_numeric($recent) || (int) $recent >= $maxPerHour) {
                return false;
            }
            $suppress = $wpdb->suppress_errors(true);
            $ok = $wpdb->insert($t, [
                'nonce' => bin2hex($row['nonce']),
                'op_id' => $row['op_id'],
                'op_kind' => $row['op_kind'],
                'op_class' => $row['op_class'],
                'm_hash' => bin2hex($row['m_hash']),
                'body_hash' => bin2hex($row['body_hash']),
                'state' => Store::REFUSED_EARLY,
                'http_status' => $httpStatus,
                'response' => $responseJson,
                'created_at' => $row['created_at'],
                'nonce_expires_at' => $row['nonce_expires_at'],
            ], ['%s', '%s', '%s', '%s', '%s', '%s', '%s', '%d', '%s', '%d', '%d']);
            $wpdb->suppress_errors($suppress);
            if ($ok === 1) {
                self::prune((int) $row['created_at']);
                return true;
            }
            // a parallel request recorded the same refusal first; anything else (another operation's nonce, an error): not recorded
            $known = $this->findOp($row['op_id']);
            return $known !== null && $known['state'] === Store::REFUSED_EARLY;
        } catch (\Throwable $e) {
            return false;
        }
    }

    public function countRecent(int $since, string $exceptOpId): int
    {
        global $wpdb;
        $t = self::table();
        // every class, listed so the (op_class, created_at) index still serves the range
        return (int) $wpdb->get_var($wpdb->prepare(
            "SELECT COUNT(*) FROM {$t} WHERE op_class IN ('R0','R1','R2','R3','R4') AND created_at >= %d AND op_id <> %s AND state IN ('accepted','done') AND op_kind <> %s",
            $since, $exceptOpId, Pipeline::TICK_KIND
        ));
    }

    public function noteContact(int $now): void
    {
        try {
            CoreMajor::contact($now);
        } catch (\Throwable $e) {
            // the command goes on; the contact time is written by the next one
        }
    }

    /**
     * D49: created_at of the newest accepted command (before $before when given; the nonce table keeps 31 days), or null.
     * A command refused before it was stored (state REFUSED_EARLY, connector 0.8.7) was never accepted: not counted.
     */
    public static function lastAccepted(?int $before = null): ?int
    {
        global $wpdb;
        if (!is_object($wpdb)) {
            return null;
        }
        $suppress = $wpdb->suppress_errors(true);
        $v = $before === null
            ? $wpdb->get_var($wpdb->prepare('SELECT MAX(created_at) FROM ' . self::table() . ' WHERE state <> %s', Store::REFUSED_EARLY))
            : $wpdb->get_var($wpdb->prepare('SELECT MAX(created_at) FROM ' . self::table() . ' WHERE created_at < %d AND state <> %s', $before, Store::REFUSED_EARLY));
        $wpdb->suppress_errors($suppress);
        return is_numeric($v) ? (int) $v : null;
    }

    public function nextCounter(): int
    {
        $s = self::state();
        $c = (int) $s['counter'] + 1;
        // State file first, then the database: a crash in between leaves a difference of one.
        $files = self::files($s);
        $f = $files->readState();
        if ($f !== null) {
            $f['counter'] = $c;
            $ids = isset($f['op_ids']) && is_array($f['op_ids']) ? $f['op_ids'] : [];
            if ($this->lastOpId !== null) {
                $ids[] = $this->lastOpId;
            }
            $f['op_ids'] = array_slice($ids, -100);
            $files->writeState($f);
        }
        $s['counter'] = $c;
        self::saveState($s);
        return $c;
    }

    /** dbDelta schema of the nonce/op_id table. */
    public static function createTable(): void
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $t = self::table();
        $collate = $wpdb->get_charset_collate();
        dbDelta("CREATE TABLE {$t} (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  nonce char(32) NOT NULL,
  op_id char(36) NOT NULL,
  op_kind varchar(64) NOT NULL,
  op_class char(2) NOT NULL,
  m_hash char(64) NOT NULL,
  body_hash char(64) NOT NULL,
  state varchar(16) NOT NULL,
  http_status smallint(5) unsigned NOT NULL DEFAULT 0,
  response longtext NULL,
  created_at bigint(20) unsigned NOT NULL,
  nonce_expires_at bigint(20) unsigned NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY nonce (nonce),
  UNIQUE KEY op_id (op_id),
  KEY class_created (op_class,created_at)
) {$collate};");
        $g = self::grantTable();
        dbDelta("CREATE TABLE {$g} (
  grant_hash char(64) NOT NULL,
  op_id char(36) NOT NULL,
  used_by varchar(16) NOT NULL,
  used_at bigint(20) unsigned NOT NULL,
  PRIMARY KEY  (grant_hash)
) {$collate};");
        JobStore::createTables();
        JobStore::createScanTables();
        LoginStore::createTable();
    }

    /** Create or upgrade the tables once per connector version (also without a wp-admin visit). */
    public static function ensureSchema(): void
    {
        if (get_option(Config::key('db_version')) !== Config::version()) {
            self::createTable();
            update_option(Config::key('db_version'), Config::version(), false);
        }
    }
}
