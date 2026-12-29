<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Job rows of backup.run / restore.full (SLICE-3 §3) and of security scans (SLICE-4, kind scan, prefix = scan_id) and their
 * retention. A job row: op_id (of the command), kind backup|restore|scan, state running|done|failed, phase, prefix, set_no,
 * params (JSON body), cur (JSON cursor, updated in the same transaction as each unit's data), result/error JSON.
 * Retention: rows of the last KEEP_BACKUPS finished backups per storage prefix (needed for incremental backups),
 * other jobs 7 days. Old tables of a restore (nwpold_…) are dropped 24 h after the restore, the restore quarantine
 * after 7 days (Jobs::housekeeping). A running job whose ticks keep dying does not wait for MAX_DURATION: DeadTicks ends
 * it (E_CRASHED).
 */
final class JobStore
{
    public const KEEP_BACKUPS = 3;
    public const KEEP_OTHER = 7 * 86400;
    public const MAX_DURATION = 12 * 3600;

    public static function createTables(): void
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $c = $wpdb->get_charset_collate();
        $p = $wpdb->prefix . Config::key('');
        $p .= '_';
        dbDelta("CREATE TABLE {$p}jobs (
  op_id char(36) NOT NULL,
  kind varchar(16) NOT NULL,
  state varchar(16) NOT NULL,
  phase varchar(16) NOT NULL,
  prefix varchar(255) NOT NULL,
  set_no int(10) unsigned NOT NULL,
  prev_set_no int(10) unsigned NULL,
  set_root char(64) NULL,
  params longtext NOT NULL,
  cur longtext NOT NULL,
  ticks int(10) unsigned NOT NULL DEFAULT 0,
  fails int(10) unsigned NOT NULL DEFAULT 0,
  started_at bigint(20) unsigned NOT NULL,
  updated_at bigint(20) unsigned NOT NULL,
  finished_at bigint(20) unsigned NULL,
  result longtext NULL,
  error longtext NULL,
  PRIMARY KEY  (op_id),
  KEY state (state),
  KEY prefix_set (prefix(120),set_no)
) ENGINE=InnoDB {$c};");
        dbDelta("CREATE TABLE {$p}job_files (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  op_id char(36) NOT NULL,
  path_hash char(40) NOT NULL,
  path blob NOT NULL,
  kind char(1) NOT NULL,
  walked int(10) unsigned NOT NULL DEFAULT 0,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) NOT NULL DEFAULT 0,
  mode int(10) unsigned NOT NULL DEFAULT 0,
  state tinyint(3) unsigned NOT NULL DEFAULT 0,
  done_bytes bigint(20) unsigned NOT NULL DEFAULT 0,
  chunks longtext NULL,
  why varchar(16) NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY op_path (op_id,path_hash),
  KEY op_kind_state (op_id,kind,state)
) ENGINE=InnoDB {$c};");
        dbDelta("CREATE TABLE {$p}job_chunks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  op_id char(36) NOT NULL,
  chunk_id char(64) NOT NULL,
  object char(64) NOT NULL DEFAULT '',
  pack_seq int(10) unsigned NOT NULL DEFAULT 0,
  off bigint(20) unsigned NOT NULL,
  len int(10) unsigned NOT NULL,
  rec_hash char(64) NOT NULL,
  dek_set int(10) unsigned NOT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY op_chunk (op_id,chunk_id),
  KEY op_object (op_id,object),
  KEY op_pack (op_id,pack_seq)
) ENGINE=InnoDB {$c};");
        dbDelta("CREATE TABLE {$p}job_objects (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  op_id char(36) NOT NULL,
  name varchar(80) NOT NULL,
  kind char(1) NOT NULL,
  idx int(10) unsigned NOT NULL DEFAULT 0,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  sha256 char(64) NOT NULL DEFAULT '',
  state tinyint(3) unsigned NOT NULL DEFAULT 0,
  tries int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY op_name (op_id,name),
  KEY op_state (op_id,state)
) ENGINE=InnoDB {$c};");
        dbDelta("CREATE TABLE {$p}job_tables (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  op_id char(36) NOT NULL,
  ord int(10) unsigned NOT NULL,
  name varchar(64) NOT NULL,
  engine varchar(32) NOT NULL DEFAULT '',
  cols longtext NOT NULL,
  pk longtext NOT NULL,
  schema_chunk char(64) NOT NULL DEFAULT '',
  ranges longtext NOT NULL,
  bounds longtext NOT NULL,
  cur longtext NULL,
  nrows bigint(20) unsigned NOT NULL DEFAULT 0,
  range_idx int(10) unsigned NOT NULL DEFAULT 0,
  state tinyint(3) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY op_ord (op_id,ord)
) ENGINE=InnoDB {$c};");
    }

    /**
     * Tables of the security scan (SLICE-4): pages waiting for the App's ack, and the quick-scan cache (one row per
     * path; data = the file's findings and prepend targets for one rule set, cfg = rules digest + max_file_bytes + scopes).
     */
    public static function createScanTables(): void
    {
        global $wpdb;
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        $c = $wpdb->get_charset_collate();
        $p = $wpdb->prefix . Config::key('') . '_';
        dbDelta("CREATE TABLE {$p}scan_pages (
  op_id char(36) NOT NULL,
  seq int(10) unsigned NOT NULL,
  closed tinyint(3) unsigned NOT NULL DEFAULT 0,
  n_manifest int(10) unsigned NOT NULL DEFAULT 0,
  n_findings int(10) unsigned NOT NULL DEFAULT 0,
  bytes int(10) unsigned NOT NULL DEFAULT 0,
  manifest longtext NOT NULL,
  findings longtext NOT NULL,
  PRIMARY KEY  (op_id,seq)
) ENGINE=InnoDB {$c};");
        dbDelta("CREATE TABLE {$p}scan_files (
  path_hash char(40) NOT NULL,
  size bigint(20) unsigned NOT NULL DEFAULT 0,
  mtime bigint(20) NOT NULL DEFAULT 0,
  ctime bigint(20) NOT NULL DEFAULT 0,
  sha256 char(64) NULL,
  cfg char(64) NOT NULL,
  data longtext NULL,
  seen_at bigint(20) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (path_hash),
  KEY seen_at (seen_at)
) ENGINE=InnoDB {$c};");
    }

    /** @return string[] table names of the engine */
    public static function tables(): array
    {
        global $wpdb;
        $p = $wpdb->prefix . Config::key('') . '_';
        return ["{$p}jobs", "{$p}job_files", "{$p}job_chunks", "{$p}job_objects", "{$p}job_tables", "{$p}scan_pages", "{$p}scan_files"];
    }

    /** @return array<string,mixed>|null */
    public static function get(JobDb $db, string $opId): ?array
    {
        $r = $db->row('SELECT * FROM ' . $db->t('jobs') . ' WHERE op_id = ' . $db->q($opId));
        return $r === null ? null : self::decode($r);
    }

    /** The running job, if any (at most one runs at a time). @return array<string,mixed>|null */
    public static function running(JobDb $db): ?array
    {
        $r = $db->row('SELECT * FROM ' . $db->t('jobs') . " WHERE state = 'running' ORDER BY started_at LIMIT 1");
        return $r === null ? null : self::decode($r);
    }

    /** Finished backup of a set in a storage prefix (rows kept). @return array<string,mixed>|null */
    public static function doneBackup(JobDb $db, string $prefix, int $setNo): ?array
    {
        $r = $db->row('SELECT * FROM ' . $db->t('jobs') . " WHERE kind = 'backup' AND state = 'done' AND prefix = " . $db->q($prefix)
            . ' AND set_no = ' . $setNo . ' ORDER BY finished_at DESC LIMIT 1');
        return $r === null ? null : self::decode($r);
    }

    /** Is the set number already used by a running or finished backup in this prefix? */
    public static function setUsed(JobDb $db, string $prefix, int $setNo): bool
    {
        return $db->value('SELECT 1 FROM ' . $db->t('jobs') . " WHERE kind = 'backup' AND state IN ('running','done') AND prefix = "
            . $db->q($prefix) . ' AND set_no = ' . $setNo . ' LIMIT 1') !== null;
    }

    /** @param array<string,mixed> $job */
    public static function insert(JobDb $db, array $job): void
    {
        $db->exec('INSERT INTO ' . $db->t('jobs') . ' (op_id, kind, state, phase, prefix, set_no, prev_set_no, params, cur, started_at, updated_at) VALUES ('
            . $db->q($job['op_id']) . ',' . $db->q($job['kind']) . ",'running'," . $db->q($job['phase']) . ',' . $db->q($job['prefix']) . ','
            . (int) $job['set_no'] . ',' . ($job['prev_set_no'] === null ? 'NULL' : (int) $job['prev_set_no']) . ','
            . $db->q(self::json($job['params'])) . ',' . $db->q(self::json($job['cur'])) . ',' . (int) $job['started_at'] . ',' . (int) $job['started_at'] . ')');
    }

    /** Cursor and phase of a running job (call inside the unit's transaction). @param array<string,mixed> $cur */
    public static function saveCur(JobDb $db, string $opId, string $phase, array $cur): void
    {
        $db->exec('UPDATE ' . $db->t('jobs') . ' SET phase = ' . $db->q($phase) . ', cur = ' . $db->q(self::json($cur)) . ', updated_at = ' . time()
            . ' WHERE op_id = ' . $db->q($opId));
    }

    /** @param array<string,mixed>|null $result @param array<string,mixed>|null $error */
    public static function finish(JobDb $db, string $opId, string $state, ?array $result, ?array $error, ?string $setRoot = null): void
    {
        $db->exec('UPDATE ' . $db->t('jobs') . ' SET state = ' . $db->q($state) . ', finished_at = ' . time() . ', updated_at = ' . time()
            . ', result = ' . $db->q($result === null ? null : self::json($result)) . ', error = ' . $db->q($error === null ? null : self::json($error))
            . ($setRoot !== null ? ', set_root = ' . $db->q($setRoot) : '') . ' WHERE op_id = ' . $db->q($opId));
    }

    public static function tick(JobDb $db, string $opId, bool $failed): void
    {
        $db->exec('UPDATE ' . $db->t('jobs') . ' SET ticks = ticks + 1, fails = ' . ($failed ? 'fails + 1' : '0') . ', updated_at = ' . time()
            . ' WHERE op_id = ' . $db->q($opId));
    }

    public static function deleteRows(JobDb $db, string $opId): void
    {
        foreach (['job_files', 'job_chunks', 'job_objects', 'job_tables', 'scan_pages', 'jobs'] as $t) {
            $db->exec('DELETE FROM ' . $db->t($t) . ' WHERE op_id = ' . $db->q($opId));
        }
    }

    /** Retention of job rows (see class comment). @return string[] op_ids removed */
    public static function prune(JobDb $db, int $now): array
    {
        $gone = [];
        $keep = [];
        foreach ($db->rows('SELECT op_id, prefix FROM ' . $db->t('jobs') . " WHERE kind = 'backup' AND state = 'done' ORDER BY finished_at DESC") as $r) {
            $keep[$r['prefix']][] = $r['op_id'];
        }
        foreach ($keep as $prefix => $ids) {
            foreach (array_slice($ids, self::KEEP_BACKUPS) as $id) {
                self::deleteRows($db, $id);
                $gone[] = $id;
            }
        }
        foreach ($db->rows('SELECT op_id FROM ' . $db->t('jobs') . " WHERE state <> 'running' AND NOT (kind = 'backup' AND state = 'done') AND finished_at < "
            . ($now - self::KEEP_OTHER)) as $r) {
            self::deleteRows($db, $r['op_id']);
            $gone[] = $r['op_id'];
        }
        return $gone;
    }

    /** @param array<string,mixed> $r @return array<string,mixed> */
    private static function decode(array $r): array
    {
        foreach (['params', 'cur', 'result', 'error'] as $k) {
            $r[$k] = $r[$k] === null ? null : json_decode((string) $r[$k], true);
        }
        foreach (['set_no', 'ticks', 'fails', 'started_at', 'updated_at'] as $k) {
            $r[$k] = (int) $r[$k];
        }
        $r['prev_set_no'] = $r['prev_set_no'] === null ? null : (int) $r['prev_set_no'];
        $r['finished_at'] = $r['finished_at'] === null ? null : (int) $r['finished_at'];
        return $r;
    }

    /** @param mixed $v */
    public static function json($v): string
    {
        return (string) json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }
}
