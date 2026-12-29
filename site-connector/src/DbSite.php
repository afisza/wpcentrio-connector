<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\DbOwners;

/**
 * What SLICE-5 reads about the site's database (no WordPress object API, plain SQL through JobDb):
 *  - which tables belong to THIS site: name = $table_prefix + rest, unless the rest falls under the prefix of another
 *    installation in the same database (a prefix P' that starts with ours and has its own P'options / P'posts table, e.g.
 *    "wp_shop_" next to "wp_"), so "wp_" never swallows "wp_shop_…" (SLICE-5 §2);
 *  - table statistics from information_schema (estimates for InnoDB; stats expiry 0 on MySQL 8 so they are current);
 *  - installed plugin slugs (directories and single files of wp-content/plugins, active or not), autoload values, the
 *    Action Scheduler tables, whether the DB host is local, free disk.
 */
final class DbSite
{
    public const ALL = 'all';
    public const GB = 1073741824;
    public const MB = 1048576;

    private JobDb $db;
    private string $prefix;

    public function __construct(JobDb $db)
    {
        $this->db = $db;
        $this->prefix = $db->wpPrefix();
        // MySQL 8 caches information_schema.TABLES statistics for a day by default; the audit wants them now.
        @$db->mysqli()->query('SET SESSION information_schema_stats_expiry = 0');
    }

    public function prefix(): string
    {
        return $this->prefix;
    }

    /** Core table name of this site, e.g. "posts" → "wp_posts". */
    public function t(string $bare): string
    {
        return $this->prefix . $bare;
    }

    /**
     * Base tables of the schema with their statistics, split into the site's tables and others.
     * @return array{site:array<int,array<string,mixed>>,other:array<int,array<string,mixed>>,other_prefixes:string[]}
     */
    public function tables(): array
    {
        $all = $this->db->rows('SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_COLLATION AS collation, TABLE_ROWS AS rows_est, DATA_LENGTH AS data,'
            . ' INDEX_LENGTH AS idx, DATA_FREE AS free, UPDATE_TIME AS update_time, AVG_ROW_LENGTH AS avg_row FROM information_schema.TABLES'
            . " WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'");
        $names = array_map(static function (array $r): string {
            return (string) $r['name'];
        }, $all);
        $others = $this->otherPrefixes($names);
        $ft = [];
        foreach ($this->db->rows("SELECT DISTINCT TABLE_NAME AS t FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND INDEX_TYPE = 'FULLTEXT'") as $r) {
            $ft[(string) $r['t']] = true;
        }
        $site = [];
        $other = [];
        foreach ($all as $r) {
            $name = (string) $r['name'];
            $row = ['name' => $name, 'engine' => (string) ($r['engine'] ?? ''), 'collation' => (string) ($r['collation'] ?? ''),
                'rows_est' => (int) $r['rows_est'], 'data' => (int) $r['data'], 'index' => (int) $r['idx'], 'free' => (int) $r['free'],
                'fulltext' => isset($ft[$name]), 'update_time' => self::iso($r['update_time']), 'avg_row' => (int) $r['avg_row']];
            if ($this->isSiteTable($name, $others)) {
                $site[] = $row;
            } else {
                $other[] = $row;
            }
        }
        $size = static function (array $a, array $b): int {
            return [$b['data'] + $b['index'], $a['name']] <=> [$a['data'] + $a['index'], $b['name']];
        };
        usort($site, $size);
        usort($other, $size);
        return ['site' => $site, 'other' => $other, 'other_prefixes' => $others];
    }

    /** Does the table belong to this site (see class comment)? @param string[] $otherPrefixes */
    public function isSiteTable(string $name, array $otherPrefixes): bool
    {
        if (strncmp($name, $this->prefix, strlen($this->prefix)) !== 0 || strlen($name) === strlen($this->prefix)) {
            return false;
        }
        $bare = substr($name, strlen($this->prefix));
        if (DbOwners::isCoreTable($bare)) {
            return true;
        }
        foreach ($otherPrefixes as $p) {
            if (strncmp($name, $p, strlen($p)) === 0) {
                return false;
            }
        }
        return true;
    }

    /** One table of this site by exact name (for db.optimize): its statistics row, or null. @return array<string,mixed>|null */
    public function siteTable(string $name): ?array
    {
        foreach ($this->tables()['site'] as $t) {
            if ($t['name'] === $name) {
                return $t;
            }
        }
        return null;
    }

    /**
     * Prefixes of other installations in the same schema that start with this site's prefix: P' with P'options or P'posts
     * (P' ≠ prefix). @param string[] $names @return string[]
     */
    public function otherPrefixes(array $names): array
    {
        $set = array_flip($names);
        $out = [];
        foreach ($names as $n) {
            foreach (['options', 'posts'] as $core) {
                $l = strlen($core);
                if (strlen($n) > $l && substr($n, -$l) === $core) {
                    $p = substr($n, 0, -$l);
                    if ($p !== $this->prefix && strncmp($p, $this->prefix, strlen($this->prefix)) === 0 && isset($set[$p . 'options'], $set[$p . 'posts'])) {
                        $out[$p] = true;
                    }
                }
            }
        }
        $out = array_keys($out);
        sort($out, SORT_STRING);
        return $out;
    }

    public function exists(string $table): bool
    {
        return $this->db->value('SELECT 1 FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ' . $this->db->q($table)) !== null;
    }

    /** Action Scheduler tables of this site exist (actions and logs). */
    public function hasActionScheduler(): bool
    {
        return $this->exists($this->t('actionscheduler_actions')) && $this->exists($this->t('actionscheduler_logs'));
    }

    /** Autoload values WordPress loads (6.6+: yes, on, auto-on, auto). @return string[] */
    public static function autoloadValues(): array
    {
        if (function_exists('wp_autoload_values_to_autoload')) {
            $v = array_values(array_filter((array) wp_autoload_values_to_autoload(), 'is_string'));
            if ($v !== []) {
                return $v;
            }
        }
        return ['yes'];
    }

    public function autoloadIn(): string
    {
        return 'autoload IN (' . implode(',', array_map([$this->db, 'q'], self::autoloadValues())) . ')';
    }

    /** Plugin slugs present (directory names and single-file plugin basenames), active or not. @return string[] */
    public static function installedSlugs(): array
    {
        $out = [];
        $dir = defined('WP_PLUGIN_DIR') ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins';
        foreach (scandir($dir) ?: [] as $e) {
            if ($e === '.' || $e === '..' || $e[0] === '.') {
                continue;
            }
            if (is_dir($dir . '/' . $e)) {
                $out[] = $e;
            } elseif (substr($e, -4) === '.php') {
                $out[] = substr($e, 0, -4);
            }
        }
        sort($out, SORT_STRING);
        return $out;
    }

    /** DB_HOST is this machine (localhost, 127.0.0.1, ::1, a socket). */
    public static function hostLocal(): bool
    {
        $h = defined('DB_HOST') ? strtolower(trim((string) DB_HOST)) : 'localhost';
        if ($h === '' || $h[0] === '/' || strpos($h, ':/') !== false) {
            return true;
        }
        $host = preg_replace('/:\d+\z/', '', $h);
        $host = trim((string) $host, '[]');
        return in_array($host, ['localhost', '127.0.0.1', '::1'], true) || strncmp($h, 'localhost:', 10) === 0;
    }

    /**
     * Free disk of the hosting (where the private area lives), null when unknown. Dev builds honour the env
     * NWP_TEST_DISK_FREE (bytes) so the live test can provoke E_DISK.
     */
    public static function diskFree(?string $dir = null): ?int
    {
        if (Config::loaded() && Config::profile() === 'dev') {
            $t = getenv('NWP_TEST_DISK_FREE');
            if (is_string($t) && preg_match('/\A[0-9]{1,15}\z/', $t) === 1) {
                return (int) $t;
            }
        }
        if (!function_exists('disk_free_space') || Fs::disabled('disk_free_space')) {
            return null;
        }
        $f = @disk_free_space($dir ?? ABSPATH);
        return is_float($f) || is_int($f) ? (int) $f : null;
    }

    /** "MySQL" | "MariaDB" and the x.y.z version. @return array{0:string,1:string} */
    public function server(): array
    {
        $v = (string) $this->db->value('SELECT VERSION()');
        preg_match('/\A(\d+\.\d+\.\d+)/', $v, $m);
        return [stripos($v, 'mariadb') !== false ? 'MariaDB' : 'MySQL', $m[1] ?? ''];
    }

    public function filePerTable(): bool
    {
        return (string) $this->db->value('SELECT @@innodb_file_per_table') === '1';
    }

    /** Highest primary key of a table (0 when empty). */
    public function maxId(string $table, string $pk): int
    {
        return (int) $this->db->value('SELECT COALESCE(MAX(' . JobDb::ident($pk) . '), 0) FROM ' . JobDb::ident($table));
    }

    /** @param mixed $v */
    public static function iso($v): ?string
    {
        if (!is_string($v) || $v === '' || strncmp($v, '0000', 4) === 0) {
            return null;
        }
        $t = strtotime($v . ' UTC');
        return $t === false ? null : gmdate('Y-m-d\TH:i:s\Z', $t);
    }

    /** ASCII text for reasons and names in results (bounded). */
    public static function ascii(string $s, int $max = 191): string
    {
        return substr((string) preg_replace('/[^\x20-\x7e]/', '?', $s), 0, $max);
    }

    /** UTF-8 text without control characters (option names), bounded. */
    public static function text(string $s, int $max = 191): string
    {
        if (preg_match('//u', $s) !== 1) {
            return self::ascii($s, $max);
        }
        $s = (string) preg_replace('/[\x00-\x1f\x7f]/', '?', $s);
        return strlen($s) > $max ? (function_exists('mb_strcut') ? mb_strcut($s, 0, $max, 'UTF-8') : substr($s, 0, $max)) : $s;
    }
}
