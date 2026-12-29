<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Json;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\SqlDump;

/**
 * Local database copy before a core update (SLICE-2B §1), in the same SQL format as backup sets (SqlDump), stored in the
 * snapshot directory of the private area:
 *   db/index.json   canonical JSON {db_version, prefix, tables:[{name, create, cols:[[name, binary]], rows, file, sha256, bytes}]}
 *   db/<n>.sql      "INSERT INTO `<table>` (…) VALUES\n(…),\n(…);\n" statements of one table
 * Only the WordPress core tables are copied: they are what wp_upgrade() changes. wp_options without transients (except
 * WordPress's three update-check site transients) and
 * without the connector's own rows (its pairing state, counters and guard state must never go back in time).
 * The restore builds every table under a temporary name, puts the connector's current rows into the options copy and
 * switches all tables with one atomic RENAME TABLE; the replaced tables are dropped afterwards.
 * Uses the mysqli connection of $wpdb directly (binary-safe, unbuffered reads), like the backup engine.
 */
final class CoreDb
{
    /** Above this size of the site's tables the local copy is skipped (a verified full backup or "bez kopii" instead). */
    public const MAX_BYTES = 2147483648;   // D57 (connector 0.9.0): 2 GiB, 512 MiB before
    public const TABLES = ['commentmeta', 'comments', 'links', 'options', 'postmeta', 'posts', 'term_relationships', 'term_taxonomy',
        'termmeta', 'terms', 'usermeta', 'users'];
    private const BINARY_TYPES = ['binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'bit', 'geometry', 'point',
        'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection', 'geomcollection'];
    private const BATCH_BYTES = 1048576;
    /** CoreDb::shared(): besides these, every wc_*, woocommerce_* and actionscheduler_* table. */
    private const SHARED = ['commentmeta', 'comments', 'links', 'postmeta', 'posts', 'term_relationships', 'term_taxonomy', 'termmeta',
        'terms', 'usermeta', 'users'];

    private \mysqli $db;
    private string $prefix;

    public function __construct()
    {
        global $wpdb;
        if (!isset($wpdb) || !($wpdb->dbh instanceof \mysqli)) {
            throw new Refuse('E_ENV', 'the database connection is not mysqli');
        }
        $this->db = $wpdb->dbh;
        $this->prefix = (string) $wpdb->prefix;
    }

    /** The size limit; a dev build may lower it with the constant {KEY}_CORE_DUMP_MAX (tests). */
    public static function limit(): int
    {
        $c = strtoupper(Config::key('core_dump_max'));
        if (Config::profile() === 'dev' && defined($c) && is_int(constant($c)) && constant($c) > 0) {
            return (int) constant($c);
        }
        return self::MAX_BYTES;
    }

    /** Bytes (data + indexes) of the site's tables (siteTables()). */
    public function siteBytes(): int
    {
        $like = $this->esc(str_replace(['\\', '_', '%'], ['\\\\', '\\_', '\\%'], $this->prefix)) . '%';
        $mine = array_flip($this->siteTables());
        $r = $this->query("SELECT TABLE_NAME, COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) FROM information_schema.TABLES
            WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE '{$like}'");
        $bytes = 0;
        while (($row = $r->fetch_row()) !== null) {
            if (isset($mine[(string) $row[0]])) {
                $bytes += (int) $row[1];
            }
        }
        $r->free();
        return $bytes;
    }

    /** db_version as stored (never from the object cache). */
    public function dbVersion(): ?int
    {
        $v = $this->value('SELECT option_value FROM ' . SqlDump::ident($this->prefix . 'options') . " WHERE option_name = 'db_version'");
        return $v === null || !ctype_digit((string) $v) ? null : (int) $v;
    }

    /**
     * Writes the copy into $dir (created). $withSums (SLICE-11): the CHECKSUM TABLE of each table taken right after its rows
     * were read ("sums"), so a later comparison sees what changed since that table was copied, not since the whole copy
     * ended (review 2026-12-10). @return array{tables:int,rows:int,bytes:int,sha256:string,db_version:?int,sums?:array<string,?string>}
     */
    public function dump(string $dir, ?array $only = null, bool $withSums = false): array
    {
        $sums = [];
        if (!Fs::mkdir($dir)) {
            throw new Refuse('E_ENV', 'cannot create the database copy directory');
        }
        $tables = [];
        $rowsTotal = 0;
        $bytesTotal = 0;
        $list = $only ?? $this->coreTables();
        if (count($list) > 999) {
            throw new Refuse('E_POLICY', 'copy_too_large', true);
        }
        foreach (array_values($list) as $i => $name) {
            $create = $this->row('SHOW CREATE TABLE ' . SqlDump::ident($name));
            $schema = SqlDump::schema((string) ($create[1] ?? ''));
            try {
                SqlDump::checkCreate($schema, $name);
            } catch (ProtocolException $e) {
                throw new Refuse('E_ENV', 'unexpected table definition of ' . $name);
            }
            $cols = $this->columns($name);
            $file = $i . '.sql';
            [$rows, $bytes, $sha] = $this->dumpRows($name, $cols, $dir . '/' . $file);
            if ($withSums) {
                $sums[$name] = $this->checksum($name);
            }
            $tables[] = ['name' => $name, 'create' => $schema, 'cols' => $cols, 'rows' => $rows, 'file' => $file, 'sha256' => $sha, 'bytes' => $bytes];
            $rowsTotal += $rows;
            $bytesTotal += $bytes;
        }
        $index = Json::canonical(['db_version' => $this->dbVersion(), 'prefix' => $this->prefix, 'tables' => $tables]);
        if (@file_put_contents($dir . '/index.json', $index, LOCK_EX) !== strlen($index)) {
            throw new Refuse('E_ENV', 'cannot write the database copy index');
        }
        return ['tables' => count($tables), 'rows' => $rowsTotal, 'bytes' => $bytesTotal, 'sha256' => hash('sha256', $index),
            'db_version' => $this->dbVersion()] + ($withSums ? ['sums' => $sums] : []);
    }

    /**
     * SLICE-11 (review 2026-12-10): right before the operation, every table of the copy whose CHECKSUM moved since it was
     * copied ($sums, dump(withSums)) is copied again, so the row delta taken after the operation compares with a state
     * seconds old, not with one minutes old (a shop's orders, a cron job's rows written meanwhile are not the operation's).
     * @param array<string,?string> $sums
     * @return array{sha256:string,sums:array<string,?string>,redumped:string[]}
     */
    public function refresh(string $dir, string $indexSha256, array $sums): array
    {
        $index = $this->index($dir, $indexSha256, false);
        $now = $this->checksums(array_map(static fn ($t) => (string) $t['name'], $index['tables']));
        $redumped = [];
        foreach ($index['tables'] as $i => $t) {
            $name = (string) $t['name'];
            if ($now[$name] === null || ($sums[$name] ?? null) === $now[$name]) {
                continue;
            }
            $create = $this->row('SHOW CREATE TABLE ' . SqlDump::ident($name));
            $schema = SqlDump::schema((string) ($create[1] ?? ''));
            try {
                SqlDump::checkCreate($schema, $name);
            } catch (ProtocolException $e) {
                throw new Refuse('E_ENV', 'unexpected table definition of ' . $name);
            }
            $cols = $this->columns($name);
            $file = (string) $t['file'];
            if (file_exists($dir . '/' . $file) && !@unlink($dir . '/' . $file)) {
                throw new Refuse('E_ENV', 'cannot write the database copy');
            }
            [$rows, $bytes, $sha] = $this->dumpRows($name, $cols, $dir . '/' . $file);
            $sums[$name] = $this->checksum($name);
            $index['tables'][$i] = ['name' => $name, 'create' => $schema, 'cols' => $cols, 'rows' => $rows, 'file' => $file, 'sha256' => $sha,
                'bytes' => $bytes];
            $redumped[] = $name;
        }
        if ($redumped === []) {
            return ['sha256' => $indexSha256, 'sums' => $sums, 'redumped' => []];
        }
        $json = Json::canonical(['db_version' => $this->dbVersion(), 'prefix' => $this->prefix, 'tables' => array_values($index['tables'])]);
        if (@file_put_contents($dir . '/index.json', $json, LOCK_EX) !== strlen($json)) {
            throw new Refuse('E_ENV', 'cannot write the database copy index');
        }
        return ['sha256' => hash('sha256', $json), 'sums' => $sums, 'redumped' => $redumped];
    }

    /**
     * Puts the copy back (all core tables at once). Refuses (E_DRIFT) when the copy is not exactly what was recorded.
     * @return array{tables:int,rows:int,db_version:?int}
     */
    public function restore(string $dir, string $indexSha256): array
    {
        return $this->swap($dir, $indexSha256, null);
    }

    /**
     * SLICE-11: puts back whole tables of the copy (all of them, or only $only), each built under a temporary name and
     * switched with one atomic RENAME TABLE (the undo of an install's activation, at most 2 h after the copy). A core copy
     * ($only null) accepts only core tables, as before.
     * @param string[]|null $only
     * @return array{tables:int,rows:int,db_version:?int}
     */
    public function swap(string $dir, string $indexSha256, ?array $only): array
    {
        $index = $this->index($dir, $indexSha256, $only === null);
        if ($only !== null) {
            $want = array_flip($only);
            $index['tables'] = array_values(array_filter($index['tables'], static function ($t) use ($want): bool {
                return isset($want[(string) $t['name']]);
            }));
            if ($index['tables'] === []) {
                return ['tables' => 0, 'rows' => 0, 'db_version' => $this->dbVersion()];
            }
        }
        return $this->swapIndex($dir, $index);
    }

    /**
     * SLICE-11 "Przywróć" after an uninstall: a table of $create that is gone now is created from the copy; into every other
     * named table (and a $create table that exists again) the rows of the copy that are missing now are inserted (INSERT
     * IGNORE: primary and unique keys decide). Nothing written since the copy is removed or overwritten. A table without a
     * primary key or a unique key of NOT NULL columns is left alone (named in "skipped"): INSERT IGNORE would add every
     * row of the copy again (review 2026-12-10).
     * A shared table (CoreDb::shared: posts, users, terms, comments, the shop, the queue) of $readd is left alone too
     * (named in "shared"): without a row record nobody can tell the rows the operation deleted from those other people
     * deleted since the copy, and re-adding all of them brings back deleted posts, users and capabilities (review
     * 2026-12-11). A table of $create, dropped by the operation, comes back whole even when shared: all its rows were gone.
     * @param string[] $create @param string[] $readd
     * @return array{created:string[],readded:string[],rows:int,skipped:string[],shared:string[]}
     */
    public function readd(string $dir, string $indexSha256, array $create, array $readd): array
    {
        $index = $this->index($dir, $indexSha256, false);
        $live = array_flip($this->existing());
        $byName = [];
        foreach ($index['tables'] as $i => $t) {
            $byName[(string) $t['name']] = [$i, $t];
        }
        $tag = bin2hex(random_bytes(3));
        $created = [];
        $readded = [];
        $skipped = [];
        $shared = [];
        $rows = 0;
        foreach (array_values(array_unique(array_merge($create, $readd))) as $name) {
            if (!isset($byName[$name])) {
                throw new Refuse('E_DRIFT', 'copy_missing', true);
            }
            if (!in_array($name, $create, true) && $this->shared($name)) {
                $shared[] = $name;
                continue;
            }
            [$i, $t] = $byName[$name];
            $cols = array_map(static function ($c): string {
                return (string) $c[0];
            }, (array) $t['cols']);
            if (!isset($live[$name])) {
                $this->exec((string) $t['create']);
                try {
                    $rows += $this->load($dir . '/' . $t['file'], $name, $name, $cols);
                } catch (\Throwable $e) {
                    $this->db->query('DROP TABLE IF EXISTS ' . SqlDump::ident($name));
                    throw $e;
                }
                $created[] = $name;
                continue;
            }
            if ($this->keyColumns($name) === null) {
                $skipped[] = $name;
                continue;
            }
            $tmp = $this->prefix . 'r' . $tag . '_' . $i;
            try {
                [$create0] = SqlDump::rewriteConstraints(SqlDump::retarget((string) $t['create'], $name, $tmp),
                    static function (int $n, string $c) use ($tag): string {
                        return substr('r' . $tag . '_' . $n . '_' . $c, 0, 64);
                    }, []);
            } catch (ProtocolException $e) {
                throw new Refuse('E_DRIFT', 'database copy file missing or changed');
            }
            $this->exec($create0);
            try {
                $this->load($dir . '/' . $t['file'], $name, $tmp, $cols);
                $list = implode(',', array_map([SqlDump::class, 'ident'], $cols));
                $this->exec('INSERT IGNORE INTO ' . SqlDump::ident($name) . " ({$list}) SELECT {$list} FROM " . SqlDump::ident($tmp));
                $rows += max(0, (int) $this->db->affected_rows);
            } finally {
                $this->db->query('DROP TABLE IF EXISTS ' . SqlDump::ident($tmp));
            }
            $readded[] = $name;
        }
        if (function_exists('wp_cache_flush')) {
            wp_cache_flush();
        }
        return ['created' => $created, 'readded' => $readded, 'rows' => $rows, 'skipped' => $skipped, 'shared' => $shared];
    }

    /**
     * Connector 0.8.3: what one operation (an uninstall, an activation) changed in the site tables, row by row, against a
     * copy taken right before it ($copyDir, CoreDb::dump). $tables: tables of the copy whose CHECKSUM differs now. Rows are
     * matched by the table's primary key (or a unique key of NOT NULL columns) and compared column by column on their
     * bytes (NULL-safe). For each table that differs, two files go into $out (SqlDump format, statements on the table):
     *   <n>.before.sql  the copy's rows the operation deleted or changed (their state before it)
     *   <n>.after.sql   the rows the operation added or changed (their state right after it)
     * and delta.json (canonical {format, prefix, tables:[{name, create, cols, key, before:{file,rows,sha256}, after:{…}}]}).
     * Never part of a delta: transients and the connector's own options (wp_options), and tables without such a key or whose
     * columns changed (named in "skipped": a restore cannot match their rows).
     * Review 2026-12-11 (components #4): the smallest tables of the copy first, and with $checkpoint, after each table but
     * the last, the tables finished so far are made a delta of their own (index delta-<n>.json, never written again) and
     * handed to $checkpoint ("index" names it); a request killed during the delta of a large table (posts, postmeta) loses
     * only that table and the ones after it. "done": the tables of $tables the delta looked at (with rows or not).
     * @param string[] $tables @param (callable(array<string,mixed>):void)|null $checkpoint
     * @return array{sha256:string,tables:list<array{added:int,changed:int,deleted:int,name:string}>,skipped:string[],done:string[]}
     */
    public function delta(string $copyDir, string $copySha, array $tables, string $out, ?callable $checkpoint = null): array
    {
        $index = $this->index($copyDir, $copySha, false);
        if (!Fs::mkdir($out)) {
            throw new Refuse('E_ENV', 'cannot create the delta directory');
        }
        $byName = [];
        foreach ($index['tables'] as $t) {
            $byName[(string) $t['name']] = $t;
        }
        $live = array_flip($this->existing());
        $tag = bin2hex(random_bytes(3));
        $entries = [];
        $summary = [];
        $skipped = [];
        $done = [];
        $list = array_values(array_unique(array_map('strval', $tables)));
        $size = static fn (string $n): int => (int) ($byName[$n]['bytes'] ?? 0);
        usort($list, static fn (string $a, string $b): int => [$size($a), $a] <=> [$size($b), $b]);
        foreach ($list as $i => $name) {
            if ($checkpoint !== null && $i > 0) {
                // the tables before this one, as a delta of their own: what "Przywróć" applies if the request ends here
                $json = Json::canonical(['format' => 'NWP-DELTA/1', 'prefix' => $this->prefix, 'tables' => $entries]);
                $file = 'delta-' . count($done) . '.json';
                if (@file_put_contents($out . '/' . $file, $json, LOCK_EX) !== strlen($json)) {
                    throw new Refuse('E_ENV', 'cannot write the delta index');
                }
                $checkpoint(['done' => $done, 'index' => $file, 'sha256' => hash('sha256', $json), 'skipped' => $skipped, 'tables' => $summary]);
            }
            $done[] = $name;
            $t = $byName[$name] ?? null;
            if ($t === null || !isset($live[$name])) {
                continue;
            }
            $cols = array_map(static fn ($c) => (string) $c[0], (array) $t['cols']);
            $key = $this->keyColumns($name);
            if (array_map(static fn ($c) => $c[0], $this->columns($name)) !== $cols || $key === null || array_diff($key, $cols) !== []) {
                $skipped[] = $name;
                continue;
            }
            $tmp = $this->prefix . 'd' . $tag . '_' . $i;
            $this->tempFrom((string) $t['create'], $name, $tmp, 'd' . $tag . '_' . $i);
            try {
                $this->load($copyDir . '/' . $t['file'], $name, $tmp, $cols);
                $l = SqlDump::ident($name);
                $s = SqlDump::ident($tmp);
                $k = self::keyEq($key, 'l', 's');
                $same = self::same($cols, 'l', 's');
                $fl = $this->noise($name, 'l');
                $fs = $this->noise($name, 's');
                $added = (int) $this->value("SELECT COUNT(*) FROM {$l} l WHERE {$fl} AND NOT EXISTS (SELECT 1 FROM {$s} s WHERE {$k})");
                $deleted = (int) $this->value("SELECT COUNT(*) FROM {$s} s WHERE {$fs} AND NOT EXISTS (SELECT 1 FROM {$l} l WHERE {$k})");
                $changed = (int) $this->value("SELECT COUNT(*) FROM {$l} l JOIN {$s} s ON {$k} WHERE {$fl} AND NOT ({$same})");
                [$bRows, , $bSha] = $this->dumpRows($name, (array) $t['cols'], $out . '/' . $i . '.before.sql',
                    'SELECT ' . self::colList($cols, 's') . " FROM {$s} s WHERE {$fs} AND NOT EXISTS (SELECT 1 FROM {$l} l WHERE {$k} AND {$same})");
                [$aRows, , $aSha] = $this->dumpRows($name, (array) $t['cols'], $out . '/' . $i . '.after.sql',
                    'SELECT ' . self::colList($cols, 'l') . " FROM {$l} l WHERE {$fl} AND NOT EXISTS (SELECT 1 FROM {$s} s WHERE {$k} AND {$same})");
            } finally {
                $this->dropTemp($tmp);
            }
            if ($aRows + $bRows === 0) {
                @unlink($out . '/' . $i . '.before.sql');
                @unlink($out . '/' . $i . '.after.sql');
                continue;   // only transients or the connector's own rows changed
            }
            $entries[] = ['after' => ['file' => $i . '.after.sql', 'rows' => $aRows, 'sha256' => $aSha], 'before' => ['file' => $i . '.before.sql',
                'rows' => $bRows, 'sha256' => $bSha], 'cols' => $t['cols'], 'create' => $t['create'], 'key' => $key, 'name' => $name];
            $summary[] = ['added' => $added, 'changed' => $changed, 'deleted' => $deleted, 'name' => $name];
        }
        $json = Json::canonical(['format' => 'NWP-DELTA/1', 'prefix' => $this->prefix, 'tables' => $entries]);
        if (@file_put_contents($out . '/delta.json', $json, LOCK_EX) !== strlen($json)) {
            throw new Refuse('E_ENV', 'cannot write the delta index');
        }
        return ['sha256' => hash('sha256', $json), 'tables' => $summary, 'skipped' => $skipped, 'done' => $done];
    }

    /**
     * Connector 0.8.3: undoes a delta (CoreDb::delta) on the rows it names, and on nothing else. In one transaction per
     * call: a row the operation added or changed is removed only while it is still exactly as the operation left it; then
     * the rows as they were before the operation are inserted where their key is free (INSERT IGNORE: primary and unique
     * keys decide). A row somebody changed or re-created since is kept as it is now and counted in "kept". Tables that are
     * gone or whose columns changed are left out ("missing").
     * Shared tables (content, users, shop and queue tables: SHARED, review 2026-12-10) other people and processes write all
     * the time: there only the rows the operation deleted come back (INSERT IGNORE); nothing is removed or reverted, and
     * the table is named in "partial".
     * $index: delta.json, or delta-<n>.json of a delta the request did not finish (CoreDb::delta $checkpoint).
     * @return array{tables:string[],removed:int,restored:int,kept:int,missing:string[],partial:string[]}
     */
    public function applyDelta(string $dir, string $sha, string $index = 'delta.json'): array
    {
        if (preg_match('/\Adelta(-[0-9]{1,4})?\.json\z/', $index) !== 1) {
            throw new Refuse('E_DRIFT', 'database delta missing or changed');
        }
        $raw = @file_get_contents($dir . '/' . $index);
        if (!is_string($raw) || !hash_equals($sha, hash('sha256', $raw))) {
            throw new Refuse('E_DRIFT', 'database delta missing or changed');
        }
        $index = json_decode($raw, true, 64);
        if (!is_array($index) || ($index['format'] ?? null) !== 'NWP-DELTA/1' || ($index['prefix'] ?? null) !== $this->prefix
            || !is_array($index['tables'] ?? null)) {
            throw new Refuse('E_DRIFT', 'database delta of another site or format');
        }
        foreach ($index['tables'] as $t) {
            $name = (string) ($t['name'] ?? '');
            $ok = strncmp($name, $this->prefix, strlen($this->prefix)) === 0 && is_array($t['key'] ?? null) && $t['key'] !== [];
            foreach (['before', 'after'] as $side) {
                $f = (string) ($t[$side]['file'] ?? '');
                $ok = $ok && preg_match('/\A[0-9]{1,3}\.' . $side . '\.sql\z/', $f) === 1 && is_file($dir . '/' . $f)
                    && hash_equals((string) ($t[$side]['sha256'] ?? ''), (string) hash_file('sha256', $dir . '/' . $f));
            }
            try {
                SqlDump::checkCreate((string) ($t['create'] ?? ''), $name);
            } catch (ProtocolException $e) {
                $ok = false;
            }
            if (!$ok) {
                throw new Refuse('E_DRIFT', 'database delta file missing or changed');
            }
        }
        $live = array_flip($this->existing());
        $tag = bin2hex(random_bytes(3));
        $made = [];
        $work = [];
        $missing = [];
        $out = ['tables' => [], 'removed' => 0, 'restored' => 0, 'kept' => 0, 'missing' => [], 'partial' => []];
        try {
            foreach ($index['tables'] as $i => $t) {
                $name = (string) $t['name'];
                $cols = array_map(static fn ($c) => (string) $c[0], (array) $t['cols']);
                $key = array_map('strval', (array) $t['key']);
                if (!isset($live[$name]) || array_map(static fn ($c) => $c[0], $this->columns($name)) !== $cols || array_diff($key, $cols) !== []) {
                    $missing[] = $name;
                    continue;
                }
                $a = $this->prefix . 'a' . $tag . '_' . $i;
                $b = $this->prefix . 'b' . $tag . '_' . $i;
                $this->tempFrom((string) $t['create'], $name, $a, 'a' . $tag . '_' . $i);
                $made[] = $a;
                $this->load($dir . '/' . $t['after']['file'], $name, $a, $cols);
                $this->tempFrom((string) $t['create'], $name, $b, 'b' . $tag . '_' . $i);
                $made[] = $b;
                $this->load($dir . '/' . $t['before']['file'], $name, $b, $cols);
                $work[] = [$name, $a, $b, $cols, $key];
            }
            $this->exec('START TRANSACTION');
            try {
                foreach ($work as [$name, $a, $b, $cols, $key]) {
                    $l = SqlDump::ident($name);
                    $ai = SqlDump::ident($a);
                    $bi = SqlDump::ident($b);
                    $kla = self::keyEq($key, 'l', 'a');
                    $list = self::colList($cols, null);
                    if ($this->shared($name)) {
                        $this->exec("INSERT IGNORE INTO {$l} ({$list}) SELECT {$list} FROM {$bi}");
                        $ins = max(0, (int) $this->db->affected_rows);
                        $out['restored'] += $ins;
                        $out['kept'] += max(0, (int) $this->value("SELECT COUNT(*) FROM {$bi}") - $ins)
                            + (int) $this->value("SELECT COUNT(*) FROM {$ai} a JOIN {$l} l ON {$kla} WHERE NOT EXISTS (SELECT 1 FROM {$bi} b WHERE "
                                . self::keyEq($key, 'b', 'a') . ')');
                        $out['tables'][] = $name;
                        $out['partial'][] = $name;
                        continue;
                    }
                    $out['kept'] += (int) $this->value("SELECT COUNT(*) FROM {$ai} a JOIN {$l} l ON {$kla} WHERE NOT (" . self::same($cols, 'l', 'a') . ')'
                        . " AND NOT EXISTS (SELECT 1 FROM {$bi} b WHERE " . self::keyEq($key, 'b', 'a') . ')');
                    $this->exec("DELETE l FROM {$l} l JOIN {$ai} a ON {$kla} AND " . self::same($cols, 'l', 'a'));
                    $out['removed'] += max(0, (int) $this->db->affected_rows);
                    $this->exec("INSERT IGNORE INTO {$l} ({$list}) SELECT {$list} FROM {$bi}");
                    $ins = max(0, (int) $this->db->affected_rows);
                    $out['restored'] += $ins;
                    $out['kept'] += max(0, (int) $this->value("SELECT COUNT(*) FROM {$bi}") - $ins);
                    $out['tables'][] = $name;
                }
                $this->exec('COMMIT');
            } catch (\Throwable $e) {
                $this->db->query('ROLLBACK');
                throw $e;
            }
        } finally {
            foreach ($made as $t) {
                $this->dropTemp($t);
            }
        }
        if (function_exists('wp_cache_flush')) {
            wp_cache_flush();
        }
        $out['missing'] = $missing;
        return $out;
    }

    /**
     * A table other people and processes write all the time (posts, comments, users, terms, links and their meta; the
     * shop's and the job queue's tables): a delta of it may hold their rows too, so it is never reverted row by row.
     */
    public function shared(string $table): bool
    {
        if (strncmp($table, $this->prefix, strlen($this->prefix)) !== 0) {
            return true;
        }
        $rest = substr($table, strlen($this->prefix));
        return in_array($rest, self::SHARED, true) || strncmp($rest, 'wc_', 3) === 0 || strncmp($rest, 'woocommerce_', 12) === 0
            || strncmp($rest, 'actionscheduler_', 16) === 0;
    }

    /** @return string[]|null the primary key's columns, else those of a unique key of NOT NULL columns, else null */
    private function keyColumns(string $table): ?array
    {
        $r = $this->query('SELECT s.INDEX_NAME, s.COLUMN_NAME, c.IS_NULLABLE FROM information_schema.STATISTICS s JOIN information_schema.COLUMNS c'
            . ' ON c.TABLE_SCHEMA = s.TABLE_SCHEMA AND c.TABLE_NAME = s.TABLE_NAME AND c.COLUMN_NAME = s.COLUMN_NAME'
            . " WHERE s.TABLE_SCHEMA = DATABASE() AND s.TABLE_NAME = '" . $this->esc($table) . "' AND s.NON_UNIQUE = 0"
            . " ORDER BY s.INDEX_NAME = 'PRIMARY' DESC, s.INDEX_NAME, s.SEQ_IN_INDEX");
        $idx = [];
        $nullable = [];
        while (($row = $r->fetch_row()) !== null) {
            $idx[(string) $row[0]][] = (string) $row[1];
            if (strtoupper((string) $row[2]) === 'YES') {
                $nullable[(string) $row[0]] = true;
            }
        }
        $r->free();
        foreach ($idx as $name => $cols) {
            if (!isset($nullable[$name])) {
                return $cols;
            }
        }
        return null;
    }

    /** A temporary copy of a table's schema (constraint names made unique). */
    private function tempFrom(string $create, string $name, string $tmp, string $tag): void
    {
        try {
            [$sql] = SqlDump::rewriteConstraints(SqlDump::retarget($create, $name, $tmp), static function (int $n, string $c) use ($tag): string {
                return substr($tag . '_' . $n . '_' . $c, 0, 64);
            }, []);
        } catch (ProtocolException $e) {
            throw new Refuse('E_DRIFT', 'database copy file missing or changed');
        }
        $this->exec($sql);
    }

    private function dropTemp(string $table): void
    {
        $this->db->query('DROP TABLE IF EXISTS ' . SqlDump::ident($table));
    }

    /** wp_options rows that are never part of a delta: transients and the connector's own options. */
    private function noise(string $table, string $alias): string
    {
        if ($table !== $this->prefix . 'options') {
            return '1=1';
        }
        return "({$alias}.option_name NOT LIKE '\\_transient\\_%' AND {$alias}.option_name NOT LIKE '\\_site\\_transient\\_%'"
            . " AND {$alias}.option_name NOT LIKE '" . $this->ownLike() . "')";
    }

    /** @param string[] $key */
    private static function keyEq(array $key, string $a, string $b): string
    {
        return implode(' AND ', array_map(static function (string $c) use ($a, $b): string {
            return $a . '.' . SqlDump::ident($c) . ' = ' . $b . '.' . SqlDump::ident($c);
        }, $key));
    }

    /** Every column equal byte for byte, NULL-safe. @param string[] $cols */
    private static function same(array $cols, string $a, string $b): string
    {
        return implode(' AND ', array_map(static function (string $c) use ($a, $b): string {
            return 'CAST(' . $a . '.' . SqlDump::ident($c) . ' AS BINARY) <=> CAST(' . $b . '.' . SqlDump::ident($c) . ' AS BINARY)';
        }, $cols));
    }

    /** @param string[] $cols */
    private static function colList(array $cols, ?string $alias): string
    {
        return implode(',', array_map(static function (string $c) use ($alias): string {
            return ($alias === null ? '' : $alias . '.') . SqlDump::ident($c);
        }, $cols));
    }

    /** The checked index of a copy (hash, prefix, files, schemas). @return array<string,mixed> */
    private function index(string $dir, string $indexSha256, bool $coreOnly): array
    {
        $raw = @file_get_contents($dir . '/index.json');
        if (!is_string($raw) || !hash_equals($indexSha256, hash('sha256', $raw))) {
            throw new Refuse('E_DRIFT', 'database copy missing or changed');
        }
        $index = json_decode($raw, true, 64);
        if (!is_array($index) || !is_array($index['tables'] ?? null) || ($index['prefix'] ?? null) !== $this->prefix) {
            throw new Refuse('E_DRIFT', 'database copy of another site or prefix');
        }
        $core = array_flip(array_map(function ($t) {
            return $this->prefix . $t;
        }, self::TABLES));
        foreach ($index['tables'] as $t) {
            $f = $dir . '/' . (string) ($t['file'] ?? '');
            $name = (string) ($t['name'] ?? '');
            if (($coreOnly ? !isset($core[$name]) : strncmp($name, $this->prefix, strlen($this->prefix)) !== 0)
                || preg_match('/\A[0-9]{1,3}\.sql\z/', (string) ($t['file'] ?? '')) !== 1
                || !is_file($f) || !hash_equals((string) ($t['sha256'] ?? ''), (string) hash_file('sha256', $f))) {
                throw new Refuse('E_DRIFT', 'database copy file missing or changed');
            }
            try {
                SqlDump::checkCreate((string) ($t['create'] ?? ''), $name);
            } catch (ProtocolException $e) {
                throw new Refuse('E_DRIFT', 'database copy file missing or changed');
            }
        }
        return $index;
    }

    /** @param array<string,mixed> $index @return array{tables:int,rows:int,db_version:?int} */
    private function swapIndex(string $dir, array $index): array
    {
        $tag = bin2hex(random_bytes(3));
        $made = [];
        $rows = 0;
        try {
            foreach ($index['tables'] as $i => $t) {
                $name = (string) $t['name'];
                $tmp = $this->prefix . 'c' . $tag . '_' . $i;
                $this->exec(SqlDump::retarget((string) $t['create'], $name, $tmp));
                $made[] = $tmp;
                $cols = array_map(static fn ($c) => (string) $c[0], (array) $t['cols']);
                $rows += $this->load($dir . '/' . $t['file'], $name, $tmp, $cols);
                if ($name === $this->prefix . 'options') {
                    // the connector's own rows as they are now (pairing, counter, guard): never restored from the copy
                    $list = implode(',', array_map([SqlDump::class, 'ident'], $cols));
                    $this->exec('INSERT INTO ' . SqlDump::ident($tmp) . " ({$list}) SELECT {$list} FROM " . SqlDump::ident($name)
                        . " WHERE option_name LIKE '" . $this->ownLike() . "'");
                }
            }
            $live = array_flip($this->existing());
            $renames = [];
            $old = [];
            foreach ($index['tables'] as $i => $t) {
                $name = (string) $t['name'];
                if (isset($live[$name])) {
                    $o = $this->prefix . 'o' . $tag . '_' . $i;
                    $renames[] = SqlDump::ident($name) . ' TO ' . SqlDump::ident($o);
                    $old[] = $o;
                }
                $renames[] = SqlDump::ident($this->prefix . 'c' . $tag . '_' . $i) . ' TO ' . SqlDump::ident($name);
            }
            $this->exec('RENAME TABLE ' . implode(', ', $renames));
            $made = $old;
        } finally {
            foreach ($made as $t) {
                $this->db->query('DROP TABLE IF EXISTS ' . SqlDump::ident($t));
            }
        }
        if (function_exists('wp_cache_flush')) {
            wp_cache_flush();
        }
        return ['tables' => count($index['tables']), 'rows' => $rows, 'db_version' => $this->dbVersion()];
    }

    /**
     * SLICE-11: every base table of this site's prefix, sorted, without the connector's own tables (pairing, login tickets:
     * never back in time) and without temporary tables of a copy being restored or compared. Also without the tables of
     * another WordPress in the same database whose prefix starts with this one ("wp_" and "wp_shop_"): a longer prefix
     * that has its own options, posts and postmeta tables (review 2026-12-10). @return string[]
     */
    public function siteTables(): array
    {
        $own = $this->prefix . Config::key('') . '_';
        $tmp = '/\A' . preg_quote($this->prefix, '/') . '[abcdor][0-9a-f]{6}_[0-9]+\z/';
        $all = $this->existing();
        $live = array_flip($all);
        $others = [];
        foreach ($all as $t) {
            $n = strlen($t) - strlen($this->prefix) - 7;
            if ($n > 0 && strncmp($t, $this->prefix, strlen($this->prefix)) === 0 && substr($t, -7) === 'options') {
                $p = substr($t, 0, strlen($this->prefix) + $n);
                if (isset($live[$p . 'posts'], $live[$p . 'postmeta'])) {
                    $others[] = $p;
                }
            }
        }
        $out = [];
        foreach ($all as $t) {
            if (strncmp($t, $this->prefix, strlen($this->prefix)) !== 0 || strncmp($t, $own, strlen($own)) === 0 || preg_match($tmp, $t) === 1) {
                continue;
            }
            foreach ($others as $p) {
                if (strncmp($t, $p, strlen($p)) === 0) {
                    continue 2;
                }
            }
            $out[] = $t;
        }
        sort($out, SORT_STRING);
        return $out;
    }

    /** CHECKSUM TABLE of one existing table. */
    private function checksum(string $table): ?string
    {
        $row = $this->row('CHECKSUM TABLE ' . SqlDump::ident($table));
        return $row === null || $row[1] === null ? null : (string) $row[1];
    }

    /** CHECKSUM TABLE of each table (null: it does not exist). @param string[] $tables @return array<string,?string> */
    public function checksums(array $tables): array
    {
        $live = array_flip($this->existing());
        $out = [];
        foreach ($tables as $t) {
            if (!isset($live[$t])) {
                $out[$t] = null;
                continue;
            }
            $row = $this->row('CHECKSUM TABLE ' . SqlDump::ident($t));
            $out[$t] = $row === null || $row[1] === null ? null : (string) $row[1];
        }
        return $out;
    }

    /** Core tables of this prefix that exist, sorted. @return string[] */
    private function coreTables(): array
    {
        $live = array_flip($this->existing());
        $out = [];
        foreach (self::TABLES as $t) {
            if (isset($live[$this->prefix . $t])) {
                $out[] = $this->prefix . $t;
            }
        }
        return $out;
    }

    /** @return string[] base tables of the database */
    private function existing(): array
    {
        $out = [];
        $r = $this->query("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'");
        while (($row = $r->fetch_row()) !== null) {
            $out[] = (string) $row[0];
        }
        $r->free();
        return $out;
    }

    /** @return array<int,array{0:string,1:bool}> [column, binary] in order, generated columns left out */
    private function columns(string $table): array
    {
        $cols = [];
        $r = $this->query('SELECT COLUMN_NAME, DATA_TYPE, EXTRA FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '
            . "'" . $this->esc($table) . "' ORDER BY ORDINAL_POSITION");
        while (($c = $r->fetch_row()) !== null) {
            if (SqlDump::isGeneratedColumn((string) $c[2])) {
                continue;
            }
            $cols[] = [(string) $c[0], in_array(strtolower((string) $c[1]), self::BINARY_TYPES, true)];
        }
        $r->free();
        if ($cols === []) {
            throw new Refuse('E_ENV', 'table without columns: ' . $table);
        }
        return $cols;
    }

    /**
     * $select (0.8.3, deltas): the query whose rows are written instead of the whole table; its columns are $cols in order.
     * @param array<int,array{0:string,1:bool}> $cols @return array{0:int,1:int,2:string} rows, bytes, sha256
     */
    private function dumpRows(string $name, array $cols, string $file, ?string $select = null): array
    {
        $names = array_map(static fn ($c) => $c[0], $cols);
        $bins = array_map(static fn ($c) => $c[1], $cols);
        $where = $name === $this->prefix . 'options'
            // WordPress's own update checks stay in the copy: after a rollback they describe the restored version again
            // (WordPress X offered Y, the plugin offers), so the panel keeps showing the update until the next check
            ? " WHERE (option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%'"
                . " OR option_name IN ('_site_transient_update_core', '_site_transient_update_plugins', '_site_transient_update_themes'))"
                . " AND option_name NOT LIKE '" . $this->ownLike() . "'"
            : '';
        $fh = @fopen($file, 'xb');
        if ($fh === false) {
            throw new Refuse('E_ENV', 'cannot write the database copy');
        }
        $ctx = hash_init('sha256');
        $bytes = 0;
        $rows = 0;
        $res = $this->db->query($select ?? 'SELECT ' . implode(',', array_map([SqlDump::class, 'ident'], $names)) . ' FROM ' . SqlDump::ident($name) . $where,
            MYSQLI_USE_RESULT);
        if (!($res instanceof \mysqli_result)) {
            fclose($fh);
            throw new Refuse('E_ENV', 'cannot read ' . $name);
        }
        $write = static function (string $sql) use ($fh, $ctx, &$bytes): bool {
            hash_update($ctx, $sql);
            $bytes += strlen($sql);
            return @fwrite($fh, $sql) === strlen($sql);
        };
        $batch = [];
        $size = 0;
        $ok = true;
        try {
            while (($row = $res->fetch_row()) !== null) {
                $batch[] = $row;
                $rows++;
                foreach ($row as $v) {
                    $size += $v === null ? 4 : strlen((string) $v) * 2 + 3;
                }
                if ($size >= self::BATCH_BYTES) {
                    $ok = $ok && $write(SqlDump::rows($name, $names, $bins, $batch));
                    $batch = [];
                    $size = 0;
                }
            }
            if ($batch !== []) {
                $ok = $ok && $write(SqlDump::rows($name, $names, $bins, $batch));
            }
        } finally {
            $res->free();
            fclose($fh);
        }
        if (!$ok) {
            throw new Refuse('E_ENV', 'database copy write failed');
        }
        return [$rows, $bytes, hash_final($ctx)];
    }

    /** Streams the statements of one table file into $tmp (each checked against the format first). @param string[] $cols */
    private function load(string $file, string $name, string $tmp, array $cols): int
    {
        $fh = @fopen($file, 'rb');
        if ($fh === false) {
            throw new Refuse('E_DRIFT', 'database copy unreadable');
        }
        $rows = 0;
        $stmt = '';
        try {
            while (($line = fgets($fh)) !== false) {
                $stmt .= $line;
                if (substr($stmt, -2) !== ";\n") {
                    continue;
                }
                try {
                    $rows += SqlDump::checkRows($stmt, $name, $cols);
                    $sql = SqlDump::retarget(substr($stmt, 0, -2), $name, $tmp);
                } catch (ProtocolException $e) {
                    throw new Refuse('E_DRIFT', 'database copy is not in the expected format');
                }
                $this->exec($sql);
                $stmt = '';
            }
        } finally {
            fclose($fh);
        }
        if ($stmt !== '') {
            throw new Refuse('E_DRIFT', 'database copy ends in the middle of a statement');
        }
        return $rows;
    }

    /** LIKE pattern of the connector's own options ("{key}_…"). */
    private function ownLike(): string
    {
        return str_replace('_', '\\\\_', Config::key('')) . '\\\\_%';
    }

    private function esc(string $s): string
    {
        return $this->db->real_escape_string($s);
    }

    private function query(string $sql): \mysqli_result
    {
        $r = $this->db->query($sql);
        if (!($r instanceof \mysqli_result)) {
            throw new Refuse('E_ENV', 'database: ' . substr($this->db->error, 0, 200));
        }
        return $r;
    }

    private function exec(string $sql): void
    {
        if ($this->db->query($sql) !== true) {
            throw new Refuse('E_ENV', 'database: ' . substr($this->db->error, 0, 200));
        }
    }

    /** @return array<int,mixed>|null */
    private function row(string $sql): ?array
    {
        $r = $this->query($sql);
        $row = $r->fetch_row();
        $r->free();
        return $row ?? null;
    }

    /** @return mixed */
    private function value(string $sql)
    {
        $row = $this->row($sql);
        return $row === null ? null : $row[0];
    }
}
