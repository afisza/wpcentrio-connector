<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Review 2026-12-10 (components #3): which tables the connector's own request wrote while an uninstaller or a plugin's
 * activation ran, from every statement that goes through $wpdb (its "query" filter). A row delta (CoreDb::delta) then
 * covers only those tables: a table whose CHECKSUM moved only because another process wrote to it (a shop order, a cron
 * job) is named as unverified, never reverted by "Przywróć" or the undo of an install.
 *
 * A write statement that cannot be tied to single named tables (multi-table UPDATE / DELETE, CTE, a qualified name,
 * anything unknown) makes the log incomplete: tables() returns null and every changed table counts, as before. Writes
 * through another connection (raw mysqli) are not seen: their tables are named as unverified.
 */
final class WriteLog
{
    private const READ = ['SELECT', 'SHOW', 'DESCRIBE', 'DESC', 'EXPLAIN', 'SET', 'START', 'BEGIN', 'COMMIT', 'ROLLBACK', 'SAVEPOINT',
        'RELEASE', 'LOCK', 'UNLOCK', 'USE', 'CHECKSUM', 'ANALYZE', 'OPTIMIZE', 'CHECK', 'FLUSH'];
    private const IDENT = '(?:`((?:[^`]|``){1,64})`|([A-Za-z0-9_$]{1,64}))';

    /** @var array<string,true> */
    private array $tables = [];
    private bool $complete = true;
    /** @var callable|null */
    private $filter = null;

    /** Starts listening on $wpdb's "query" filter (WordPress loaded); a log without WordPress only takes see(). */
    public static function start(): self
    {
        $log = new self();
        if (function_exists('add_filter')) {
            $log->filter = static function ($query) use ($log) {
                if (is_string($query)) {
                    $log->see($query);
                }
                return $query;
            };
            add_filter('query', $log->filter, PHP_INT_MAX);
        }
        return $log;
    }

    public function stop(): void
    {
        if ($this->filter !== null && function_exists('remove_filter')) {
            remove_filter('query', $this->filter, PHP_INT_MAX);
        }
        $this->filter = null;
    }

    /** One statement as $wpdb runs it. */
    public function see(string $sql): void
    {
        if (!$this->complete) {
            return;
        }
        $names = self::writes($sql);
        if ($names === null) {
            $this->complete = false;
            return;
        }
        foreach ($names as $n) {
            $this->tables[strtolower($n)] = true;
        }
    }

    /** @return string[]|null the tables written (lower case), or null: some write could not be attributed */
    public function tables(): ?array
    {
        if (!$this->complete) {
            return null;
        }
        $t = array_keys($this->tables);
        sort($t, SORT_STRING);
        return $t;
    }

    /**
     * Splits $changed into the tables this request wrote and the others ("foreign"); an incomplete log keeps every table.
     * @param string[] $changed @return array{0:string[],1:string[]} [own, foreign]
     */
    public function split(array $changed): array
    {
        $written = $this->tables();
        if ($written === null) {
            return [array_values($changed), []];
        }
        $w = array_flip($written);
        $own = [];
        $foreign = [];
        foreach ($changed as $t) {
            if (isset($w[strtolower($t)])) {
                $own[] = $t;
            } else {
                $foreign[] = $t;
            }
        }
        return [$own, $foreign];
    }

    /**
     * The tables a statement writes: [] for a read, null when it writes but its tables cannot be named.
     * @return string[]|null
     */
    public static function writes(string $sql): ?array
    {
        $s = ltrim((string) preg_replace('~\A(?:\s|/\*.*?\*/|(?:#|--\s)[^\n]*(?:\n|\z))*~s', '', $sql));
        if ($s === '' || $s[0] === '(') {
            return $s === '' ? [] : null;
        }
        if (preg_match('/\A([A-Za-z]+)/', $s, $m) !== 1) {
            return null;
        }
        $kw = strtoupper($m[1]);
        if (in_array($kw, self::READ, true)) {
            return [];
        }
        $id = self::IDENT;
        switch ($kw) {
            case 'INSERT':
            case 'REPLACE':
                $re = '/\A(?:INSERT|REPLACE)\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE)\s+)*+(?:INTO\s+)?+' . $id . '(?=[\s(]|\z)/i';
                return self::one($re, $s);
            case 'UPDATE':
                if (preg_match('/\AUPDATE\s+(?:(?:LOW_PRIORITY|IGNORE)\s+)*+' . $id . '\s+(.*?)\bSET\b/is', $s, $u) !== 1) {
                    return null;
                }
                // single-table only: an optional alias, never a comma or a JOIN before SET
                if (preg_match('/\A(?:(?:AS\s+)?[A-Za-z0-9_$`]+\s*)?\z/i', trim($u[3])) !== 1) {
                    return null;
                }
                return [self::name($u)];
            case 'DELETE':
                if (preg_match('/\ADELETE\s+(?:(?:LOW_PRIORITY|QUICK|IGNORE)\s+)*FROM\s+' . $id . '(\s+.*)?\z/is', $s, $d) !== 1) {
                    return null;
                }
                $rest = ltrim($d[3] ?? '');
                if ($rest !== '' && preg_match('/\A(?:WHERE|ORDER|LIMIT|PARTITION)\b|\A;?\s*\z/i', $rest) !== 1) {
                    return null;   // an alias, a second table, USING or a JOIN: multi-table
                }
                return [self::name($d)];
            case 'TRUNCATE':
                return self::one('/\ATRUNCATE\s+(?:TABLE\s+)?+' . $id . '\s*;?\s*\z/i', $s);
            case 'ALTER':
                return self::one('/\AALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE\s+' . $id . '(?=[\s;]|\z)/i', $s);
            case 'CREATE':
                if (preg_match('/\ACREATE\s+(?:TEMPORARY\s+)?TABLE\b/i', $s) !== 1) {
                    return null;   // an index, a view, a trigger, a procedure: not attributed
                }
                return self::one('/\ACREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?+' . $id . '(?=[\s(;]|\z)/i', $s);
            case 'DROP':
                if (preg_match('/\ADROP\s+(?:TEMPORARY\s+)?TABLES?\s+(?:IF\s+EXISTS\s+)?(.+?)\s*(?:RESTRICT|CASCADE)?\s*;?\s*\z/is', $s, $x) !== 1) {
                    return null;
                }
                $out = [];
                foreach (explode(',', $x[1]) as $part) {
                    if (preg_match('/\A\s*' . $id . '\s*\z/', $part, $p) !== 1) {
                        return null;
                    }
                    $out[] = self::name($p);
                }
                return $out;
            default:
                return null;   // RENAME, LOAD, CALL, DO, HANDLER, WITH …: not attributed
        }
    }

    /** @return string[]|null */
    private static function one(string $re, string $s): ?array
    {
        return preg_match($re, $s, $m) === 1 ? [self::name($m)] : null;
    }

    /** @param array<int,string> $m a match of IDENT at groups 1 (quoted) / 2 (bare) */
    private static function name(array $m): string
    {
        return ($m[1] ?? '') !== '' ? str_replace('``', '`', $m[1]) : (string) ($m[2] ?? '');
    }
}
