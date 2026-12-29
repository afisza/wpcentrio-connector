<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Json;
use Platform\X5f273c5d8f\Protocol\SqlDump;

/**
 * Undo files of db.cleanup (SLICE-5-INTERFACES §3.3): private area db-undo/<op_id>/ (op_id of the db.cleanup), mode 0700.
 *   d-<table>.sql  every deleted row of that table, SqlDump range format ("INSERT INTO `t` (`c`,…) VALUES\n(…),\n(…);\n")
 *   u.jsonl        pre-images of rows a deletion changed, one JSON object per line:
 *                  {"t":table,"k":[column,b64 value],"c":{column:b64 value|null}} (posts.post_parent of re-parented
 *                  children, comments.comment_parent, options rows changed by update_option, autoload flags)
 *   index.json     {"format":"db-undo/1","op_id","audit_id","created_at","until","files":{name:{"bytes","sha256","rows"}},
 *                   "tables":[…],"recount":{"tt":{taxonomy:[tt ids]},"posts":[ids]},"autoload":n}
 * Files grow by append + fsync before the rows are deleted; the job cursor keeps the committed length of every file and a
 * restarted tick cuts them back to it. The index is written when the job ends (done, cancelled or failed).
 * Kept 7 days, at most 2 per site (the oldest goes first): housekeeping().
 */
final class DbUndo
{
    public const DIR = 'db-undo';
    public const FORMAT = 'db-undo/1';
    public const KEEP_DAYS = 7;
    /** Undo files of a site in total (D33: no count limit; earlier undo files are never dropped for a new one). */
    public const MAX_BYTES = 2147483648;   // D57 (connector 0.9.0): 2 GiB, 256 MiB before
    public const MARGIN = 104857600;
    public const MAX_RECOUNT = 20000;

    public static function root(PrivateArea $pa): string
    {
        return $pa->sub(self::DIR);
    }

    public static function dir(PrivateArea $pa, string $opId): string
    {
        return self::root($pa) . '/' . $opId;
    }

    public static function isFileName(string $n): bool
    {
        return $n === 'u.jsonl' || preg_match('/\Ad-[A-Za-z0-9_$]{1,64}\.sql\z/', $n) === 1;
    }

    /** Append + fsync; returns the new length (the expected old length is checked). */
    public static function append(string $file, string $bytes, int $expectLen): int
    {
        clearstatcache(true, $file);
        $have = is_file($file) ? (int) filesize($file) : 0;
        if ($have !== $expectLen) {
            throw new JobFail('E_ENV', 'undo file length differs from the cursor');
        }
        $old = umask(077);
        $h = @fopen($file, 'ab');
        umask($old);
        if ($h === false) {
            throw new JobFail('E_ENV', 'cannot open an undo file');
        }
        $n = fwrite($h, $bytes);
        fflush($h);
        if (function_exists('fsync')) {
            @fsync($h);
        }
        fclose($h);
        if ($n !== strlen($bytes)) {
            throw new JobFail('E_ENV', 'disk full or write error (undo file)');
        }
        return $expectLen + $n;
    }

    /** Cut every undo file back to the committed lengths; files of an uncommitted batch go. @param array<string,int> $lengths */
    public static function cutBack(string $dir, array $lengths): void
    {
        foreach (scandir($dir) ?: [] as $f) {
            if (!self::isFileName($f)) {
                continue;
            }
            $p = $dir . '/' . $f;
            $len = (int) ($lengths[$f] ?? 0);
            if ($len === 0) {
                @unlink($p);
                continue;
            }
            clearstatcache(true, $p);
            if ((int) filesize($p) < $len) {
                throw new JobFail('E_ENV', 'undo file shorter than committed: ' . $f);
            }
            if ((int) filesize($p) > $len) {
                $h = fopen($p, 'r+b');
                if ($h === false || !ftruncate($h, $len)) {
                    throw new JobFail('E_ENV', 'cannot truncate an undo file');
                }
                fclose($h);
            }
        }
        foreach ($lengths as $f => $len) {
            if ($len > 0 && !is_file($dir . '/' . $f)) {
                throw new JobFail('E_ENV', 'undo file lost: ' . $f);
            }
        }
    }

    /**
     * Write index.json of a cleanup from its cursor (also after a failure: the deleted rows must stay restorable).
     * @param array<string,mixed> $cur the job cursor (files, rows, recount, autoload) @return array<string,mixed> the index
     */
    public static function writeIndex(string $dir, string $opId, string $auditId, int $createdAt, array $cur): array
    {
        $files = [];
        $tables = [];
        foreach ((array) ($cur['files'] ?? []) as $f => $len) {
            $f = (string) $f;
            if ((int) $len === 0 || !self::isFileName($f)) {
                continue;
            }
            $p = $dir . '/' . $f;
            $files[$f] = ['bytes' => (int) $len, 'rows' => (int) (((array) ($cur['frows'] ?? []))[$f] ?? 0), 'sha256' => (string) hash_file('sha256', $p)];
            if ($f !== 'u.jsonl') {
                $tables[] = substr($f, 2, -4);
            }
        }
        ksort($files);
        sort($tables, SORT_STRING);
        $rc = (array) ($cur['recount'] ?? []);
        $tt = [];
        foreach ((array) ($rc['tt'] ?? []) as $tax => $ids) {
            $ids = array_values(array_unique(array_map('intval', (array) $ids)));
            sort($ids);
            $tt[(string) $tax] = $ids;
        }
        ksort($tt);
        $posts = array_values(array_unique(array_map('intval', (array) ($rc['posts'] ?? []))));
        sort($posts);
        $idx = ['format' => self::FORMAT, 'op_id' => $opId, 'audit_id' => $auditId, 'created_at' => gmdate('Y-m-d\TH:i:s\Z', $createdAt),
            'until' => gmdate('Y-m-d\TH:i:s\Z', $createdAt + self::KEEP_DAYS * 86400), 'files' => $files === [] ? (object) [] : $files,
            'tables' => $tables, 'recount' => ['posts' => $posts, 'tt' => $tt === [] ? (object) [] : $tt], 'autoload' => (int) ($cur['autoload'] ?? 0)];
        $bytes = Json::canonical($idx);
        $tmp = $dir . '/index.json.tmp';
        $old = umask(077);
        $ok = @file_put_contents($tmp, $bytes) === strlen($bytes) && @rename($tmp, $dir . '/index.json');
        umask($old);
        if (!$ok) {
            throw new JobFail('E_ENV', 'cannot write the undo index');
        }
        return $idx;
    }

    /**
     * A usable undo: index present, not expired, every file with its SHA-256. null = unknown/expired (E_DRIFT);
     * throws Refuse E_HASH on a mismatch. @return array<string,mixed>|null
     */
    public static function load(PrivateArea $pa, string $undoId, int $now, bool $checkHashes = true): ?array
    {
        if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $undoId) !== 1) {
            return null;
        }
        $dir = self::dir($pa, $undoId);
        $raw = @file_get_contents($dir . '/index.json');
        if (!is_string($raw)) {
            return null;
        }
        $idx = json_decode($raw, true);
        if (!is_array($idx) || ($idx['format'] ?? '') !== self::FORMAT || ($idx['op_id'] ?? '') !== $undoId || !is_array($idx['files'] ?? null)) {
            throw new Refuse('E_HASH', 'undo index unreadable');
        }
        $until = strtotime((string) ($idx['until'] ?? ''));
        if ($until === false || $until <= $now) {
            return null;
        }
        if ($checkHashes) {
            foreach ($idx['files'] as $f => $meta) {
                if (!self::isFileName((string) $f) || !is_array($meta)) {
                    throw new Refuse('E_HASH', 'undo index lists a bad file');
                }
                $p = $dir . '/' . $f;
                if (!is_file($p) || (int) filesize($p) !== (int) ($meta['bytes'] ?? -1) || !hash_equals((string) ($meta['sha256'] ?? ''), (string) hash_file('sha256', $p))) {
                    throw new Refuse('E_HASH', 'undo file changed: ' . $f);
                }
            }
        }
        $idx['dir'] = $dir;
        return $idx;
    }

    /**
     * Undo directories older than 7 days go (D33: no count limit; the 2 GiB total is checked before a new cleanup). The
     * directory of a running job is kept. Returns when the next one is due (null: none). @param string[] $keep op_ids not to touch
     */
    /** Bytes of all undo directories the site keeps (file sizes on disk). */
    public static function heldBytes(PrivateArea $pa): int
    {
        $sum = 0;
        foreach (glob($pa->dir() . '/' . self::DIR . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            foreach (glob($d . '/*') ?: [] as $f) {
                $sum += is_file($f) ? (int) @filesize($f) : 0;
            }
        }
        return $sum;
    }

    public static function housekeeping(PrivateArea $pa, int $now, array $keep = [], bool $dryRun = false): ?int
    {
        $root = $pa->dir() . '/' . self::DIR;
        if (!is_dir($root)) {
            return null;
        }
        $list = [];
        foreach (glob($root . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            $id = basename($d);
            $raw = @file_get_contents($d . '/index.json');
            $idx = is_string($raw) ? json_decode($raw, true) : null;
            $created = is_array($idx) ? strtotime((string) ($idx['created_at'] ?? '')) : false;
            $list[$id] = ['dir' => $d, 'at' => $created !== false ? (int) $created : (int) @filemtime($d)];
        }
        uasort($list, static function (array $a, array $b): int {
            return $b['at'] <=> $a['at'];
        });
        $next = null;
        $kept = 0;
        foreach ($list as $id => $u) {
            if (in_array($id, $keep, true)) {
                $kept++;
                continue;
            }
            $due = $u['at'] + self::KEEP_DAYS * 86400;
            if ($due <= $now) {
                if (!$dryRun) {
                    Fs::rmTree($u['dir']);
                }
                continue;
            }
            $kept++;
            $next = $next === null ? $due : min($next, $due);
        }
        return $next;
    }

    /** Bytes of all undo files (environment/diagnostics). */
    public static function usage(PrivateArea $pa): int
    {
        $root = $pa->dir() . '/' . self::DIR;
        return is_dir($root) ? Fs::size($root) : 0;
    }

    /** One SqlDump INSERT for rows of a table (assoc rows, same columns). @param array<int,array<string,string|null>> $rows @param array<string,bool> $binary */
    public static function sql(string $table, array $rows, array $binary): string
    {
        $cols = array_keys($rows[0]);
        $flags = [];
        foreach ($cols as $c) {
            $flags[] = $binary[$c] ?? false;
        }
        $list = [];
        foreach ($rows as $r) {
            $list[] = array_values($r);
        }
        return SqlDump::rows($table, $cols, $flags, $list);
    }
}
