<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\SqlDump;

/**
 * Undo of a db.cleanup (SLICE-5-INTERFACES §3.4), JobStore kind "db_cleanup_undo", jobs.prefix = undo_id.
 * Phases: rows (every d-<table>.sql statement, strictly checked with SqlDump::checkRows, re-run as INSERT IGNORE: rows keep
 * their ids, a row whose key exists again is skipped and counted as a conflict), pre (u.jsonl from the last line to the first,
 * so the oldest pre-image wins: parents, autoload flags, changed options), derived (term counts and comment_count of the
 * affected rows re-computed with WordPress's functions, caches flushed). Every unit = its statements + the cursor in one
 * transaction, so a kill -9 never inserts twice. Only tables of this site's prefix are written.
 */
final class DbUndoJob extends Job
{
    public const KIND = 'db_cleanup_undo';
    public const UNIT_BYTES = 2097152;
    public const PRE_LINES = 2000;
    public const MAX_PRE_FILE = 16777216;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
    }

    /**
     * @param array<string,mixed> $idx loaded index (DbUndo::load) @param array<string,string> $cmd
     * @return array<string,mixed>
     */
    public static function create(JobDb $db, string $opId, string $undoId, array $idx, int $now, array $cmd): array
    {
        $files = [];
        foreach (array_keys((array) $idx['files']) as $f) {
            if ($f !== 'u.jsonl') {
                $files[] = (string) $f;
            }
        }
        sort($files, SORT_STRING);
        $job = [
            'op_id' => $opId, 'kind' => self::KIND, 'phase' => 'rows', 'prefix' => $undoId, 'set_no' => 0, 'prev_set_no' => null, 'started_at' => $now,
            'params' => ['undo_id' => $undoId, 'files' => $files, 'pre' => isset($idx['files']['u.jsonl']), 'recount' => $idx['recount']],
            'cur' => ['cmd' => $cmd, 'fi' => 0, 'off' => 0, 'pre' => 0, 'restored' => (object) [], 'conflicts' => (object) [], 'autoload' => 0, 'units' => 0],
        ];
        $db->tx(static function () use ($db, $job): void {
            JobStore::insert($db, $job);
        });
        $job['state'] = 'running';
        return $job;
    }

    private function dir(): string
    {
        return DbUndo::dir($this->pa, (string) $this->params['undo_id']);
    }

    protected function resume(): void
    {
        if (!is_dir($this->dir())) {
            throw new JobFail('E_DRIFT', 'undo files gone');
        }
    }

    /** @var array<string,string[]> table => generated (computed) columns */
    private array $generatedCols = [];

    /** @return string[] VIRTUAL/STORED GENERATED columns of $table (not DEFAULT_GENERATED: real data, restored) */
    private function generated(string $table): array
    {
        if (!isset($this->generatedCols[$table])) {
            $g = [];
            foreach ($this->db->rows('SELECT COLUMN_NAME AS c, EXTRA AS e FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '
                . $this->db->q($table)) as $r) {
                if (SqlDump::isGeneratedColumn((string) $r['e'])) {
                    $g[] = (string) $r['c'];
                }
            }
            $this->generatedCols[$table] = $g;
        }
        return $this->generatedCols[$table];
    }

    private function siteTable(string $t): bool
    {
        $p = $this->db->wpPrefix();
        return strncmp($t, $p, strlen($p)) === 0 && preg_match('/\A[A-Za-z0-9_$]{1,64}\z/', $t) === 1;
    }

    protected function unit(): bool
    {
        switch ($this->job['phase']) {
            case 'rows':
                return $this->rowsUnit();
            case 'pre':
                return $this->preUnit();
            case 'derived':
                $this->derived();
                $this->save('done');
                $this->done();
                return false;
        }
        return false;
    }

    private function rowsUnit(): bool
    {
        $files = (array) $this->params['files'];
        $fi = (int) $this->cur['fi'];
        if ($fi >= count($files)) {
            $this->cur['fi'] = 0;
            $this->save($this->params['pre'] ? 'pre' : 'derived');
            return true;
        }
        $f = (string) $files[$fi];
        $table = substr($f, 2, -4);
        if (!DbUndo::isFileName($f) || !$this->siteTable($table)) {
            throw new JobFail('E_HASH', 'undo file of another table');
        }
        $path = $this->dir() . '/' . $f;
        $h = @fopen($path, 'rb');
        if ($h === false) {
            throw new JobFail('E_DRIFT', 'undo file gone');
        }
        $off = (int) $this->cur['off'];
        fseek($h, $off);
        $restored = (array) $this->cur['restored'];
        $conflicts = (array) $this->cur['conflicts'];
        $read = 0;
        $this->db->begin();
        try {
            $buf = '';
            while ($read < self::UNIT_BYTES) {
                $p = strpos($buf, ";\n");
                if ($p === false) {
                    $chunk = fread($h, 1048576);
                    if ($chunk === false || $chunk === '') {
                        if ($buf !== '') {
                            throw new JobFail('E_HASH', 'undo file ends inside a statement');
                        }
                        break;
                    }
                    $buf .= $chunk;
                    continue;
                }
                $stmt = substr($buf, 0, $p + 2);
                $buf = (string) substr($buf, $p + 2);
                if (preg_match('/\AINSERT INTO `((?:[^`]|``)+)` \(((?:`(?:[^`]|``)+`,?)+)\) VALUES\n/', $stmt, $m) !== 1
                    || str_replace('``', '`', $m[1]) !== $table) {
                    throw new JobFail('E_HASH', 'undo statement of another table');
                }
                preg_match_all('/`((?:[^`]|``)+)`/', $m[2], $cm);
                $cols = array_map(static function (string $c): string {
                    return str_replace('``', '`', $c);
                }, $cm[1]);
                $run = $stmt;
                try {
                    $n = SqlDump::checkRows($stmt, $table, $cols);
                    // generated columns are computed by the server and refuse a value (MySQL 3105): an undo file written
                    // before they were left out (or a column made generated since) is restored without them
                    $gen = array_values(array_intersect($cols, $this->generated($table)));
                    if ($gen !== []) {
                        $run = SqlDump::withoutColumns($stmt, $table, $cols, $gen);
                    }
                } catch (ProtocolException $e) {
                    throw new JobFail('E_HASH', 'undo statement malformed');
                }
                $this->db->exec('INSERT IGNORE INTO' . substr($run, strlen('INSERT INTO'), -2));
                $ins = $this->db->affected();
                $restored[$table] = (int) ($restored[$table] ?? 0) + $ins;
                $conflicts[$table] = (int) ($conflicts[$table] ?? 0) + ($n - $ins);
                $off += strlen($stmt);
                $read += strlen($stmt);
            }
            $end = $buf === '' && feof($h);
            fclose($h);
            $this->cur['restored'] = $restored;
            $this->cur['conflicts'] = $conflicts;
            if ($end || $read === 0) {
                $this->cur['fi'] = $fi + 1;
                $this->cur['off'] = 0;
            } else {
                $this->cur['off'] = $off;
            }
            $this->cur['units'] = (int) $this->cur['units'] + 1;
            JobStore::saveCur($this->db, $this->opId, 'rows', $this->cur);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollback();
            throw $e;
        }
        return true;
    }

    /** Pre-images, newest line first (the oldest value is applied last and stays). */
    private function preUnit(): bool
    {
        $path = $this->dir() . '/u.jsonl';
        if (!is_file($path) || (int) filesize($path) > self::MAX_PRE_FILE) {
            throw new JobFail('E_ENV', 'pre-image file missing or too large');
        }
        $lines = array_values(array_filter(explode("\n", (string) file_get_contents($path)), 'strlen'));
        $lines = array_reverse($lines);
        $pos = (int) $this->cur['pre'];
        $slice = array_slice($lines, $pos, self::PRE_LINES);
        if ($slice === []) {
            $this->save('derived');
            return true;
        }
        $this->db->begin();
        try {
            foreach ($slice as $line) {
                $e = json_decode($line, true);
                if (!is_array($e) || !is_string($e['t'] ?? null) || !$this->siteTable($e['t']) || !is_array($e['k'] ?? null) || count($e['k']) !== 2
                    || !is_array($e['c'] ?? null) || $e['c'] === []) {
                    throw new JobFail('E_HASH', 'pre-image malformed');
                }
                $set = [];
                foreach ($e['c'] as $col => $v) {
                    if (preg_match('/\A[A-Za-z0-9_]{1,64}\z/', (string) $col) !== 1) {
                        throw new JobFail('E_HASH', 'pre-image column');
                    }
                    $set[] = JobDb::ident((string) $col) . ' = ' . ($v === null ? 'NULL' : $this->db->q((string) base64_decode((string) $v, true)));
                }
                if (preg_match('/\A[A-Za-z0-9_]{1,64}\z/', (string) $e['k'][0]) !== 1) {
                    throw new JobFail('E_HASH', 'pre-image key');
                }
                $this->db->exec('UPDATE ' . JobDb::ident($e['t']) . ' SET ' . implode(', ', $set) . ' WHERE ' . JobDb::ident((string) $e['k'][0]) . ' = '
                    . $this->db->q((string) base64_decode((string) $e['k'][1], true)));
                if (array_key_exists('autoload', $e['c']) && count($e['c']) === 1 && $this->db->affected() > 0) {
                    $this->cur['autoload'] = (int) $this->cur['autoload'] + 1;
                }
            }
            $this->cur['pre'] = $pos + count($slice);
            $this->cur['units'] = (int) $this->cur['units'] + 1;
            JobStore::saveCur($this->db, $this->opId, 'pre', $this->cur);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollback();
            throw $e;
        }
        return true;
    }

    /** Term counts and comment_count of the touched objects, then caches. */
    private function derived(): void
    {
        $rc = (array) $this->params['recount'];
        foreach ((array) ($rc['tt'] ?? []) as $tax => $ids) {
            $ids = array_map('intval', (array) $ids);
            if ($ids !== [] && function_exists('taxonomy_exists') && taxonomy_exists((string) $tax)) {
                wp_update_term_count_now($ids, (string) $tax);
            }
        }
        foreach ((array) ($rc['posts'] ?? []) as $id) {
            if (get_post((int) $id) !== null) {
                wp_update_comment_count_now((int) $id);
            }
        }
        wp_cache_flush();
    }

    public function progress(): array
    {
        $files = (array) $this->params['files'];
        return ['phase' => (string) $this->job['phase'], 'done' => min((int) $this->cur['fi'], count($files)), 'total' => count($files) + 2];
    }

    protected function result(): array
    {
        $r = (array) $this->cur['restored'];
        $c = (array) $this->cur['conflicts'];
        ksort($r);
        ksort($c);
        return ['job' => self::KIND, 'undo_id' => (string) $this->params['undo_id'], 'restored' => $r === [] ? (object) [] : $r,
            'conflicts' => $c === [] ? (object) [] : $c, 'autoload_restored' => (int) $this->cur['autoload'],
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', (int) $this->job['started_at']), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'ticks' => (int) $this->job['ticks'] + 1];
    }

    /** @param array<string,mixed> $job @return array<string,mixed> */
    public static function jobStatus(array $job, ?array $progress, ?array $tick): array
    {
        $out = ['job' => self::KIND, 'job_op_id' => (string) $job['op_id'], 'undo_id' => (string) $job['prefix'], 'state' => (string) $job['state'],
            'ticks' => (int) $job['ticks'], 'progress' => $progress ?? ['phase' => $job['state'] === 'running' ? (string) $job['phase'] : 'done', 'done' => 0, 'total' => 0]];
        if ($tick !== null) {
            $out['tick'] = $tick;
        }
        if ($job['state'] === 'done') {
            $out['result'] = $job['result'];
        }
        if ($job['state'] === 'failed') {
            $out['error'] = $job['error'];
            $out['code'] = (string) (((array) $job['error'])['code'] ?? 'E_ENV');
        }
        return $out;
    }
}
