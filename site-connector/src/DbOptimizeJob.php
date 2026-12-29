<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * OPTIMIZE TABLE (SLICE-5 §5, SLICE-5-INTERFACES §3.5), JobStore kind "db_optimize", one table per tick.
 * Before each table the thresholds are checked again on the site (offer()); the statement runs after
 * `SET SESSION lock_wait_timeout = 5`, so a metadata lock held by another session ends in "busy" (E_BUSY) after about
 * 5 s instead of queueing every visitor query behind it; the session value is put back afterwards.
 */
final class DbOptimizeJob extends Job
{
    public const KIND = 'db_optimize';
    public const LOCK_WAIT_S = 5;
    public const INNODB_MIN_FREE = 52428800;
    public const INNODB_MIN_PCT = 20;
    public const MYISAM_MIN_FREE = 10485760;
    /** D57 (connector 0.9.0): 2 GiB; 512 MiB for MyISAM and FULLTEXT tables, which are locked while they are rebuilt. */
    public const MAX_SIZE = 2147483648;
    public const MAX_SIZE_SMALL = 536870912;

    /**
     * Is OPTIMIZE offered for this table (SLICE-5 §5)? reason: little_free, shared_tablespace, too_big, engine, disk,
     * disk_unknown (local DB host and free disk unknown). Dev builds: env NWP_TEST_OPTIMIZE_MIN_FREE lowers both free minimums
     * (bytes) so the live test does not need a 50 MB table.
     * @param array<string,mixed> $t statistics row of DbSite::tables()
     * @return array{offered:bool,reason:?string,code:?string}
     */
    public static function offer(array $t, bool $filePerTable, bool $hostLocal, ?int $diskFree): array
    {
        $minInno = self::INNODB_MIN_FREE;
        $minMy = self::MYISAM_MIN_FREE;
        if (Config::loaded() && Config::profile() === 'dev') {
            $e = getenv('NWP_TEST_OPTIMIZE_MIN_FREE');
            if (is_string($e) && preg_match('/\A[0-9]{1,12}\z/', $e) === 1) {
                $minInno = $minMy = (int) $e;
            }
        }
        $size = (int) $t['data'] + (int) $t['index'];
        $free = (int) $t['free'];
        $engine = strtolower((string) $t['engine']);
        $no = static function (string $r, string $code = 'E_POLICY'): array {
            return ['offered' => false, 'reason' => $r, 'code' => $code];
        };
        if ($engine === 'innodb') {
            if (!$filePerTable) {
                return $no('shared_tablespace');
            }
            if ($free < $minInno || $free * 100 < self::INNODB_MIN_PCT * max(1, $size)) {
                return $no('little_free');
            }
            if ($size > (!empty($t['fulltext']) ? self::MAX_SIZE_SMALL : self::MAX_SIZE)) {
                return $no('too_big');
            }
        } elseif ($engine === 'myisam') {
            if ($free < $minMy) {
                return $no('little_free');
            }
            if ($size > self::MAX_SIZE_SMALL) {
                return $no('too_big');
            }
        } else {
            return $no('engine');
        }
        if ($hostLocal) {
            if ($diskFree === null) {
                return $no('disk_unknown', 'E_DISK');
            }
            if ($diskFree < 2 * $size) {
                return $no('disk', 'E_DISK');
            }
        }
        return ['offered' => true, 'reason' => null, 'code' => null];
    }

    /** @param array<string,mixed> $p parsed body @param array<string,string> $cmd @return array<string,mixed> */
    public static function create(JobDb $db, string $opId, array $p, int $now, array $cmd): array
    {
        $job = [
            'op_id' => $opId, 'kind' => self::KIND, 'phase' => 'optimize', 'prefix' => (string) $p['audit_id'], 'set_no' => 0, 'prev_set_no' => null,
            'started_at' => $now, 'params' => ['audit_id' => $p['audit_id'], 'plan_id' => $p['plan_id'], 'tables' => array_values($p['tables'])],
            'cur' => ['cmd' => $cmd, 'i' => 0, 'out' => []],
        ];
        $db->tx(static function () use ($db, $job): void {
            JobStore::insert($db, $job);
        });
        $job['state'] = 'running';
        return $job;
    }

    protected function resume(): void
    {
    }

    protected function unit(): bool
    {
        $tables = (array) $this->params['tables'];
        $i = (int) $this->cur['i'];
        if ($i >= count($tables)) {
            $this->save('done');
            $this->done();
            return false;
        }
        $name = (string) $tables[$i];
        $this->cur['out'][] = $this->optimize($name);
        $this->cur['i'] = $i + 1;
        if ($i + 1 >= count($tables)) {
            $this->save('done');
            $this->done();
        } else {
            $this->save('optimize');
        }
        return false; // one table per tick
    }

    /** @return array<string,mixed> */
    private function optimize(string $name): array
    {
        $site = new DbSite($this->db);
        $t = $site->siteTable($name);
        $row = ['name' => $name, 'outcome' => 'refused', 'code' => 'E_POLICY', 'reason' => 'not_site_table', 'free_before' => 0, 'free_after' => 0,
            'bytes_before' => 0, 'bytes_after' => 0, 'ms' => 0];
        if ($t === null) {
            return $row;
        }
        $row['free_before'] = $row['free_after'] = (int) $t['free'];
        $row['bytes_before'] = $row['bytes_after'] = (int) $t['data'] + (int) $t['index'];
        $o = self::offer($t, $site->filePerTable(), DbSite::hostLocal(), DbSite::diskFree($this->pa->dir()));
        if (!$o['offered']) {
            $row['code'] = $o['code'];
            $row['reason'] = $o['reason'];
            return $row;
        }
        $m = $this->db->mysqli();
        $prev = (string) $this->db->value('SELECT @@SESSION.lock_wait_timeout');
        $this->db->exec('SET SESSION lock_wait_timeout = ' . self::LOCK_WAIT_S);
        $t0 = microtime(true);
        $busy = false;
        $error = null;
        try {
            $res = @$m->query('OPTIMIZE TABLE ' . JobDb::ident($name));
            if ($res === false) {
                $busy = in_array($m->errno, [1205, 1213], true);
                $error = $m->errno;
            } elseif ($res instanceof \mysqli_result) {
                while (($r = $res->fetch_assoc()) !== null) {
                    $type = strtolower((string) ($r['Msg_type'] ?? ''));
                    $text = (string) ($r['Msg_text'] ?? '');
                    if ($type === 'error') {
                        $error = $error ?? 1;
                        if (stripos($text, 'lock wait timeout') !== false || stripos($text, 'deadlock') !== false) {
                            $busy = true;
                        }
                    }
                }
                $res->free();
            }
        } finally {
            if (preg_match('/\A[0-9]{1,10}\z/', $prev) === 1) {
                @$m->query('SET SESSION lock_wait_timeout = ' . $prev);
            }
        }
        $row['ms'] = (int) round((microtime(true) - $t0) * 1000);
        if ($busy) {
            return ['outcome' => 'busy', 'code' => 'E_BUSY', 'reason' => 'lock_wait_timeout'] + $row;
        }
        if ($error !== null) {
            return ['outcome' => 'refused', 'code' => 'E_POLICY', 'reason' => 'mysql_error_' . (int) $error] + $row;
        }
        @$m->query('ANALYZE TABLE ' . JobDb::ident($name));
        $after = $site->siteTable($name);
        $row['outcome'] = 'done';
        $row['code'] = null;
        $row['reason'] = null;
        if ($after !== null) {
            $row['free_after'] = (int) $after['free'];
            $row['bytes_after'] = (int) $after['data'] + (int) $after['index'];
        }
        return $row;
    }

    public function progress(): array
    {
        return ['phase' => 'optimize', 'done' => (int) $this->cur['i'], 'total' => count((array) $this->params['tables'])];
    }

    protected function result(): array
    {
        return ['job' => self::KIND, 'audit_id' => (string) $this->params['audit_id'], 'tables' => array_values((array) $this->cur['out']),
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', (int) $this->job['started_at']), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'ticks' => (int) $this->job['ticks'] + 1];
    }

    /** @param array<string,mixed> $job @return array<string,mixed> */
    public static function jobStatus(array $job, ?array $progress, ?array $tick): array
    {
        $out = ['job' => self::KIND, 'job_op_id' => (string) $job['op_id'], 'audit_id' => (string) $job['prefix'], 'state' => (string) $job['state'],
            'ticks' => (int) $job['ticks'], 'progress' => $progress ?? ['phase' => $job['state'] === 'running' ? 'optimize' : 'done', 'done' => 0, 'total' => 0]];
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
