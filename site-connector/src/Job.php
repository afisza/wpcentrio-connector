<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Aead;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * Common engine of the long tasks (SLICE-3 §3 "Ticks", port of prototypes/P1 Engine rules):
 *  - a tick runs units of work until its soft budget; a unit is not started when elapsed + 1.5 × the longest unit
 *    so far would pass the budget (hard limit 25 s per tick);
 *  - every unit commits its rows and the job cursor in one InnoDB transaction (save()); files written by a unit (spool,
 *    staging) are cut back to the committed length when the next tick starts, so a kill -9 never duplicates data;
 *  - save() in a unit also counts the unit in the cursor (cur.commits), so every committed unit moves phase + cursor even
 *    when its position lives only in its job rows (a part of a large file, a deduplicated range, a directory slice):
 *    DeadTicks reads phase + cursor as the job's progress, and a tick that died after committing a unit is not counted
 *    as dead. A unit that only redoes work an earlier death lost passes $forward = false and commits its position instead;
 *  - CPU limit by sleeping after each unit (cpu_limit_pct of one core, getrusage).
 * Working files live in the private area: jobs/<op_id>/ (mode 0700).
 */
abstract class Job
{
    public const SOFT_BUDGET = 18.0;
    public const HARD_BUDGET = 25.0;
    public const MAX_TRANSIENT = 30;
    /** Pull mode: objects waiting for a URL before the backup stops producing more (≈ 48 MiB of packs on disk). */
    public const BACKLOG = 12;
    /** At most this many names in uploads_needed / downloads_needed of one tick answer (≤ Bodies::MAX_TRANSFERS). */
    public const NEEDED_MAX = 24;

    protected JobDb $db;
    /** @var array<string,mixed> */
    protected array $job;
    /** @var array<string,mixed> */
    protected array $cur;
    /** @var array<string,mixed> */
    protected array $params;
    protected string $opId;
    protected string $dir;
    protected PrivateArea $pa;
    protected Trust $trust;
    protected string $root;
    protected float $start = 0.0;
    protected float $deadline = 0.0;
    protected float $hard = 0.0;
    protected float $maxUnit = 0.0;
    protected int $units = 0;
    protected int $cpuPct = 100;
    /** unit() runs now: save() counts the unit (a save in resume() or after the units is no unit's progress). */
    private bool $inUnit = false;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        $this->db = $db;
        $this->job = $job;
        $this->cur = (array) $job['cur'];
        $this->params = (array) $job['params'];
        $this->opId = (string) $job['op_id'];
        $this->pa = $pa;
        $this->trust = $trust;
        $this->dir = $pa->sub('jobs') . '/' . $this->opId;
        Fs::mkdir($this->dir);
        $this->root = rtrim(str_replace('\\', '/', ABSPATH), '/');
    }

    /** Prepare after a restart (truncate working files to the committed lengths). */
    abstract protected function resume(): void;

    /** One unit of work. @return bool false = nothing more to do in this tick (finished or waiting) */
    abstract protected function unit(): bool;

    /** @return array{phase:string,done:int,total:int} */
    abstract public function progress(): array;

    /** Final result of a finished job. @return array<string,mixed> */
    abstract protected function result(): array;

    /** Run units until the budget is spent. @return array{units:int,ms:int,peak_kb:int} */
    public function run(float $budget): array
    {
        $this->start = microtime(true);
        $this->deadline = $this->start + min($budget, self::SOFT_BUDGET);
        $this->hard = $this->start + self::HARD_BUDGET;
        $cpuStart = self::cpu();
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(60);
        }
        $this->resume();
        while ($this->job['state'] === 'running') {
            $now = microtime(true);
            if ($this->units > 0 && $now + 1.5 * $this->maxUnit > $this->deadline) {
                break;
            }
            $cpu0 = self::cpu();
            $this->inUnit = true;
            try {
                $more = $this->unit();
            } finally {
                $this->inUnit = false;
            }
            $t = microtime(true) - $now;
            $this->units++;
            $this->maxUnit = max($this->maxUnit, $t);
            if (!$more) {
                break;
            }
            $this->throttle($t, self::cpu() - $cpu0);
        }
        // cpu_ms (SLICE-3B): CPU time of this process in the tick (user + system, getrusage) — what PHP's
        // max_execution_time counts on Linux; ms is wall time (it also counts waiting for the disk, the database, a busy host)
        return ['units' => $this->units, 'ms' => (int) round((microtime(true) - $this->start) * 1000),
            'cpu_ms' => (int) round((self::cpu() - $cpuStart) * 1000), 'peak_kb' => intdiv(memory_get_peak_usage(true), 1024)];
    }

    /** Seconds left before the hard limit (for network timeouts). */
    protected function left(): float
    {
        return max(3.0, $this->hard - microtime(true) - 1.0);
    }

    /**
     * Phase and cursor of the job, inside the unit's transaction. In a unit it also counts the unit (cur.commits), so the
     * commit moves what DeadTicks reads as progress. $forward = false: the unit only redoes work lost by an earlier death
     * (its cursor must then carry its position, which comes back to the same value when the redo dies at the same spot).
     */
    protected function save(string $phase, bool $forward = true): void
    {
        if ($this->inUnit && $forward) {
            $this->cur['commits'] = (int) ($this->cur['commits'] ?? 0) + 1;
        }
        JobStore::saveCur($this->db, $this->opId, $phase, $this->cur);
        $this->job['phase'] = $phase;
        DeadTicks::phase($phase);
    }

    /** Finish the job as done (inside or outside a transaction). */
    protected function done(?string $setRoot = null): void
    {
        $res = $this->result();
        JobStore::finish($this->db, $this->opId, 'done', $res, null, $setRoot);
        $this->job['state'] = 'done';
        $this->job['result'] = $res;
    }

    private function throttle(float $wall, float $cpu): void
    {
        if ($this->cpuPct >= 100 || $cpu <= 0.0) {
            return;
        }
        $sleep = $cpu * 100.0 / $this->cpuPct - $wall;
        $sleep = min($sleep, $this->deadline - microtime(true) - 0.5);
        if ($sleep > 0.01) {
            usleep((int) ($sleep * 1e6));
        }
    }

    private static function cpu(): float
    {
        if (!function_exists('getrusage')) {
            return 0.0;
        }
        $r = getrusage();
        return ($r['ru_utime.tv_sec'] + $r['ru_stime.tv_sec']) + ($r['ru_utime.tv_usec'] + $r['ru_stime.tv_usec']) / 1e6;
    }

    /* ---------------------------------------------------------------- shared helpers */

    /** Objects waiting for upload (or download). @return array<int,array<string,mixed>> */
    protected function pendingObjects(int $limit): array
    {
        return $this->db->rows('SELECT id, name, kind, idx, size, sha256, tries FROM ' . $this->db->t('job_objects') . ' WHERE op_id = '
            . $this->db->q($this->opId) . ' AND state = 0 ORDER BY id LIMIT ' . $limit);
    }

    protected function objectFile(string $hex): string
    {
        return $this->dir . '/o/' . $hex;
    }

    private ?Transfers $transfers = null;

    protected function transfers(): Transfers
    {
        if ($this->transfers === null) {
            $this->transfers = new Transfers($this->dir);
        }
        return $this->transfers;
    }

    /**
     * How to transfer an object now: the URL entry of a job.tick (pull), [] = ask the App (push mode, no URL kept),
     * null = wait (pull mode, the next job.tick brings the URL).
     * @return array<string,mixed>|null
     */
    protected function grantFor(string $name, string $dir): ?array
    {
        $g = $this->transfers()->get($name, $dir, time());
        if ($g !== null) {
            return $g;
        }
        return Transfers::mode() === 'push' ? [] : null;
    }

    protected function client(): AppClient
    {
        return new AppClient($this->trust, $this->opId, (string) $this->params['storage']['host'], (string) $this->params['storage']['prefix']);
    }

    /** Write a sealed record file atomically (0600). */
    protected static function writeFile(string $file, string $bytes): void
    {
        Fs::mkdir(dirname($file));
        $tmp = $file . '.tmp';
        $old = umask(077);
        $ok = @file_put_contents($tmp, $bytes) === strlen($bytes) && @rename($tmp, $file);
        umask($old);
        if (!$ok) {
            @unlink($tmp);
            throw new JobFail('E_ENV', 'cannot write in the private area');
        }
    }

    /** Truncate (or create) a working file to $len bytes. */
    protected static function cut(string $file, int $len): void
    {
        if (!is_file($file)) {
            if ($len > 0) {
                throw new JobFail('E_ENV', 'working file lost: ' . basename($file));
            }
            $old = umask(077);
            @touch($file);
            umask($old);
            return;
        }
        clearstatcache(true, $file);
        if ((int) filesize($file) !== $len) {
            $h = fopen($file, 'r+b');
            if ($h === false || !ftruncate($h, $len)) {
                throw new JobFail('E_ENV', 'cannot truncate a working file');
            }
            fclose($h);
        }
    }

    /** Append to a working file; returns the new length. */
    protected static function append(string $file, string $bytes, int $expectLen): int
    {
        $h = fopen($file, 'ab');
        if ($h === false) {
            throw new JobFail('E_ENV', 'cannot open a working file');
        }
        $n = fwrite($h, $bytes);
        fflush($h);
        fclose($h);
        if ($n !== strlen($bytes)) {
            throw new JobFail('E_ENV', 'disk full or write error');
        }
        return $expectLen + $n;
    }

    public static function sha(string $b): string
    {
        return bin2hex(Aead::sha256($b));
    }

    /**
     * Status for job.tick (README slice 3 §9).
     * @param array<string,mixed> $job
     * @param array<string,mixed>|null $tick
     * @return array<string,mixed>
     */
    public static function status(JobDb $db, array $job, ?array $progress, ?array $tick): array
    {
        $mode = Transfers::mode();
        $out = [
            'job' => $job['kind'], 'job_op_id' => $job['op_id'], 'state' => $job['state'],
            'progress' => $progress ?? ['done' => 0, 'phase' => (string) $job['phase'], 'total' => 0],
            'set_no' => (int) $job['set_no'], 'ticks' => (int) $job['ticks'],
            'stats' => (object) ((array) (((array) $job['cur'])['stats'] ?? [])),
            'transfer' => $mode,
            'uploads_needed' => [],
        ];
        if ($job['state'] === 'running') {
            $t = Transfers::forJob((string) $job['op_id']);
            $now = time();
            $op = $db->q((string) $job['op_id']);
            $objs = $db->t('job_objects');
            if ($job['kind'] === 'backup') {
                // push mode: informative; pull mode: what the App should pre-sign for the next tick
                foreach ($db->rows("SELECT name, size, sha256 FROM {$objs} WHERE op_id = {$op} AND state = 0 AND sha256 <> '' ORDER BY id LIMIT "
                    . (self::BACKLOG + self::NEEDED_MAX)) as $r) {
                    if ($mode === 'pull' && $t !== null && $t->has((string) $r['name'], 'up', $now)) {
                        continue;
                    }
                    $out['uploads_needed'][] = ['name' => $r['name'], 'sha256' => $r['sha256'], 'size' => (int) $r['size']];
                    if (count($out['uploads_needed']) >= self::NEEDED_MAX) {
                        break;
                    }
                }
            } elseif ($mode === 'pull' && $job['phase'] === 'download') {
                $cur = (array) $job['cur'];
                $names = [];
                if (empty($cur['dl']['root'])) {
                    $names[] = Storage::rootName((int) $job['set_no']);
                } else {
                    $kind = empty($cur['dl']['loaded']) ? 'm' : 'p';
                    foreach ($db->rows("SELECT name FROM {$objs} WHERE op_id = {$op} AND state = 0 AND kind = " . $db->q($kind) . ' ORDER BY id LIMIT '
                        . (2 * self::NEEDED_MAX)) as $r) {
                        $names[] = (string) $r['name'];
                    }
                }
                $out['downloads_needed'] = [];
                foreach ($names as $n) {
                    if ($t !== null && $t->has($n, 'down', $now)) {
                        continue;
                    }
                    $out['downloads_needed'][] = ['name' => $n];
                    if (count($out['downloads_needed']) >= self::NEEDED_MAX) {
                        break;
                    }
                }
            }
        }
        if ($job['state'] === 'done') {
            $out['result'] = $job['result'];
        }
        if ($job['state'] === 'failed') {
            $out['error'] = $job['error'];
            $out['code'] = (string) (((array) $job['error'])['code'] ?? 'E_ENV');
        }
        if ($tick !== null) {
            $out['tick'] = $tick;
        }
        return $out;
    }
}
