<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Receipt;

/**
 * Drives the running job (SLICE-3 §3): from job.tick (inside the command's site lock) and from WP-Cron
 * (hook {key}_tick every minute while a job runs; the cron tick takes the same site lock, so ticks and commands
 * never overlap). A second lock per job (GET_LOCK "pcj_…") guards against two ticks of one job.
 * Housekeeping: old tables of a restore (24 h), restore quarantine (7 days), job dirs (1 h), job rows (JobStore::prune):
 * in every minute tick while a job runs, and afterwards as a single WP-Cron event ({key}_housekeep) at the time the
 * next leftover is due (re-planned by each run until nothing is left).
 * Ticks whose PHP process died (out of memory, fatal error, killed): DeadTicks — E_CRASHED after 3 in a row, or when the
 * last one died ≥ 5 min ago with no tick since (housekeeping, so before every job command's E_BUSY check).
 */
final class Jobs
{
    public const CRON_SCHEDULE = 'minute';

    public static function hook(): string
    {
        return Config::key('tick');
    }

    /** @param array<string,array<string,mixed>> $s @return array<string,array<string,mixed>> */
    public static function schedules(array $s): array
    {
        $s[Config::key(self::CRON_SCHEDULE)] = ['interval' => 60, 'display' => 'Every minute (site connector jobs)'];
        return $s;
    }

    public static function scheduleCron(): void
    {
        if (!wp_next_scheduled(self::hook())) {
            wp_schedule_event(time() + 30, Config::key(self::CRON_SCHEDULE), self::hook());
        }
    }

    /** WP-Cron callback. */
    public static function cron(): void
    {
        if (!JobDb::available() || WpStore::state() === null) {
            wp_clear_scheduled_hook(self::hook());
            return;
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        $next = self::housekeeping($db, time());
        $job = JobStore::running($db);
        if ($job === null) {
            wp_clear_scheduled_hook(self::hook());
            // no job: the minute tick stops; the leftovers (old tables, quarantine, job dirs) still go when due
            self::scheduleHousekeeping($next);
            return;
        }
        $store = new WpStore();
        $trust = $store->trust();
        if ($trust === null || !$store->lock()) {
            return;
        }
        try {
            self::tick($db, $job, $trust, Job::SOFT_BUDGET, time());
        } finally {
            $store->unlock();
        }
    }

    /**
     * One tick of a job; returns the job.tick result (README slice 3 §9).
     * @param array<string,mixed> $job
     * @return array<string,mixed>
     */
    public static function tick(JobDb $db, array $job, Trust $trust, float $budget, int $now): array
    {
        $opId = (string) $job['op_id'];
        if ($job['state'] !== 'running') {
            return self::status($db, $job, null, null);
        }
        if ($now - (int) $job['started_at'] > JobStore::MAX_DURATION && !($job['kind'] === 'restore' && RestoreJob::swapBegun($opId))) {
            self::fail($db, $opId, 'E_POLICY', 'job ran longer than 12 hours');
            return self::status($db, (array) JobStore::get($db, $opId), null, null);
        }
        $pa = PrivateArea::current();
        if ($pa === null) {
            self::fail($db, $opId, 'E_ENV', 'private area missing');
            return self::status($db, (array) JobStore::get($db, $opId), null, null);
        }
        $lock = self::jobLock($db, $opId);
        if (!$db->lock($lock)) {
            $s = self::status($db, $job, null, ['units' => 0, 'ms' => 0, 'peak_kb' => 0, 'busy' => true]);
            return $s;
        }
        // The row again, under the lock: a caller holding an older copy (the minute cron read it before a command or a
        // tick ended the job) must never run an ended job.
        $row = JobStore::get($db, $opId);
        if ($row === null || $row['state'] !== 'running') {
            $db->unlock($lock);
            return self::status($db, $row ?? $job, null, null);
        }
        $job = $row;
        self::raiseMemory();
        $crashed = DeadTicks::begin($pa, $job, $now);
        if ($crashed !== null) {
            self::fail($db, $opId, $crashed['code'], $crashed['message'], $crashed['details']);
            $db->unlock($lock);
            self::ended($db, $pa, $opId);
            return self::status($db, (array) JobStore::get($db, $opId), null, null);
        }
        $engine = null;
        $info = null;
        $transient = false;
        try {
            $engine = self::engine($db, $job, $pa, $trust);
            $info = $engine->run($budget);
        } catch (JobFail $e) {
            $db->rollback();
            if ($e->transient && (int) $job['fails'] < Job::MAX_TRANSIENT) {
                $transient = true;
                $info = ['units' => 0, 'ms' => 0, 'peak_kb' => intdiv(memory_get_peak_usage(true), 1024), 'retry' => self::clean($e->getMessage())];
            } else {
                self::fail($db, $opId, $e->errorCode, $e->getMessage(), $e->details);
            }
        } catch (\Throwable $e) {
            $db->rollback();
            self::fail($db, $opId, 'E_ENV', get_class($e) . ': ' . $e->getMessage());
        } finally {
            DeadTicks::end();
            $db->unlock($lock);
        }
        JobStore::tick($db, $opId, $transient);
        $fresh = (array) JobStore::get($db, $opId);
        $progress = null;
        if ($engine !== null && $fresh['state'] === 'running') {
            try {
                $progress = $engine->progress();
            } catch (\Throwable $e) {
                $progress = null;
            }
        }
        if ($fresh['state'] !== 'running') {
            self::ended($db, $pa, $opId);
        }
        return self::status($db, $fresh, $progress, $info);
    }

    /**
     * Ticks need memory on large sites: WordPress raises memory_limit to WP_MAX_MEMORY_LIMIT (256M unless the site sets it;
     * filter "{key}_job_memory_limit") where the host lets ini_set change it, and never lowers it. Not relied on: every unit
     * stays within 128M (RUNBOOK, known failure of 2026-12-10).
     */
    public static function raiseMemory(): void
    {
        if (function_exists('wp_raise_memory_limit')) {
            wp_raise_memory_limit(Config::key('job'));
        }
    }

    /**
     * job.tick answer of a job of any kind (scan jobs: SLICE-4-INTERFACES §2.2, pages added by JobTick).
     * @param array<string,mixed> $job @param array<string,mixed>|null $progress @param array<string,mixed>|null $tick
     * @return array<string,mixed>
     */
    public static function status(JobDb $db, array $job, ?array $progress, ?array $tick): array
    {
        switch ($job['kind']) {
            case 'scan':
                return ScanJob::status($db, $job, $progress, $tick);
            case DbHealthJob::KIND:
                return DbHealthJob::jobStatus($job, $progress, $tick);
            case DbCleanupJob::KIND:
                return DbCleanupJob::jobStatus($job, $progress, $tick);
            case DbUndoJob::KIND:
                return DbUndoJob::jobStatus($job, $progress, $tick);
            case DbOptimizeJob::KIND:
                return DbOptimizeJob::jobStatus($job, $progress, $tick);
        }
        return Job::status($db, $job, $progress, $tick);
    }

    /** The engine of a job kind (slice 5 adds the database jobs). @param array<string,mixed> $job */
    private static function engine(JobDb $db, array $job, PrivateArea $pa, Trust $trust): Job
    {
        switch ($job['kind']) {
            case 'backup':
                return new BackupJob($db, $job, $pa, $trust);
            case 'scan':
                return new ScanJob($db, $job, $pa, $trust);
            case DbHealthJob::KIND:
                return new DbHealthJob($db, $job, $pa, $trust);
            case DbCleanupJob::KIND:
                return new DbCleanupJob($db, $job, $pa, $trust);
            case DbUndoJob::KIND:
                return new DbUndoJob($db, $job, $pa, $trust);
            case DbOptimizeJob::KIND:
                return new DbOptimizeJob($db, $job, $pa, $trust);
        }
        return new RestoreJob($db, $job, $pa, $trust);
    }

    /** GET_LOCK name that guards the ticks of one job. */
    public static function jobLock(JobDb $db, string $opId): string
    {
        return 'pcj_' . substr(hash('sha256', DB_NAME . '|' . $db->wpPrefix() . '|' . $opId), 0, 40);
    }

    /**
     * A job left "running": its working directory goes, a failed restore leaves no temporary table. After an undo that
     * did not finish (E_UNDO_FAILED) the directory (journal, staged files) and the tables stay for a person (7 days).
     */
    public static function ended(JobDb $db, PrivateArea $pa, string $opId): void
    {
        $dir = $pa->sub('jobs') . '/' . $opId;
        $job = JobStore::get($db, $opId);
        if (!is_file($dir . '/undo-failed')) {
            self::removeTree($dir);
            if ($job !== null && $job['state'] === 'failed' && $job['kind'] === 'restore') {
                self::dropTemporaryTables($db, $opId);
            }
        }
        if ($job !== null && $job['state'] === 'failed' && $job['kind'] === DbCleanupJob::KIND) {
            // the rows deleted before the failure stay restorable: write the undo index from the committed cursor
            try {
                DbCleanupJob::closeUndo($pa, $job);
            } catch (\Throwable $e) {
                // the files stay; housekeeping removes them after 7 days
            }
        }
        $marker = RestoreJob::pendingFile();
        if (is_file($marker) && trim((string) @file_get_contents($marker)) === $opId) {
            @unlink($marker);
        }
        if (function_exists('wp_schedule_single_event')) {
            self::scheduleHousekeeping(self::housekeeping($db, time(), true));
        }
    }

    /** @param array<string,mixed> $details extra fields of the error object (cause of an undone restore, SLICE-3B) */
    public static function fail(JobDb $db, string $opId, string $code, string $message, array $details = []): void
    {
        JobStore::finish($db, $opId, 'failed', null, ['code' => $code, 'message' => self::clean($message)] + $details);
    }

    /** Removes tables of the engine (temporary / old ones) without foreign key checks: a parent may have children. @param string[] $names */
    public static function dropTables(JobDb $db, array $names): void
    {
        if ($names === []) {
            return;
        }
        $f = (int) $db->value('SELECT @@SESSION.foreign_key_checks');
        $db->exec('SET SESSION foreign_key_checks = 0');
        try {
            foreach ($names as $t) {
                $db->exec('DROP TABLE IF EXISTS ' . JobDb::ident($t));
            }
        } finally {
            $db->exec('SET SESSION foreign_key_checks = ' . $f);
        }
    }

    /** A failed restore leaves no nwptmp_<tag>_ table behind (the live tables were never touched before the switch). */
    public static function dropTemporaryTables(JobDb $db, string $opId): void
    {
        $tag = substr(sha1($opId), 0, 6);
        $names = [];
        foreach ($db->rows("SHOW TABLES LIKE 'nwptmp\\_{$tag}\\_%'") as $r) {
            $t = (string) array_values($r)[0];
            if (preg_match('/\Anwptmp_[0-9a-f]{6}_[A-Za-z0-9_$]+\z/', $t) === 1) {
                $names[] = $t;
            }
        }
        self::dropTables($db, $names);
    }

    /** ASCII only, short, no absolute paths of the site. */
    public static function clean(string $m): string
    {
        $m = str_replace(rtrim(ABSPATH, '/'), '<root>', $m);
        return substr((string) preg_replace('/[^\x20-\x7e]/', '?', $m), 0, 300);
    }

    /**
     * The job's own final receipt, signed by S (for the App to relay to B): status of the backup.run /
     * restore.full operation, result hash of the final result. Deterministic for repeated ticks.
     * @param array<string,mixed> $job
     * @return array<string,mixed>|null
     */
    public static function jobReceipt(JobDb $db, array $job, Trust $trust): ?array
    {
        $cmd = ((array) $job['cur'])['cmd'] ?? null;
        if ($job['state'] !== 'done' || !is_array($cmd) || !is_array($job['result'])) {
            return null;
        }
        $counter = (int) ($cmd['final_counter'] ?? 0);
        if ($counter === 0) {
            $counter = $trust->counter;
            $cur = (array) $job['cur'];
            $cur['cmd']['final_counter'] = $counter;
            $db->exec('UPDATE ' . $db->t('jobs') . ' SET cur = ' . $db->q(JobStore::json($cur)) . ' WHERE op_id = ' . $db->q((string) $job['op_id']));
        }
        $r = Receipt::fromArray([
            'mHash' => (string) hex2bin((string) $cmd['m_hash']), 'bodyHash' => (string) hex2bin((string) $cmd['body_hash']),
            'opId' => (string) $job['op_id'], 'status' => 'done', 'resultHash' => Receipt::resultHash($job['result']),
            'counter' => $counter, 'ts' => (int) $job['finished_at'],
        ]);
        return ['receipt' => Bytes::b64u($r->encode()), 'sig' => Bytes::b64u($r->sign($trust->sSk)), 'result' => $job['result']];
    }

    /**
     * Leftovers whose time has come go: a running job whose last tick died ≥ DeadTicks::IDLE ago (ended E_CRASHED), old
     * tables of a restore (24 h; 7 days when its undo failed — then they hold the site's own data), quarantine of a restore
     * (7 days), working directories of jobs that ended (1 h; 7 days after a failed undo), job rows (JobStore::prune).
     * Returns when the next leftover is due (null: nothing left).
     * $dryRun: nothing is removed, only the next due time is computed.
     */
    public static function housekeeping(JobDb $db, int $now, bool $dryRun = false): ?int
    {
        $pa = PrivateArea::current();
        if ($pa === null) {
            return null;
        }
        if (!$dryRun) {
            DeadTicks::release($db, $pa, $now); // a job whose last tick died and nobody drives does not block the site
        }
        $next = null;
        $due = static function (int $at) use (&$next, $now): bool {
            if ($at <= $now) {
                return true;
            }
            $next = $next === null ? $at : min($next, $at);
            return false;
        };
        $jobs = $pa->sub('jobs');
        $week = RestoreJob::QUARANTINE_DAYS * 86400;
        foreach (glob($jobs . '/old-tables-*.php') ?: [] as $f) {
            $r = Fs::readRecord($f);
            $op = substr(basename($f, '.php'), strlen('old-tables-'));
            $keep = is_file($jobs . '/' . $op . '/undo-failed') ? $week : RestoreJob::OLD_TABLES_HOURS * 3600;
            if ($r !== null && !$due((int) ($r['at'] ?? 0) + $keep)) {
                continue;
            }
            if ($dryRun) {
                continue;
            }
            $names = [];
            foreach ((array) ($r['tables'] ?? []) as $t) {
                if (is_string($t) && preg_match('/\Anwpold_[0-9a-f]{6}_[A-Za-z0-9_$]+\z/', $t) === 1) {
                    $names[] = $t;
                }
            }
            self::dropTables($db, $names);
            @unlink($f);
        }
        foreach (glob($pa->sub('restore-quarantine') . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            if ($due((int) @filemtime($d) + $week) && !$dryRun) {
                self::removeTree($d);
            }
        }
        // Working directories of jobs that are not running any more.
        $running = JobStore::running($db);
        foreach (glob($jobs . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            if ($running !== null && basename($d) === $running['op_id']) {
                continue;
            }
            $keepFor = is_file($d . '/undo-failed') ? $week : 3600;
            if ($due((int) @filemtime($d) + $keepFor) && !$dryRun) {
                self::removeTree($d);
            }
        }
        // SLICE-5: undo files of db.cleanup (7 days, at most 2; the running cleanup / undo keeps its own)
        $keepUndo = [];
        if ($running !== null && in_array($running['kind'], [DbCleanupJob::KIND, DbUndoJob::KIND], true)) {
            $keepUndo[] = $running['kind'] === DbUndoJob::KIND ? (string) $running['prefix'] : (string) $running['op_id'];
        }
        $u = DbUndo::housekeeping($pa, $now, $keepUndo, $dryRun);
        if ($u !== null) {
            $due($u);
        }
        if (!$dryRun) {
            JobStore::prune($db, $now);
            ScanJob::pruneCache($db, $now);
        }
        return $next;
    }

    /** Fs::rmTree, tried twice: a desktop indexer (macOS Finder: .DS_Store) may add a file while a large tree goes. */
    private static function removeTree(string $dir): void
    {
        for ($i = 0; $i < 3 && !Fs::rmTree($dir) && is_dir($dir); $i++) {
            usleep(200000);
        }
    }

    /** op_ids of restores whose undo did not finish (E_UNDO_FAILED): their files and tables wait for a person. @return string[] */
    public static function undoFailedOps(string $privateDir): array
    {
        $out = [];
        foreach (glob($privateDir . '/jobs/*/undo-failed') ?: [] as $f) {
            $out[] = basename(dirname($f));
        }
        return $out;
    }

    /**
     * Uninstall (before the private area is wiped): what housekeeping would remove by now goes (old tables after 24 h,
     * quarantine after 7 days, job dirs after 1 h). After a failed undo nothing is touched — the journal, job dir,
     * quarantine and old tables hold the site's own data — and the wipe keeps jobs/ and restore-quarantine/ too.
     * Returns "none" | "clean" | "young: <tables>" (old tables < 24 h stay; logged) | "kept: <why>" (logged).
     */
    public static function uninstallCleanup(int $now): string
    {
        $pa = PrivateArea::current();
        if ($pa === null || !JobDb::available()) {
            return 'none';
        }
        $ops = self::undoFailedOps($pa->dir());
        if ($ops !== []) {
            $m = 'the undo of restore ' . implode(', ', $ops) . ' did not finish; its journal and job directory (jobs/), the replaced'
                . ' files (restore-quarantine/) in ' . $pa->dir() . ' and its nwpold_ tables are kept for a person — remove them by hand'
                . ' once the site is checked';
            error_log('site connector uninstall: ' . $m);
            return 'kept: ' . $m;
        }
        $db = new JobDb();
        self::housekeeping($db, $now);
        $young = [];
        foreach (glob($pa->sub('jobs') . '/old-tables-*.php') ?: [] as $f) {
            foreach ((array) ((Fs::readRecord($f) ?? [])['tables'] ?? []) as $t) {
                $young[] = (string) $t;
            }
        }
        if ($young !== []) {
            error_log('site connector uninstall: old tables of a restore younger than 24 h kept: ' . implode(', ', $young));
            return 'young: ' . implode(',', $young);
        }
        return 'clean';
    }

    /** WP-Cron hook of the housekeeping when no job runs (a single event at the time the next leftover is due). */
    public static function housekeepHook(): string
    {
        return Config::key('housekeep');
    }

    /** WP-Cron callback: removes what is due, plans the next run (none when nothing is left). */
    public static function housekeepCron(): void
    {
        if (!JobDb::available() || WpStore::state() === null) {
            wp_clear_scheduled_hook(self::housekeepHook());
            return;
        }
        WpStore::ensureSchema();
        LoginStore::purge(time()); // slice 10: the local panel login log keeps 90 days
        $db = new JobDb();
        if (JobStore::running($db) !== null) {
            self::scheduleCron(); // the job's minute tick does the housekeeping meanwhile
            return;
        }
        self::scheduleHousekeeping(self::housekeeping($db, time()));
    }

    /** One single WP-Cron event at $at (a minute after it, never in the past); null: none. */
    public static function scheduleHousekeeping(?int $at): void
    {
        $h = self::housekeepHook();
        $cur = wp_next_scheduled($h);
        if ($at === null) {
            if ($cur !== false) {
                wp_clear_scheduled_hook($h);
            }
            return;
        }
        $at = max($at + 60, time() + 60);
        if ($cur !== false && $cur <= $at + 300) {
            return; // an earlier (or about the same) run is planned; it plans the next one itself
        }
        wp_clear_scheduled_hook($h);
        wp_schedule_single_event($at, $h);
    }
}
