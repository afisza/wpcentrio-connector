<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Ticks whose PHP process died (docs/skeleton/RUNBOOK.md, known failure of 2026-12-10). A tick that runs out of memory,
 * hits another fatal error or max_execution_time, or is killed by the host leaves its job "running" with nobody working
 * on it; before this the job stayed so for 12 h (JobStore::MAX_DURATION) and the site refused every other job (E_BUSY).
 *
 * Every tick, holding the job's lock, writes jobs/<op>/tick.php before its first unit and removes it when it ends, also
 * after a failure the engine caught. A shutdown function adds the fatal error of a tick that dies (error_get_last) and the
 * phase it had reached (a killed process adds nothing). A later holder of the job's lock that finds the record knows that the tick before it died:
 *  - LIMIT ticks in a row died without committing a unit (phase + cursor as at their start; Job::save counts every
 *    committed unit in the cursor, a unit that only redoes lost work commits its position instead): the job ends failed
 *    E_CRASHED (error.died: ticks, phase, cause, memory limit) instead of dying again in every tick until the 12 h limit;
 *  - fewer, or the dead tick had committed units first: the tick runs (a kill -9 is resumable by design: every unit
 *    commits with its cursor);
 *  - a job command (backup.run, restore.full, diagnose …: Jobs::housekeeping before their E_BUSY check) and the minute
 *    WP-Cron tick end a running job whose last tick died at least IDLE seconds ago with no tick since (release()).
 * A restore whose swap has begun is never ended here: its journal undo ends it (bootCheck or its next tick, E_UNDONE).
 * The job lock is held while a job is ended here, so no tick of it runs at the same time, and Jobs::tick reads the job
 * again under that lock, so a caller holding an older copy of the row never runs an ended job: never two jobs at once.
 */
final class DeadTicks
{
    public const LIMIT = 3;
    public const IDLE = 300;
    public const CODE = 'E_CRASHED';
    /** Kept during a tick and freed by the shutdown function, so a death by out-of-memory can still be written down. */
    private const RESERVE = 262144;
    private const FATAL = [E_ERROR, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR, E_PARSE];

    private static ?string $open = null;
    /** Phase the tick works in now (Job::save), written into the record when the tick dies with its shutdown run. */
    private static ?string $phase = null;
    private static bool $registered = false;
    private static ?string $reserve = null;

    public static function file(PrivateArea $pa, string $opId): string
    {
        return $pa->sub('jobs') . '/' . $opId . '/tick.php';
    }

    /** Record of the last tick of a job that has not ended (it runs now, or it died). @return array<string,mixed>|null */
    public static function record(PrivateArea $pa, string $opId): ?array
    {
        return Fs::readRecord(self::file($pa, $opId));
    }

    /**
     * Start of a tick (the job lock is held). Returns the error to end the job with when the ticks before it died LIMIT
     * times in a row; otherwise opens this tick's record and returns null.
     * @param array<string,mixed> $job
     * @return array{code:string,message:string,details:array<string,mixed>}|null
     */
    public static function begin(PrivateArea $pa, array $job, int $now): ?array
    {
        $f = self::file($pa, (string) $job['op_id']);
        $prev = Fs::readRecord($f);
        $mark = self::mark($job);
        // a tick that died after committing units (memory creeping up over a tick, a host that kills long requests) made
        // progress: the count starts again
        $dead = $prev === null ? 0 : (($prev['mark'] ?? '') === $mark ? (int) ($prev['dead'] ?? 0) + 1 : 0);
        if ($prev !== null && $dead >= self::LIMIT && !self::undoOwns($job)) {
            return self::failure($prev, $dead, false, $now);
        }
        $rec = ['at' => $now, 'phase' => (string) $job['phase'], 'dead' => $dead, 'mark' => $mark, 'memory_limit' => (string) ini_get('memory_limit')];
        if ($prev !== null) {
            $rec['last'] = self::cause($prev);
        }
        if (!Fs::writeRecord($f, $rec)) {
            return null; // private area not writable: the job runs as before (12 h limit)
        }
        self::$open = $f;
        self::$phase = null;
        self::$reserve = str_repeat("\0", self::RESERVE);
        if (!self::$registered) {
            self::$registered = true;
            register_shutdown_function([self::class, 'shutdown']);
        }
        return null;
    }

    /** The job of the open tick moved on to $phase (a tick may run several phases). */
    public static function phase(string $phase): void
    {
        if (self::$open !== null) {
            self::$phase = $phase;
        }
    }

    /** The tick ended (normally, or with a failure the engine caught): its record goes, the count of dead ticks with it. */
    public static function end(): void
    {
        if (self::$open !== null) {
            @unlink(self::$open);
            self::$open = null;
        }
        self::$phase = null;
        self::$reserve = null;
    }

    /** Shutdown function: a tick still open has died; its fatal error, if any, goes into its record. */
    public static function shutdown(): void
    {
        $f = self::$open;
        if ($f === null) {
            return;
        }
        self::$open = null;
        self::$reserve = null;
        $e = error_get_last();
        $fatal = is_array($e) && in_array((int) $e['type'], self::FATAL, true);
        if (!$fatal && self::$phase === null) {
            return; // exit() or a kill (no shutdown at all): the record stays as written (died without a message)
        }
        $r = Fs::readRecord($f);
        if ($r === null) {
            return;
        }
        if (self::$phase !== null) {
            $r['phase'] = self::$phase;
        }
        if ($fatal) {
            // first line only (no stack trace, no arguments), file name without its directory
            $msg = (string) strtok((string) $e['message'], "\n");
            $r['fatal'] = substr(Jobs::clean($msg), 0, 200) . ' (' . basename((string) $e['file']) . ':' . (int) $e['line'] . ')';
            $r['peak_kb'] = intdiv(memory_get_peak_usage(true), 1024);
        }
        Fs::writeRecord($f, $r);
    }

    /**
     * A running job whose last tick died at least IDLE seconds ago, with no tick since, ends failed E_CRASHED. Called by
     * Jobs::housekeeping (job commands before their E_BUSY check, the minute WP-Cron tick). Returns its op_id, or null.
     */
    public static function release(JobDb $db, PrivateArea $pa, int $now): ?string
    {
        $job = JobStore::running($db);
        if ($job === null || !self::stale($pa, $job, $now)) {
            return null;
        }
        $op = (string) $job['op_id'];
        $lock = Jobs::jobLock($db, $op);
        if (!$db->lock($lock)) {
            return null; // a tick of it runs right now
        }
        try {
            // again under the lock: a tick may have ended the job, or opened a fresh record, meanwhile
            $job = JobStore::get($db, $op);
            $rec = self::record($pa, $op);
            if ($job === null || $rec === null || !self::stale($pa, $job, $now)) {
                return null;
            }
            $f = self::failure($rec, (int) ($rec['dead'] ?? 0) + 1, true, $now);
            Jobs::fail($db, $op, $f['code'], $f['message'], $f['details']);
        } finally {
            $db->unlock($lock);
        }
        Jobs::ended($db, $pa, $op);
        return $op;
    }

    /** Where the job stands: phase + cursor, which every committed unit moves (Job::save). @param array<string,mixed> $job */
    private static function mark(array $job): string
    {
        return substr(hash('sha256', (string) $job['phase'] . "\n" . JobStore::json($job['cur'] ?? null)), 0, 16);
    }

    /** @param array<string,mixed> $job */
    private static function stale(PrivateArea $pa, array $job, int $now): bool
    {
        if ($job['state'] !== 'running') {
            return false;
        }
        $rec = self::record($pa, (string) $job['op_id']);
        return $rec !== null && $now - (int) ($rec['at'] ?? $now) >= self::IDLE && !self::undoOwns($job);
    }

    /** A restore whose swap has begun is ended by its own journal undo, never here. @param array<string,mixed> $job */
    private static function undoOwns(array $job): bool
    {
        return $job['kind'] === 'restore' && RestoreJob::swapBegun((string) $job['op_id']);
    }

    /**
     * @param array<string,mixed> $rec record of the last tick that died
     * @return array{code:string,message:string,details:array<string,mixed>}
     */
    private static function failure(array $rec, int $dead, bool $idle, int $now): array
    {
        $cause = self::cause($rec);
        $phase = (string) ($rec['phase'] ?? '');
        $message = $idle
            ? 'job stopped: its last tick died in phase ' . $phase . ' (' . $cause . ') and no tick ran for ' . intdiv(max(0, $now - (int) $rec['at']), 60) . ' min'
            : 'job stopped: its PHP process died in ' . $dead . ' ticks in a row without progress, the last in phase ' . $phase . ' (' . $cause . ')';
        return ['code' => self::CODE, 'message' => $message, 'details' => ['died' => [
            'ticks' => $dead, 'phase' => $phase, 'cause' => $cause, 'at' => (int) ($rec['at'] ?? 0),
            'memory_limit' => (string) ($rec['memory_limit'] ?? ''), 'idle' => $idle,
        ]]];
    }

    /** @param array<string,mixed> $rec */
    private static function cause(array $rec): string
    {
        $f = $rec['fatal'] ?? null;
        return is_string($f) && $f !== '' ? $f : 'ended without an error message: killed, timed out or exit';
    }
}
