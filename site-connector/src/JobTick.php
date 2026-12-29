<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `job.tick` (R0, not counted in the hourly limit; SLICE-3 §3, CONTRACT rules 14–15): one tick of the job started by
 * the backup.run / restore.full with op_id job_op_id. Receipt status "done"; result = job status (README slice 3 §9),
 * with `job_receipt` (the job's final receipt signed by S) once the job is done.
 * Refusals: E_DRIFT unknown job; E_POLICY the job passed 12 h (it is marked failed); E_SCHEMA a pre-signed URL of the
 * body (pull mode: uploads / downloads, README slice 3 §13) is not allowed — nothing of that body is kept then.
 * Scan jobs (SLICE-4-INTERFACES §2.2): `ack` deletes the pages ≤ ack, `cancel` stops the scan at its next unit; the answer
 * carries the closed pages not yet acknowledged. ack/cancel for a backup/restore and uploads/downloads for a scan → E_SCHEMA.
 * Slice 5: db_health, db_cleanup, db_cleanup_undo, db_optimize jobs have no transfers; `cancel` stops a db_cleanup at its
 * next batch (result cancelled:true).
 */
final class JobTick implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseJobTick($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return JobDb::available();
    }

    public function run(array $params, CommandContext $ctx)
    {
        WpStore::ensureSchema();
        $db = new JobDb();
        $job = JobStore::get($db, (string) $params['job_op_id']);
        if ($job === null) {
            throw new Refuse('E_DRIFT', 'unknown job');
        }
        if ($job['state'] === 'running' && $ctx->now - (int) $job['started_at'] > JobStore::MAX_DURATION
            && !($job['kind'] === 'restore' && RestoreJob::swapBegun((string) $job['op_id']))) {
            Jobs::fail($db, (string) $job['op_id'], 'E_POLICY', 'job ran longer than 12 hours');
            throw new Refuse('E_POLICY', 'job ran longer than 12 hours');
        }
        $uploads = (array) ($params['uploads'] ?? []);
        $downloads = (array) ($params['downloads'] ?? []);
        $scan = $job['kind'] === 'scan';
        $cleanup = $job['kind'] === DbCleanupJob::KIND;
        $local = $scan || in_array($job['kind'], [DbHealthJob::KIND, DbCleanupJob::KIND, DbUndoJob::KIND, DbOptimizeJob::KIND], true);
        $ack = $params['ack'] ?? null;
        $cancel = ($params['cancel'] ?? false) === true;
        if ((!$scan && $ack !== null) || (!$scan && !$cleanup && $cancel)) {
            throw new Refuse('E_SCHEMA', 'ack is only for scan jobs, cancel only for scan and db_cleanup jobs');
        }
        if ($local && ($uploads !== [] || $downloads !== [])) {
            throw new Refuse('E_SCHEMA', 'this job has no transfers');
        }
        if ($cleanup && $cancel && $job['state'] === 'running') {
            DbCleanupJob::cancel($db, $job);
            $job = (array) JobStore::get($db, (string) $job['op_id']);
        }
        if ($scan) {
            if ($ack !== null) {
                ScanJob::ack($db, (string) $job['op_id'], (int) $ack);
            }
            if ($cancel && $job['state'] === 'running') {
                ScanJob::cancel($db, $job);
                $job = (array) JobStore::get($db, (string) $job['op_id']);
            }
        }
        if ($uploads !== [] || $downloads !== []) {
            $t = Transfers::forJob((string) $job['op_id']);
            if ($t === null) {
                throw new Refuse('E_ENV', 'no private area');
            }
            $t->accept($job, $uploads, $downloads, $ctx->now);
        }
        $out = Jobs::tick($db, $job, $ctx->trust, Job::SOFT_BUDGET, $ctx->now);
        if ($scan) {
            $out['pages'] = ScanJob::pages($db, (string) $job['op_id']);
        }
        if ($out['state'] === 'done') {
            $fresh = JobStore::get($db, (string) $job['op_id']);
            $r = $fresh !== null ? Jobs::jobReceipt($db, $fresh, $ctx->trust) : null;
            if ($r !== null) {
                $out['job_receipt'] = $r;
            }
        }
        return $out;
    }
}
