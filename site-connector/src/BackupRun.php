<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Aead;
use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * `backup.run` (R2, SLICE-3 §3): starts a backup job and answers at once with a receipt of status "accepted";
 * the work runs in job.tick / WP-Cron ticks (BackupJob).
 * Refusals: E_SCHEMA (body, storage host not in this build's allow-list, prefix of another org/site), E_BUSY (a job
 * runs), E_DRIFT (set_no already used here; prev_set_no is not a finished backup of this storage kept on this site),
 * E_ENV (no private area, no AES-GCM, no mysqli, no App origin, wp-content outside the WordPress root).
 */
final class BackupRun implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseBackupRun($body, Config::storageHosts());
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return self::environment();
    }

    public static function environment(): bool
    {
        // No App origin needed: pull mode (the default) gets its storage URLs with job.tick.
        return PrivateArea::current() !== null && Aead::available() && JobDb::available();
    }

    public function run(array $params, CommandContext $ctx)
    {
        if (!Storage::isPrefix((string) $params['storage']['prefix'], $ctx->trust->orgId, $ctx->trust->siteId)) {
            throw new Refuse('E_SCHEMA', 'storage prefix of another organization or site');
        }
        $pa = PrivateArea::current();
        if ($pa === null) {
            throw new Refuse('E_ENV', 'no private area');
        }
        if (!empty($params['scope']['files'])) {
            $root = realpath(ABSPATH);
            $content = realpath(WP_CONTENT_DIR);
            if ($root === false || $content === false || strpos($content . '/', rtrim($root, '/') . '/') !== 0) {
                throw new Refuse('E_ENV', 'wp-content is outside the WordPress root');
            }
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        Jobs::housekeeping($db, $ctx->now);
        if (JobStore::running($db) !== null) {
            throw new Refuse('E_BUSY', 'another job runs');
        }
        $prefix = (string) $params['storage']['prefix'];
        if (JobStore::setUsed($db, $prefix, (int) $params['set_no'])) {
            throw new Refuse('E_DRIFT', 'set number already used on this site');
        }
        $prevOp = null;
        if ($params['prev_set_no'] !== null) {
            $prev = JobStore::doneBackup($db, $prefix, (int) $params['prev_set_no']);
            if ($prev === null) {
                throw new Refuse('E_DRIFT', 'previous set not known on this site');
            }
            $prevOp = (string) $prev['op_id'];
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        $job = BackupJob::create($db, $pa, $ctx->cmd->opId, $params, $prevOp, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => 'backup', 'job_op_id' => $ctx->cmd->opId, 'set_no' => (int) $params['set_no'], 'state' => 'running',
            'phase' => (string) $job['phase'], 'prev_set_no' => $params['prev_set_no']];
    }
}
