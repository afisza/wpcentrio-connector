<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * `restore.full` (R3, SLICE-3 §3): starts a restore job (RestoreJob), receipt status "accepted".
 * Refusals: E_SCHEMA (body, host, prefix, ticket longer than 15 min); E_CLOCK ticket expired; E_HASH ticket not for
 * this site / set / set_root / exp or not openable; E_DRIFT the pre-restore backup is not a backup finished on this
 * site in the last 2 h with that set_root; E_BUSY a job runs; E_ENV private area on another file system than the
 * WordPress root, wp-content outside it, no AES-GCM / mysqli / App origin.
 */
final class RestoreFull implements Executor
{
    public const PRE_RESTORE_MAX_AGE = 7200;

    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseRestoreFull($body, Config::storageHosts());
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return BackupRun::environment();
    }

    public function run(array $params, CommandContext $ctx)
    {
        if (!Storage::isPrefix((string) $params['storage']['prefix'], $ctx->trust->orgId, $ctx->trust->siteId)) {
            throw new Refuse('E_SCHEMA', 'storage prefix of another organization or site');
        }
        [$code, $bundle] = RestoreTicket::check($params, $ctx->trust->sSk, $ctx->trust->siteId, $ctx->now);
        if ($code !== null || $bundle === null) {
            throw new Refuse((string) $code, 'restore ticket');
        }
        $pa = PrivateArea::current();
        if ($pa === null) {
            throw new Refuse('E_ENV', 'no private area');
        }
        $root = realpath(ABSPATH);
        $content = realpath(WP_CONTENT_DIR);
        if ($root === false || $content === false || strpos($content . '/', rtrim($root, '/') . '/') !== 0) {
            throw new Refuse('E_ENV', 'wp-content is outside the WordPress root');
        }
        $a = @stat($root);
        $b = @stat($pa->dir());
        if ($a === false || $b === false || $a['dev'] !== $b['dev']) {
            throw new Refuse('E_ENV', 'private area and WordPress root are on different file systems');
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        Jobs::housekeeping($db, $ctx->now);
        if (JobStore::running($db) !== null) {
            throw new Refuse('E_BUSY', 'another job runs');
        }
        $pre = JobStore::doneBackup($db, (string) $params['storage']['prefix'], (int) $params['pre_restore_set_no']);
        if ($pre === null || !hash_equals((string) $params['pre_restore_set_root'], (string) $pre['set_root'])
            || (int) $pre['finished_at'] < $ctx->now - self::PRE_RESTORE_MAX_AGE) {
            throw new Refuse('E_DRIFT', 'no fresh pre-restore backup with that set_root on this site');
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        RestoreJob::create($db, $pa, $ctx->cmd->opId, $params, $bundle->deks, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => 'restore', 'job_op_id' => $ctx->cmd->opId, 'set_no' => (int) $params['set_no'], 'state' => 'running', 'phase' => 'download'];
    }
}
