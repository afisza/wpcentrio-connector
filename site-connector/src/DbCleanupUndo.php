<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `db.cleanup_undo` (R2, A+B, job; SLICE-5-INTERFACES §3.4): starts DbUndoJob for the undo files of the db.cleanup whose
 * op_id is undo_id. Refusals: E_DRIFT unknown or expired undo (no index, older than 7 days, removed), E_HASH an undo file or the
 * index changed, E_BUSY any job runs, E_ENV no private area.
 */
final class DbCleanupUndo implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseDbCleanupUndo($body);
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
        $pa = PrivateArea::current();
        if ($pa === null) {
            throw new Refuse('E_ENV', 'no private area');
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        Jobs::housekeeping($db, $ctx->now);
        if (JobStore::running($db) !== null) {
            throw new Refuse('E_BUSY', 'another job runs');
        }
        $idx = DbUndo::load($pa, (string) $params['undo_id'], $ctx->now);
        if ($idx === null) {
            throw new Refuse('E_DRIFT', 'unknown or expired undo');
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        DbUndoJob::create($db, $ctx->cmd->opId, (string) $params['undo_id'], $idx, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => DbUndoJob::KIND, 'job_op_id' => $ctx->cmd->opId, 'undo_id' => (string) $params['undo_id'], 'state' => 'running'];
    }
}
