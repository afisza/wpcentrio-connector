<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `db.cleanup` (R2, A+B, job; SLICE-5-INTERFACES §3.3): starts DbCleanupJob and answers "accepted" at once.
 * Refusals at start (signed): E_BUSY (any job runs), E_ENV (no private area or no mysqli), E_DISK (undo:true and the estimated
 * undo files > DbUndo::MAX_BYTES or free disk < 2 × estimate + 100 MiB; the refusal carries the unsigned reason
 * "need=<bytes> free=<bytes>", plus " cap=<bytes>" when the estimate itself is over the cap). Multisite is refused by the
 * pipeline (check 12, E_MULTISITE).
 */
final class DbCleanup implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseDbCleanup($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return JobDb::available() && function_exists('wp_delete_post');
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
        if ($params['undo'] === true) {
            $est = DbCleanupJob::estimate($db, new DbSite($db), (array) $params['categories']);
            $free = DbSite::diskFree($pa->dir());
            // expired undo files go first; undo files of earlier cleanups are never dropped for a new one (D33)
            DbUndo::housekeeping($pa, $ctx->now, [$ctx->cmd->opId]);
            $need = 2 * $est + DbUndo::MARGIN;
            $held = DbUndo::heldBytes($pa);
            if ($est + $held > DbUndo::MAX_BYTES || ($free !== null && $free < $need)) {
                throw new Refuse('E_DISK', 'need=' . $need . ' free=' . ($free ?? 0) . ($est + $held > DbUndo::MAX_BYTES ? ' cap=' . DbUndo::MAX_BYTES . ' total=' . ($est + $held) : ''), true);
            }
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        DbCleanupJob::create($db, $ctx->cmd->opId, $params, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => DbCleanupJob::KIND, 'job_op_id' => $ctx->cmd->opId, 'audit_id' => (string) $params['audit_id'], 'state' => 'running'];
    }
}
