<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `db.optimize` (R3, A+B, job; SLICE-5-INTERFACES §3.5): one table per tick (DbOptimizeJob). Every table must belong to this
 * site (exact prefix, not another installation's) or the command is refused with E_POLICY; thresholds are re-checked per table
 * when its tick comes. E_BUSY when any job runs.
 */
final class DbOptimize implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseDbOptimize($body);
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
        $site = new DbSite($db);
        $tables = $site->tables();
        $names = array_column($tables['site'], 'name');
        foreach ((array) $params['tables'] as $t) {
            if (!in_array($t, $names, true)) {
                throw new Refuse('E_POLICY', 'not a table of this site');
            }
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        DbOptimizeJob::create($db, $ctx->cmd->opId, $params, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => DbOptimizeJob::KIND, 'job_op_id' => $ctx->cmd->opId, 'audit_id' => (string) $params['audit_id'], 'state' => 'running'];
    }
}
