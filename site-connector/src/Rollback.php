<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Grant;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `update.rollback` (R2 through the grant path of check 9, SECURITY_ARCHITECTURE §9.4–9.5):
 * restores the verified snapshot of exactly one update, once, before the grant's not_after.
 * The current directory goes to quarantine (moved, never deleted), OPcache is invalidated and the
 * page cache purged. Database changes made by the update stay; they are reported (db_changes_left).
 * D48 (connector 0.8.6): refused with a signed E_CONFLICT (public reason "stale_rollback newer_snapshot|newer_update|
 * newer_install|newer_delete") when the site recorded a newer change of the component than the snapshot (PrivateArea::
 * newerChange); the grant is used up by that refusal like by any other answer after row 15.
 */
final class Rollback implements Executor
{
    /** Public reason (unsigned, next to the signed E_CONFLICT) of a refused stale rollback. */
    public const STALE = 'stale_rollback';

    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseRollback($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return PrivateArea::current() !== null;
    }

    /** The body must name exactly what the grant allows (WordPress-free, shared with the vectors). */
    public static function bind(array $p, ?Grant $g): ?string
    {
        if ($g === null || $p['update_op_id'] !== $g->updateOpId || $p['component'] !== $g->component
            || !hash_equals($g->snapshotHex(), $p['snapshot_sha256'])) {
            return 'E_SCHEMA';
        }
        return null;
    }

    public function run(array $p, CommandContext $ctx)
    {
        $code = self::bind($p, $ctx->grant);
        if ($code !== null) {
            throw new Refuse($code, 'body does not match the grant');
        }
        $area = PrivateArea::current();
        if ($area === null) {
            throw new Refuse('E_ENV', 'no private state area');
        }
        $u = $area->update($p['update_op_id']);
        if ($u === null) {
            throw new Refuse('E_DRIFT', 'no update with that op_id on this site');
        }
        // The grant must be the one the update carried, and M must carry the update's approval.
        if (!is_string($u['grant'] ?? null) || !hash_equals((string) $u['grant'], Bytes::b64u((string) $ctx->grantBytes))
            || !hash_equals((string) ($u['approval_digest'] ?? ''), bin2hex($ctx->cmd->approvalDigest))
            || ($u['component'] ?? '') !== $p['component']) {
            throw new Refuse('E_SCHEMA', 'grant or approval differs from the stored update');
        }
        $snapDir = $area->snapshotDir((string) $u['snapshot_id']);
        $meta = Fs::readRecord($snapDir . '/meta.php');
        if ($meta === null || !hash_equals((string) ($meta['snapshot_sha256'] ?? ''), $p['snapshot_sha256'])) {
            throw new Refuse('E_DRIFT', 'snapshot missing');
        }
        // D48 (0.8.6): never put this copy back over a newer change of the component (a later snapshot, update, install or
        // delete of it): nothing is touched, signed E_CONFLICT with the public reason "stale_rollback <what>"
        $newer = $area->newerChange($p['component'], $u, $meta);
        if ($newer !== null) {
            throw new Refuse('E_CONFLICT', self::STALE . ' ' . $newer, true);
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(300);
        }
        $c = Component::fromId($p['component']);
        if ($c->type === 'core') {
            return $this->core($p, $u, $meta, $snapDir, $c, $ctx, $area);
        }
        // The guard must not act on the same update any more (its grant use would be refused anyway).
        GuardControl::stop($area->sub('guard'), 'rolled_back_by_command');
        $r = Snapshot::restore($snapDir, $p['snapshot_sha256'], $c->dir, $area->quarantineDir($ctx->cmd->opId), Config::key());
        $c->forgetCaches();
        if (!empty($u['active_before'])) {
            $c->keepActive(); // never stored as inactive, also when this request loaded without the component
        }
        GuardControl::rescueRemove($c->id);
        $purged = CachePurge::all();
        $left = DbMarks::diff((array) ($meta['db_marks'] ?? []));
        $u['rolled_back_at'] = time();
        $u['rolled_back_by'] = $ctx->cmd->opId;
        $area->saveUpdate($p['update_op_id'], $u);
        return [
            'restored_version' => $c->version(),
            'files' => $r['files'],
            'manifest_ok' => $r['manifest_ok'],
            'db_changes_left' => array_values(array_merge($left['tables_changed'], $left['new_tables'])),
            'cache_purged' => $purged,
        ];
    }

    /**
     * WordPress core (SLICE-2B §1): the core files from the snapshot; when db_version is not what it was before the
     * update, also the core tables from the local copy. Then the files and db_version are checked again.
     * @param array<string,mixed> $p @param array<string,mixed> $u @param array<string,mixed> $meta
     * @return array<string,mixed>
     */
    private function core(array $p, array $u, array $meta, string $snapDir, Component $c, CommandContext $ctx, PrivateArea $area): array
    {
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(900);
        }
        $r = CoreSnapshot::restoreFiles($area, $snapDir, $p['snapshot_sha256'], array_map('strval', (array) ($u['root_added'] ?? [])),
            $area->quarantineDir($ctx->cmd->opId), $ctx->cmd->opId);
        $db = new CoreDb();
        $before = isset($meta['db_version']) ? (int) $meta['db_version'] : null;
        $now = $db->dbVersion();
        $dbRestored = false;
        $dbNote = 'unchanged';
        if ($before !== null && $now !== $before) {
            $dump = (array) ($meta['db_dump'] ?? []);
            if (isset($dump['sha256']) && is_string($dump['sha256'])) {
                $db->restore($snapDir . '/db', $dump['sha256']);
                $dbRestored = true;
                $dbNote = 'restored';
            } else {
                $dbNote = 'no_copy';
            }
        }
        if ($dbRestored) {
            // the restored options hold WordPress's update check from before the update (version X, offer Y): keep it, so the
            // panel goes on showing the update; without a restored database the check describes the newer files and goes
            wp_cache_flush();
        } else {
            $c->forgetCaches();
        }
        $purged = CachePurge::all();
        $left = DbMarks::diff((array) ($meta['db_marks'] ?? []));
        $after = $db->dbVersion();
        $u['rolled_back_at'] = time();
        $u['rolled_back_by'] = $ctx->cmd->opId;
        $u['db_restored'] = $dbRestored;
        $area->saveUpdate($p['update_op_id'], $u);
        // the replaced WordPress files went to quarantine: never more than one such copy on the hosting
        $area->pruneQuarantine(time());
        return [
            'restored_version' => $c->version(),
            'files' => $r['files'],
            'manifest_ok' => $r['manifest_ok'],
            'db_restored' => $dbRestored,
            'db' => $dbNote,
            'db_version' => $after,
            'db_version_ok' => $before === null || $after === $before,
            'db_changes_left' => $dbRestored ? [] : array_values(array_merge($left['tables_changed'], $left['new_tables'])),
            'cache_purged' => $purged,
        ];
    }
}
