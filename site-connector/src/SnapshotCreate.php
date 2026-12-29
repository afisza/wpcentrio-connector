<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\Uuid;

/**
 * `snapshot.create` (R2, SLICE-2 §2): verified copy of one component's files in the
 * private area, plus database marks. Keeps at most 3 snapshots per component, none
 * older than 48 h (unless an update in its rollback window needs it).
 */
final class SnapshotCreate implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseSnapshotCreate($body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return PrivateArea::current() !== null;
    }

    public function run(array $params, CommandContext $ctx)
    {
        $area = PrivateArea::current();
        if ($area === null) {
            throw new Refuse('E_ENV', 'no private state area on this host');
        }
        $c = Component::fromId($params['component']);
        if (!$c->installed()) {
            throw new Refuse('E_DRIFT', 'component not installed');
        }
        $version = $c->version();
        if ($version !== $params['expect_version']) {
            throw new Refuse('E_DRIFT', 'installed version differs');
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(300);
        }
        // local copies must not pile up (SLICE-2B): older runs and older core copies go before the new one is taken
        $hk = $area->prune($c->id, $ctx->now, $params['plan_id'], $c->type === 'core');
        PrivateArea::scheduleCron();
        if ($c->type === 'core') {
            return $this->core($c, $version, $params, $ctx, $area, $hk);
        }
        $size = Fs::size($c->dir);
        $free = function_exists('disk_free_space') && !Fs::disabled('disk_free_space') ? @disk_free_space($area->dir()) : false;
        if ($free !== false && $free < 2 * $size) {
            throw new Refuse('E_ENV', 'free disk below twice the component size');
        }
        $id = Uuid::v4();
        $dir = $area->snapshotDir($id);
        try {
            $snap = Snapshot::create($c->dir, $dir);
            $marks = DbMarks::take();
            $meta = [
                'snapshot_id' => $id, 'op_id' => $ctx->cmd->opId, 'plan_id' => $params['plan_id'],
                'component' => $c->id, 'type' => $c->type, 'dir_name' => $c->dirName, 'version' => $version,
                'snapshot_sha256' => $snap['sha256'], 'files' => $snap['files'], 'bytes' => $snap['bytes'],
                'db_marks' => $marks, 'created_at' => $ctx->now,
            ];
            if (!Fs::writeRecord($dir . '/meta.php', $meta)) {
                throw new Refuse('E_ENV', 'snapshot meta write failed');
            }
        } catch (\Throwable $e) {
            Fs::rmTree($dir);
            throw $e;
        }
        return [
            'snapshot_id' => $id,
            'snapshot_sha256' => $snap['sha256'],
            'files' => $snap['files'],
            'bytes' => $snap['bytes'],
            'version' => $version,
            'db_marks' => $marks,
            'stored' => $area->mode(),
            'housekeeping' => self::housekeeping($hk, (int) $snap['bytes']),
        ];
    }

    /**
     * WordPress core (SLICE-2B §1): the core file set plus a local copy of the core tables (CoreSnapshot); the result
     * says whether the database copy was made ("db": {tables, rows, bytes, sha256, db_version} or {skipped: too_large}).
     * @param array<string,mixed> $params
     * @return array<string,mixed>
     */
    private function core(Component $c, string $version, array $params, CommandContext $ctx, PrivateArea $area, array $hk): array
    {
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(900);
        }
        $id = Uuid::v4();
        $dir = $area->snapshotDir($id);
        try {
            $r = CoreSnapshot::create($dir);
            $marks = DbMarks::take();
            $db = $r['db'];
            $meta = [
                'snapshot_id' => $id, 'op_id' => $ctx->cmd->opId, 'plan_id' => $params['plan_id'],
                'component' => $c->id, 'type' => 'core', 'dir_name' => '', 'version' => $version,
                'snapshot_sha256' => $r['snap']['sha256'], 'files' => $r['snap']['files'], 'bytes' => $r['snap']['bytes'],
                'db_marks' => $marks, 'created_at' => $ctx->now, 'db_dump' => $db, 'db_version' => $r['db_version'],
            ];
            if (!Fs::writeRecord($dir . '/meta.php', $meta)) {
                throw new Refuse('E_ENV', 'snapshot meta write failed');
            }
        } catch (\Throwable $e) {
            Fs::rmTree($dir);
            throw $e;
        }
        return [
            'snapshot_id' => $id,
            'snapshot_sha256' => $r['snap']['sha256'],
            'files' => $r['snap']['files'],
            'bytes' => $r['snap']['bytes'],
            'version' => $version,
            'db_marks' => $marks,
            'db' => isset($db['skipped'])
                ? ['skipped' => (string) $db['skipped'], 'db_bytes' => (int) $db['db_bytes'], 'limit' => (int) $db['limit']]
                : ['tables' => (int) $db['tables'], 'rows' => (int) $db['rows'], 'bytes' => (int) $db['bytes'], 'sha256' => (string) $db['sha256'],
                    'db_bytes' => (int) $db['db_bytes']],
            'db_version' => $r['db_version'],
            'stored' => $area->mode(),
            'housekeeping' => self::housekeeping($hk, Fs::size($dir)),
        ];
    }

    /**
     * What the retention removed before this snapshot and what the local copies take with it (receipt evidence).
     * @param array{removed:int,freed_bytes:int,kept:int,kept_bytes:int} $hk @return array<string,int>
     */
    private static function housekeeping(array $hk, int $newBytes): array
    {
        return ['removed' => $hk['removed'], 'freed_bytes' => $hk['freed_bytes'], 'snapshots' => $hk['kept'] + 1,
            'snapshots_bytes' => $hk['kept_bytes'] + $newBytes];
    }
}
