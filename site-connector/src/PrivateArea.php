<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * The connector's private state area (the directory of the state and key files,
 * SECURITY_ARCHITECTURE §4.7): outside the web root when possible, else in
 * uploads/{slug}-private with a deny rule. Slice 2 keeps there:
 *   snapshots/<snapshot_id>/   updates/<update_op_id>.php   quarantine/<op_id>/
 *   guard/ (state of the must-use guard)   probe.php (active probe key)   tmp/
 * Slice 3: jobs/<op_id>/ (working files of a backup/restore job), jobs/old-tables-<op_id>.php,
 *   restore-quarantine/<op_id>/ (live files replaced by a restore, 7 days), backup-key.php (chunk id key).
 * A site whose host allows no such directory (mode "none") cannot take snapshots (E_ENV).
 */
final class PrivateArea
{
    public const SUBDIRS = ['snapshots', 'updates', 'quarantine', 'guard', 'tmp', 'jobs', 'restore-quarantine', 'db-undo', 'removed', 'installs'];
    /** SLICE-11: a copy taken before a delete ("Przywróć") and an install record are kept this long. */
    public const COMPONENT_KEEP = 7 * 86400;
    public const KEEP_SNAPSHOTS = 3;
    /** update records are kept this long after their rollback window */
    public const MAX_AGE = 48 * 3600;
    /** a snapshot outlives the end of its update's rollback window (or its rollback) by this much */
    public const GRACE = 24 * 3600;

    private string $dir;
    private string $mode;

    private function __construct(string $mode, string $dir)
    {
        $this->mode = $mode;
        $this->dir = $dir;
    }

    public static function current(): ?self
    {
        $s = WpStore::state();
        if ($s === null) {
            return null;
        }
        $f = WpStore::files($s);
        if ($f->mode() === StateFiles::NONE || $f->dir() === '' || !is_dir($f->dir())) {
            return null;
        }
        return new self($f->mode(), $f->dir());
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function dir(): string
    {
        return $this->dir;
    }

    /** A subdirectory, created (mode 0700) when missing. */
    public function sub(string $name): string
    {
        $d = $this->dir . '/' . $name;
        if (!is_dir($d)) {
            Fs::mkdir($d);
            @file_put_contents($d . '/index.php', "<?php\nexit;\n");
        }
        return $d;
    }

    public function snapshotDir(string $snapshotId): string
    {
        return $this->sub('snapshots') . '/' . $snapshotId;
    }

    /** @return array<string,mixed>|null */
    public function snapshotMeta(string $snapshotId): ?array
    {
        return preg_match('/\A[0-9a-f-]{36}\z/', $snapshotId) === 1 ? Fs::readRecord($this->snapshotDir($snapshotId) . '/meta.php') : null;
    }

    /** Snapshot taken by the snapshot.create operation $opId. @return array<string,mixed>|null */
    public function snapshotByOp(string $opId): ?array
    {
        foreach (glob($this->sub('snapshots') . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            $m = Fs::readRecord($d . '/meta.php');
            if ($m !== null && ($m['op_id'] ?? '') === $opId) {
                return $m;
            }
        }
        return null;
    }

    public function updatePath(string $opId): string
    {
        return $this->sub('updates') . '/' . $opId . '.php';
    }

    /** @return array<string,mixed>|null */
    public function update(string $opId): ?array
    {
        return preg_match('/\A[0-9a-f-]{36}\z/', $opId) === 1 ? Fs::readRecord($this->updatePath($opId)) : null;
    }

    /** @param array<string,mixed> $rec */
    public function saveUpdate(string $opId, array $rec): bool
    {
        return Fs::writeRecord($this->updatePath($opId), $rec);
    }

    public function quarantineDir(string $opId): string
    {
        return $this->sub('quarantine') . '/' . $opId;
    }

    /**
     * D48 (connector 0.8.6): the change of $component this site recorded after the snapshot a rollback would put back, or
     * null. A rollback restores that snapshot over the component; once anything newer happened to the component it would
     * undo that newer change too, so update.rollback refuses (Rollback, signed E_CONFLICT "stale_rollback …"). B already
     * refuses the grant once a newer run started, but the grant bytes pass through the App, which may keep them.
     *
     * Newer = recorded later than the snapshot (the connector's own clock; at the same second the larger op_id, UUIDv7, is
     * the later one): another snapshot of the component (another run), an update of it other than $u (also one without a
     * copy, D27, or a reinstall), an install of it or a delete of it (SLICE-11 records, kept 7 days). Records only, no
     * WordPress function. @param array<string,mixed> $u the update record the rollback is for @param array<string,mixed>
     * $snap meta of the snapshot that update used @return string|null newer_snapshot | newer_update | newer_install | newer_delete
     */
    public function newerChange(string $component, array $u, array $snap): ?string
    {
        $ref = [(int) ($snap['created_at'] ?? 0), (string) ($snap['op_id'] ?? '')];
        $later = static function ($m, string $timeKey) use ($ref, $component): bool {
            if (!is_array($m) || ($m['component'] ?? null) !== $component) {
                return false;
            }
            $t = (int) ($m[$timeKey] ?? 0);
            return $t > $ref[0] || ($t === $ref[0] && strcmp((string) ($m['op_id'] ?? ''), $ref[1]) > 0);
        };
        $ownSnap = (string) ($snap['snapshot_id'] ?? '');
        foreach (glob($this->dir . '/snapshots/*', GLOB_ONLYDIR) ?: [] as $d) {
            $m = Fs::readRecord($d . '/meta.php');
            if ($m !== null && basename($d) !== $ownSnap && (string) ($m['snapshot_id'] ?? '') !== $ownSnap && $later($m, 'created_at')) {
                return 'newer_snapshot';
            }
        }
        $ownUpdate = (string) ($u['op_id'] ?? '');
        foreach (glob($this->dir . '/updates/*.php') ?: [] as $f) {
            $r = basename($f) === 'index.php' ? null : Fs::readRecord($f);
            if ($r !== null && (string) ($r['op_id'] ?? '') !== $ownUpdate && $later($r, 'started_at')) {
                return 'newer_update';
            }
        }
        foreach (glob($this->dir . '/installs/*.php') ?: [] as $f) {
            if (basename($f) !== 'index.php' && $later(Fs::readRecord($f), 'created_at')) {
                return 'newer_install';
            }
        }
        foreach (glob($this->dir . '/removed/*', GLOB_ONLYDIR) ?: [] as $d) {
            if ($later(Fs::readRecord($d . '/meta.php'), 'created_at')) {
                return 'newer_delete';
            }
        }
        return null;
    }

    /**
     * Retention of snapshot.create copies (SLICE-2 §2, SLICE-2B "local copies must not pile up on the hosting"):
     *  - a snapshot is kept while an update that uses it is in its rollback window (grant not_after >= now);
     *  - afterwards for GRACE (24 h) after that window ended, or after its rollback (rolled_back_at), so a late rollback by
     *    hand stays possible; a snapshot no update used (the run stopped before) 24 h after it was taken;
     *  - at most ONE WordPress core snapshot (files + database copy) and only the snapshots of the last run (plan_id) are
     *    kept per site; a new snapshot.create of plan P removes those of other runs, a new core snapshot every older one;
     *  - at most KEEP_SNAPSHOTS - 1 older snapshots of the component; quarantine 24 h (at most 3, one of core).
     * Runs before every snapshot.create (with $planId / $core of the new one) and from the hourly WP-Cron event
     * (cron()), so no command of the App is needed. @return array{removed:int,freed_bytes:int,kept:int,kept_bytes:int}
     */
    public function prune(string $component, int $now, ?string $planId = null, bool $core = false): array
    {
        $records = [];
        foreach (glob($this->sub('updates') . '/*.php') ?: [] as $f) {
            $u = Fs::readRecord($f);
            if ($u === null) {
                continue;
            }
            if ((int) ($u['not_after'] ?? 0) < $now - self::MAX_AGE) {
                @unlink($f);
            }
            $sid = (string) ($u['snapshot_id'] ?? '');
            if ($sid !== '') {
                $records[$sid][] = $u;
            }
        }
        $removed = 0;
        $freed = 0;
        $drop = function (string $d) use (&$removed, &$freed): void {
            $freed += Fs::size($d);
            $removed++;
            Fs::rmTree($d);
        };
        $live = [];
        foreach (glob($this->sub('snapshots') . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            $m = Fs::readRecord($d . '/meta.php');
            $id = basename($d);
            if ($m === null) {
                if ((int) @filemtime($d) < $now - 3600) { // a snapshot being written has no meta yet
                    $drop($d);
                }
                continue;
            }
            $protected = false;
            $base = (int) ($m['created_at'] ?? 0);
            foreach ($records[$id] ?? [] as $u) {
                $notAfter = (int) ($u['not_after'] ?? 0);
                $protected = $protected || ($notAfter >= $now && !isset($u['rolled_back_at']));
                $base = max($base, isset($u['rolled_back_at']) ? (int) $u['rolled_back_at'] : $notAfter);
            }
            if (!$protected && $now >= $base + self::GRACE) {
                $drop($d);
                continue;
            }
            $live[$id] = ['dir' => $d, 'protected' => $protected, 'created' => (int) ($m['created_at'] ?? 0),
                'component' => (string) ($m['component'] ?? ''), 'core' => ($m['type'] ?? '') === 'core', 'plan' => (string) ($m['plan_id'] ?? '')];
        }
        uasort($live, static function (array $a, array $b): int {
            return $b['created'] <=> $a['created'];
        });
        // the last run: the new snapshot's plan, else the plan of the newest snapshot
        $first = reset($live);
        $last = $planId ?? ($first !== false ? $first['plan'] : '');
        $coreKept = $core ? 1 : 0;
        $same = 0;
        foreach ($live as $id => $s) {
            if ($s['protected']) {
                continue;
            }
            $tooMany = ($s['component'] === $component && ++$same > self::KEEP_SNAPSHOTS - 1);
            if (($s['core'] && ++$coreKept > 1) || ($last !== '' && $s['plan'] !== $last) || $tooMany) {
                $drop($s['dir']);
                unset($live[$id]);
            }
        }
        $qr = $this->pruneQuarantine($now);
        $removed += $qr['removed'];
        $freed += $qr['freed_bytes'];
        foreach (glob($this->sub('tmp') . '/*') ?: [] as $f) {
            if ((int) @filemtime($f) < $now - 3600) {
                Fs::rmTree($f);
            }
        }
        $kept = 0;
        foreach ($live as $s) {
            $kept += Fs::size($s['dir']);
        }
        return ['removed' => $removed, 'freed_bytes' => $freed, 'kept' => count($live), 'kept_bytes' => $kept];
    }

    /**
     * Quarantine (files a rollback replaced): 24 h, at most KEEP_SNAPSHOTS directories, at most one of WordPress core (the
     * newest). Also run right after a rollback, so two core rollbacks in a day never keep two copies of WordPress.
     * @return array{removed:int,freed_bytes:int}
     */
    public function pruneQuarantine(int $now): array
    {
        $removed = 0;
        $freed = 0;
        $q = [];
        foreach (glob($this->sub('quarantine') . '/*', GLOB_ONLYDIR) ?: [] as $d) {
            $t = (int) @filemtime($d);
            if ($t < $now - self::GRACE) {
                $freed += Fs::size($d);
                $removed++;
                Fs::rmTree($d);
            } else {
                $q[$d] = $t;
            }
        }
        // newest first; equal times by name (op ids are UUIDv7, so later operations sort later)
        uksort($q, static fn (string $a, string $b): int => [$q[$b], $b] <=> [$q[$a], $a]);
        $n = 0;
        $coreQ = 0;
        foreach (array_keys($q) as $d) {
            if (++$n > self::KEEP_SNAPSHOTS || (is_dir($d . '/core') && ++$coreQ > 1)) {
                $freed += Fs::size($d);
                $removed++;
                Fs::rmTree($d);
            }
        }
        return ['removed' => $removed, 'freed_bytes' => $freed];
    }

    /** Bytes the local copies take now (diagnose: environment.connector.snapshots). @return array{count:int,core:int,bytes:int,quarantine_bytes:int} */
    public function usage(): array
    {
        $count = 0;
        $core = 0;
        $bytes = 0;
        foreach (glob($this->dir . '/snapshots/*', GLOB_ONLYDIR) ?: [] as $d) {
            $m = Fs::readRecord($d . '/meta.php');
            $count++;
            $core += ($m['type'] ?? '') === 'core' ? 1 : 0;
            $bytes += Fs::size($d);
        }
        $q = 0;
        foreach (glob($this->dir . '/quarantine/*', GLOB_ONLYDIR) ?: [] as $d) {
            $q += Fs::size($d);
        }
        return ['count' => $count, 'core' => $core, 'bytes' => $bytes, 'quarantine_bytes' => $q];
    }

    /**
     * SLICE-11 retention: removed/<op_id>/ (copy before a delete) and installs/<op_id>.php go COMPONENT_KEEP after they
     * were made (a copy used by "Przywróć" right away). The database copy before an activation (installs/<op_id>-db/) and
     * the row record of what the activation wrote (installs/<op_id>-delta/) serve the automatic undo only for 2 hours;
     * either directory left without its record (the record never written) goes after those 2 hours too. Returns how many
     * records are left.
     */
    public function pruneComponents(int $now): int
    {
        $left = 0;
        foreach (glob($this->dir . '/removed/*', GLOB_ONLYDIR) ?: [] as $d) {
            $m = Fs::readRecord($d . '/meta.php');
            $at = is_array($m) ? (int) ($m['created_at'] ?? 0) : (int) @filemtime($d);
            if ((is_array($m) && !empty($m['restored_at'])) || $at + self::COMPONENT_KEEP < $now) {
                Fs::rmTree($d);
            } else {
                $left++;
            }
        }
        foreach (glob($this->dir . '/installs/*.php') ?: [] as $f) {
            if (basename($f) === 'index.php') {
                continue;
            }
            $m = Fs::readRecord($f);
            $at = is_array($m) ? (int) ($m['created_at'] ?? 0) : (int) @filemtime($f);
            $id = basename($f, '.php');
            $dbDir = $this->dir . '/installs/' . $id . '-db';
            $deltaDir = $this->dir . '/installs/' . $id . '-delta';
            if ($at + self::COMPONENT_KEEP < $now) {
                Fs::rmTree($dbDir);
                Fs::rmTree($deltaDir);
                @unlink($f);
                continue;
            }
            // the database copy before an activation and the row record serve the undo only for 2 hours
            if ($at + 7200 < $now) {
                if (is_dir($dbDir)) {
                    Fs::rmTree($dbDir);
                }
                if (is_dir($deltaDir)) {
                    Fs::rmTree($deltaDir);
                }
            }
            $left++;
        }
        foreach (glob($this->dir . '/installs/*', GLOB_ONLYDIR) ?: [] as $d) {
            if (preg_match('/\A(.+)-(db|delta)\z/', basename($d), $m) === 1 && !is_file($this->dir . '/installs/' . $m[1] . '.php')
                && (int) @filemtime($d) + 7200 < $now) {
                Fs::rmTree($d);
            }
        }
        return $left;
    }

    /** WP-Cron hook of the snapshot housekeeping (hourly while local copies exist). */
    public static function cronHook(): string
    {
        return Config::key('snapshot_housekeeping');
    }

    public static function scheduleCron(): void
    {
        if (function_exists('wp_next_scheduled') && !wp_next_scheduled(self::cronHook())) {
            wp_schedule_event(time() + 3600, 'hourly', self::cronHook());
        }
    }

    /** WP-Cron callback: the retention above; the event ends itself when nothing is left to look after. */
    public static function cron(): void
    {
        $pa = self::current();
        $left = 0;
        if ($pa !== null) {
            $pa->prune('', time());
            $left = $pa->pruneComponents(time());
            $u = $pa->usage();
        }
        if ($pa === null || ($u['count'] === 0 && $u['quarantine_bytes'] === 0 && $left === 0)) {
            wp_clear_scheduled_hook(self::cronHook());
        }
    }

    /** Probe key of the newest update (SLICE-2 §2 probe marker). */
    public function setProbe(string $keyHex, int $until): bool
    {
        return Fs::writeRecord($this->dir . '/probe.php', ['key' => $keyHex, 'until' => $until]);
    }

    /** @return array{key:string,until:int}|null */
    public function probe(): ?array
    {
        $p = Fs::readRecord($this->dir . '/probe.php');
        if ($p === null || !is_string($p['key'] ?? null) || !is_int($p['until'] ?? null)) {
            return null;
        }
        return ['key' => $p['key'], 'until' => $p['until']];
    }

    /**
     * Remove everything of slice 2 (unpair). After a restore whose undo failed (SLICE-3B, jobs/<op>/undo-failed) jobs/ and
     * restore-quarantine/ stay: they hold the journal and the site's replaced files, for a person.
     */
    public static function wipeAt(string $dir): void
    {
        if ($dir === '' || !is_dir($dir)) {
            return;
        }
        $keep = Jobs::undoFailedOps($dir) !== [] ? ['jobs', 'restore-quarantine'] : [];
        foreach (self::SUBDIRS as $s) {
            if (!in_array($s, $keep, true)) {
                Fs::rmTree($dir . '/' . $s);
            }
        }
        @unlink($dir . '/probe.php');
        @unlink($dir . '/backup-key.php');
    }
}
