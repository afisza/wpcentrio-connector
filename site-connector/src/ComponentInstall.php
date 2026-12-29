<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Components;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * plugin.install / theme.install (R3, A+B, SLICE-11, connector 0.8.2).
 *
 * mode "wporg" (plugin.install only, §3): a new plugin from WordPress.org. The body names the package the Validator checked
 * file by file against wordpress.org's plugin-checksums: URL (allowed origins only), size, SHA-256 of the ZIP, number and
 * digest of its files. Here again: size and hash before unzip, layout (everything under <slug>/), the file digest computed
 * from the ZIP, and after the install the files on disk against it. Never over an existing directory. "activate": a copy of
 * every site table first (for the automatic undo), then activate_plugin() (the plugin's activation code, as WordPress).
 *
 * mode "restore" (§2.2, "Przywróć"): the copy taken by a delete of this site puts the files back; tables the uninstaller
 * dropped are created again from the copy and (0.8.3) exactly the rows it added, changed or deleted go back to their state
 * before it, unless somebody changed them since (CoreDb::applyDelta). Copies of 0.8.2 (no row record): missing rows of the
 * changed tables are inserted (INSERT IGNORE), as before.
 */
final class ComponentInstall implements Executor
{
    private string $opKind;

    public function __construct(string $opKind)
    {
        $this->opKind = $opKind;
    }

    public function parse(string $body): ?array
    {
        try {
            return Components::parseInstall($this->opKind, $body, Config::packageOrigins());
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        if (PrivateArea::current() === null) {
            return false;
        }
        require_once ABSPATH . 'wp-admin/includes/file.php';
        return get_filesystem_method([], WP_CONTENT_DIR, true) === 'direct';
    }

    public function run(array $p, CommandContext $ctx)
    {
        $area = PrivateArea::current();
        if ($area === null) {
            throw new Refuse('E_ENV', 'no private state area');
        }
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(600);
        }
        return $p['mode'] === 'wporg' ? $this->wporg($p, $area, $ctx) : $this->restore($p, $area, $ctx);
    }

    /** @return array<string,mixed>|null */
    public static function installRecord(PrivateArea $area, string $opId): ?array
    {
        return preg_match('/\A[0-9a-f-]{36}\z/', $opId) === 1 ? Fs::readRecord($area->sub('installs') . '/' . $opId . '.php') : null;
    }

    /** @param array<string,mixed> $rec */
    public static function saveRecord(PrivateArea $area, string $opId, array $rec): bool
    {
        return Fs::writeRecord($area->sub('installs') . '/' . $opId . '.php', $rec);
    }

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function wporg(array $p, PrivateArea $area, CommandContext $ctx): array
    {
        $slug = (string) $p['slug'];
        if ($slug === Config::slug()) {
            throw new Refuse('E_POLICY', 'connector_self', true);
        }
        $root = rtrim(str_replace('\\', '/', WP_PLUGIN_DIR), '/');
        if (file_exists($root . '/' . $slug) || is_link($root . '/' . $slug)) {
            throw new Refuse('E_DRIFT', 'already_installed', true);
        }
        self::refuseWhileJobRuns();
        $zip = $area->sub('tmp') . '/' . $ctx->cmd->opId . '.zip';
        try {
            Update::download((string) $p['package_url'], $zip, (int) $p['size']);
            if (filesize($zip) !== (int) $p['size'] || !hash_equals((string) $p['package_sha256'], (string) hash_file('sha256', $zip))) {
                throw new Refuse('E_HASH', 'package hash or size differs');
            }
            $files = self::zipFiles($zip, $slug);
            if (count($files) !== (int) $p['files']['count'] || !hash_equals((string) $p['files']['sha256'], Components::filesDigest($files))) {
                throw new Refuse('E_HASH', 'files_digest', true);
            }
            $this->install($zip, $root);
        } finally {
            @unlink($zip);
        }
        $dir = $root . '/' . $slug;
        // What landed on disk is exactly the checked list (an upgrader filter cannot add or change a file unnoticed).
        $onDisk = Fs::files($dir);
        $ok = is_array($onDisk) && count($onDisk) === count($files);
        foreach ($ok ? $files : [] as $rel => $sha) {
            if (!is_file($dir . '/' . $rel) || !hash_equals($sha, (string) hash_file('sha256', $dir . '/' . $rel))) {
                $ok = false;
                break;
            }
        }
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        if (function_exists('wp_clean_plugins_cache')) {
            wp_clean_plugins_cache(false);
        }
        $found = $ok ? array_keys(get_plugins('/' . $slug)) : [];
        if (!$ok || count($found) < 1) {
            Fs::rmTree($dir);
            throw new Refuse('E_HASH', 'layout', true);
        }
        sort($found, SORT_STRING);
        $ref = $slug . '/' . $found[0];
        $component = 'plugin:' . $ref;
        $c = Component::fromId($component);
        $now = time();
        $rec = [
            'op_id' => $ctx->cmd->opId, 'plan_id' => $p['plan_id'], 'component' => $component, 'slug' => $slug,
            'version' => $c->version(), 'package_sha256' => $p['package_sha256'], 'files_sha256' => $p['files']['sha256'],
            'created_at' => $now, 'db_copy' => null, 'sums' => null, 'activated_at' => null, 'undone_at' => null, 'delta' => null,
            'delta_at' => null,
        ];
        self::saveRecord($area, $ctx->cmd->opId, $rec);
        PrivateArea::scheduleCron();

        $activated = false;
        $error = null;
        $dbCopy = null;
        if ($p['activate'] === true) {
            $db = new CoreDb();
            if ($db->siteBytes() > CoreDb::limit()) {
                $error = 'copy_too_large';
            } else {
                $dbDir = $area->sub('installs') . '/' . $ctx->cmd->opId . '-db';
                $tables = $db->siteTables();
                // each table's CHECKSUM right after it was copied, the tables that moved since copied again right before the
                // activation (review 2026-12-10): the delta holds seconds of other writers' rows at most
                $dump = $db->dump($dbDir, $tables, true);
                $fresh = $db->refresh($dbDir, $dump['sha256'], (array) $dump['sums']);
                $dump['sha256'] = $fresh['sha256'];
                $rec['db_copy'] = ['sha256' => $dump['sha256'], 'tables' => count($tables)];
                $rec['sums'] = $fresh['sums'];
                $rec['activated_at'] = time();
                // recorded before the plugin's code runs: a fatal error in it leaves the undo possible
                self::saveRecord($area, $ctx->cmd->opId, $rec);
                $dbCopy = $rec['db_copy'];
                // 0.8.3: the rows the activation changed, recorded right after it (or at the end of a request its code ended:
                // activate_plugin() sandboxes the plugin, so WordPress's fatal error handler steps aside); the undo reverts
                // exactly these rows
                $opId = $ctx->cmd->opId;
                // only tables this request wrote during the activation (WriteLog); tables only other writers changed are
                // named (skipped), never reverted by the undo
                $log = WriteLog::start();
                $capture = static function () use (&$rec, $area, $opId, $db, $dbDir, $tables, $dump, $log): void {
                    if (!empty($rec['delta_at'])) {
                        return;
                    }
                    $log->stop();
                    $rec['delta_at'] = time();
                    $after = $db->checksums($tables);
                    $changed = [];
                    foreach ((array) $rec['sums'] as $t => $sum) {
                        if ($sum !== null && $after[$t] !== null && $after[$t] !== $sum) {
                            $changed[] = $t;
                        }
                    }
                    [$own, $foreign] = $log->split($changed);
                    $rec['foreign_tables'] = $foreign;
                    $delta = $db->delta($dbDir, (string) $dump['sha256'], $own, $area->sub('installs') . '/' . $opId . '-delta');
                    $delta['skipped'] = array_values(array_unique(array_merge($delta['skipped'], $foreign)));
                    $rec['delta'] = $delta;
                    self::saveRecord($area, $opId, $rec);
                };
                register_shutdown_function(static function () use ($capture): void {
                    try {
                        $capture();
                    } catch (\Throwable $e) {
                        // no delta: the undo compares wp_options with the copy instead (ComponentDelete::undoInstall)
                    }
                });
                // the plugin's activation code may throw after its files landed and maybe after active_plugins was saved:
                // a done receipt with activation_error, never a refusal ("nothing changed"), so the App checks the site and
                // undoes the install when it broke (review 2026-12-10); its output buffer is closed so the answer stays JSON
                $level = ob_get_level();
                try {
                    $r = activate_plugin($ref, '', false, false);
                } catch (\Throwable $e) {
                    while (ob_get_level() > $level) {
                        ob_end_clean();
                    }
                    $r = new \WP_Error('activation_threw', 'the activation code of the plugin threw ' . get_class($e));
                }
                try {
                    $capture();
                } catch (\Throwable $e) {
                    $rec['delta'] = null;
                    self::saveRecord($area, $opId, $rec);
                }
                if (is_wp_error($r)) {
                    $activated = is_plugin_active($ref);
                    $error = substr((string) preg_replace('/[^\x20-\x7e]/', '?', wp_strip_all_tags($r->get_error_message())), 0, 300);
                } else {
                    $activated = is_plugin_active($ref);
                    if (!$activated) {
                        $error = 'not active after activation';
                    }
                }
            }
        }
        return [
            'activated' => $activated,
            'activation_error' => $error,
            'component' => $component,
            'db_copy' => $dbCopy,
            'files' => ['count' => count($files), 'sha256' => $p['files']['sha256']],
            'slug' => $slug,
            'version' => $rec['version'],
        ];
    }

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function restore(array $p, PrivateArea $area, CommandContext $ctx): array
    {
        $id = (string) $p['delete_op_id'];
        $dir = $area->sub('removed') . '/' . $id;
        $m = preg_match('/\A[0-9a-f-]{36}\z/', $id) === 1 ? Fs::readRecord($dir . '/meta.php') : null;
        // copy_sha256: the copy hash of the signed delete receipt, or (0.8.3) the reference B recorded before it sent the
        // delete, for a delete whose answer was lost (Components::copyRef); the copy itself is checked below either way
        if ($m === null || ($m['component'] ?? '') !== $p['component'] || ($m['op_id'] ?? '') !== $id
            || !(hash_equals((string) $p['copy_sha256'], ComponentDelete::copySha($m))
                || hash_equals((string) $p['copy_sha256'], Components::copyRef((string) $m['component'], $id, (string) $m['version'])))) {
            throw new Refuse('E_DRIFT', 'copy_missing', true);
        }
        if (!empty($m['restored_at'])) {
            throw new Refuse('E_DRIFT', 'copy_used', true);
        }
        if ((int) $m['until'] < time()) {
            throw new Refuse('E_DRIFT', 'copy_expired', true);
        }
        $c = Component::fromId((string) $m['component']);
        $files = Snapshot::restore($dir . '/files', (string) $m['files_sha256'], $c->dir, $area->quarantineDir($ctx->cmd->opId), 'r');
        $db = self::restoreDb(new CoreDb(), $dir, $m);
        $c->forgetCaches();
        if ($c->type === 'plugin' && !empty($m['active_before'])) {
            $c->keepActive();
        }
        $m['restored_at'] = time();
        $m['restore_op_id'] = $ctx->cmd->opId;
        Fs::writeRecord($dir . '/meta.php', $m);
        return [
            'active_after' => $c->active(),
            'component' => $c->id,
            'db_mode' => $db['mode'],
            'files' => $files['files'],
            'rows_kept' => $db['rows']['kept'],
            'rows_readded' => $db['rows']['restored'],
            'rows_reverted' => $db['rows']['removed'],
            'tables_created' => $db['created'],
            'tables_readded' => $db['readded'],
            'tables_unverified' => $db['unverified'],
            'version' => $c->version(),
        ];
    }

    /**
     * The database part of "Przywróć" from the copy record $m of a delete (removed/<op_id>/meta.php in $dir):
     * - tables the uninstall dropped come back whole from the copy;
     * - the row delta (0.8.3): exactly the rows the uninstall added, changed or deleted, unless changed again since; in
     *   shared tables (posts, users, shop, queue) only the rows it deleted come back;
     * - tables measured but without a delta (a copy of connector 0.8.2, a request killed during the delta, or the tables
     *   after the last one its delta finished, review 2026-12-11): the rows of the copy missing now (INSERT IGNORE), never
     *   into a table without a key nor into a shared table, which are named instead: rows other people deleted since the
     *   copy (a post, a user, a capability) must not come back.
     * @param array<string,mixed> $m
     * @return array{created:string[],readded:string[],unverified:string[],mode:string,rows:array{removed:int,restored:int,kept:int}}
     */
    public static function restoreDb(CoreDb $cdb, string $dir, array $m): array
    {
        $measured = !empty($m['deleted_at']) || !empty($m['measured_at']);
        ['changed' => $changed, 'dropped' => $dropped, 'unverified' => $unverified, 'mode' => $mode]
            = self::restorePlan($m, $measured ? null : $cdb->checksums(array_keys((array) $m['sums'])));
        $db = $cdb->readd($dir . '/db', (string) $m['db_sha256'], $dropped, []);
        $rows = ['removed' => 0, 'restored' => 0, 'kept' => 0];
        $readded = $db['readded'];
        $delta = is_array($m['delta'] ?? null) ? $m['delta'] : null;
        $rest = self::undelta($changed, $delta);
        if ($delta !== null) {
            $r = $cdb->applyDelta($dir . '/delta', (string) $delta['sha256'], (string) ($delta['index'] ?? 'delta.json'));
            $rows = ['removed' => $r['removed'], 'restored' => $r['restored'], 'kept' => $r['kept']];
            $readded = array_merge($readded, $r['tables']);
            $unverified = array_merge($unverified, $r['missing'], (array) $delta['skipped'], (array) ($r['partial'] ?? []));
            $mode = 'rows';
        }
        if ($rest !== []) {
            $r = $cdb->readd($dir . '/db', (string) $m['db_sha256'], [], $rest);
            $rows['restored'] += $r['rows'];
            $readded = array_merge($readded, $r['readded']);
            $unverified = array_merge($unverified, $r['skipped'], $r['shared']);
            if ($r['readded'] !== []) {
                $mode = 'readd';
            }
        }
        return ['created' => $db['created'], 'readded' => array_values(array_unique($readded)),
            'unverified' => array_values(array_unique($unverified)), 'mode' => $mode, 'rows' => $rows];
    }

    /**
     * The tables of $changed (a measured delete's changed_tables) its row delta does not cover: all of them without a delta;
     * with a delta the request did not finish (CoreDb::delta checkpoint, "done"), the ones after the last table it finished;
     * a complete delta (also of connector 0.8.3, without "done") covers every one.
     * @param string[] $changed @param array<string,mixed>|null $delta @return string[]
     */
    public static function undelta(array $changed, ?array $delta): array
    {
        $changed = array_values(array_map('strval', $changed));
        if ($delta === null) {
            return $changed;
        }
        if (!is_array($delta['done'] ?? null)) {
            return [];
        }
        return array_values(array_diff($changed, array_map('strval', $delta['done'])));
    }

    /**
     * Review 2026-12-10 (components #7): a delete or an install a person or a batch asked for waits while a backup or a full
     * restore job of this site runs (as FileQuarantine): between two of its ticks an uninstaller would mix the backup set,
     * and a copy taken during a restore is half old. Scans only read. Never for "Przywróć" or the undo of an install: they
     * repair a site whose check failed and must not wait hours behind a backup.
     */
    public static function refuseWhileJobRuns(): void
    {
        if (!JobDb::available()) {
            return;
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        $pa = PrivateArea::current();
        if ($pa !== null) {
            DeadTicks::release($db, $pa, time()); // a job whose last tick died and nobody drives does not block the site
        }
        $running = JobStore::running($db);
        if ($running !== null && $running['kind'] !== 'scan') {
            throw new Refuse('E_BUSY', 'a backup or restore runs');
        }
    }

    /**
     * Which tables "Przywróć" may touch, from the copy record of a delete ($m, removed/<op_id>/meta.php):
     * - measured (deleted_at or, review 2026-12-10, measured_at stored before the slow delta): the tables the uninstall itself
     *   changed and dropped, right after it; tables only other writers changed meanwhile (foreign_tables) are named;
     * - not measured (the request ended before even that): $now, the checksums of today, only finds the tables of the copy
     *   that are gone (they come back whole); every other table that differs is named, nothing is re-added into it —
     *   comparing with today would bring back rows other people deleted since (a removed admin, a deleted post).
     * @param array<string,mixed> $m @param array<string,?string>|null $now
     * @return array{changed:string[],dropped:string[],unverified:string[],mode:string}
     */
    public static function restorePlan(array $m, ?array $now): array
    {
        $unverified = array_values(array_map('strval', (array) ($m['foreign_tables'] ?? [])));
        if (!empty($m['deleted_at']) || !empty($m['measured_at']) || $now === null) {
            return ['changed' => array_values((array) $m['changed_tables']), 'dropped' => array_values((array) $m['dropped_tables']),
                'unverified' => $unverified, 'mode' => 'none'];
        }
        $dropped = [];
        foreach ((array) $m['sums'] as $t => $sum) {
            $cur = $now[$t] ?? null;
            if ($sum !== null && $cur === null) {
                $dropped[] = (string) $t;
            } elseif ($cur !== $sum) {
                $unverified[] = (string) $t;
            }
        }
        return ['changed' => [], 'dropped' => $dropped, 'unverified' => $unverified, 'mode' => 'unknown'];
    }

    /**
     * Every file of the ZIP with its SHA-256, relative to <slug>/; refuses (E_HASH layout) anything outside <slug>/, "..",
     * a backslash, a link or a name twice. @return array<string,string>
     */
    public static function zipFiles(string $zip, string $slug): array
    {
        if (!class_exists('ZipArchive')) {
            throw new Refuse('E_ENV', 'ZipArchive missing');
        }
        $z = new \ZipArchive();
        if ($z->open($zip) !== true) {
            throw new Refuse('E_HASH', 'layout', true);
        }
        $prefix = $slug . '/';
        $out = [];
        try {
            for ($i = 0; $i < $z->numFiles; $i++) {
                $name = (string) $z->getNameIndex($i);
                if (strncmp($name, $prefix, strlen($prefix)) !== 0) {
                    throw new Refuse('E_HASH', 'layout', true);
                }
                if (substr($name, -1) === '/') {
                    continue;
                }
                $rel = substr($name, strlen($prefix));
                $opsys = 0;
                $attr = 0;
                $z->getExternalAttributesIndex($i, $opsys, $attr);
                $isLink = $opsys === \ZipArchive::OPSYS_UNIX && (($attr >> 16) & 0170000) === 0120000;
                if ($isLink || !Components::isRelPath($rel) || isset($out[$rel]) || count($out) >= Components::MAX_FILES) {
                    throw new Refuse('E_HASH', 'layout', true);
                }
                $s = $z->getStream($name);
                if ($s === false) {
                    throw new Refuse('E_HASH', 'layout', true);
                }
                $ctx = hash_init('sha256');
                hash_update_stream($ctx, $s);
                fclose($s);
                $out[$rel] = hash_final($ctx);
            }
        } finally {
            $z->close();
        }
        if ($out === []) {
            throw new Refuse('E_HASH', 'layout', true);
        }
        return $out;
    }

    private function install(string $zip, string $root): void
    {
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        if (!WP_Filesystem()) {
            throw new Refuse('E_ENV', 'filesystem');
        }
        $pin = static function ($reply, $package) use ($zip) {
            return $package === $zip ? $zip : $reply;
        };
        add_filter('upgrader_pre_download', $pin, PHP_INT_MAX, 2);
        $skin = new \Automatic_Upgrader_Skin();
        $up = new \Plugin_Upgrader($skin);
        $up->init();
        $up->install_strings();
        $res = $up->run([
            'package' => $zip, 'destination' => $root, 'clear_destination' => false, 'abort_if_destination_exists' => true,
            'clear_working' => true, 'is_multi' => false, 'hook_extra' => ['type' => 'plugin', 'action' => 'install'],
        ]);
        remove_filter('upgrader_pre_download', $pin, PHP_INT_MAX);
        if (is_wp_error($res) || $res === false || $res === null) {
            throw new Refuse('E_ENV', 'upgrader failed');
        }
    }
}
