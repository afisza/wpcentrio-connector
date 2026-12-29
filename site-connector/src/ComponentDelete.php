<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Components;
use Platform\X5f273c5d8f\Protocol\Json;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * plugin.delete / theme.delete (R3, A+B, SLICE-11 §2, connector 0.8.2).
 *
 * mode "delete": like WordPress — deactivate, run the plugin's uninstaller (uninstall.php / register_uninstall_hook), remove
 * the files; a theme is removed with delete_theme(). Never the connector, the active theme or its parent, a network-active
 * plugin, multisite. Before anything changes: a copy of the files (Snapshot) and of every site table (CoreDb, ≤ 2 GB) with
 * CHECKSUM TABLE values, recorded in removed/<op_id>/meta.php before the uninstaller runs ("Przywróć", 7 days).
 *
 * Right after the uninstall (0.8.3) the rows it added, changed or deleted are recorded against the copy (CoreDb::delta):
 * "Przywróć" undoes exactly those rows, nothing else on the site.
 *
 * mode "undo_install" (plugin.delete only): the automatic undo of a plugin.install of this site (installs/<op_id>.php):
 * the rows its activation added, changed or deleted (recorded right after activate_plugin(), CoreDb::delta) go back to
 * their state before it, unless changed again since (≤ 2 h); the plugin leaves active_plugins without running its code,
 * its files are removed without its uninstaller; tables made by the activation stay (named in tables_left).
 */
final class ComponentDelete implements Executor
{
    private string $opKind;

    public function __construct(string $opKind)
    {
        $this->opKind = $opKind;
    }

    public function parse(string $body): ?array
    {
        try {
            return Components::parseDelete($this->opKind, $body);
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
        self::refuseScope((string) $p['component']);
        $c = Component::fromId((string) $p['component']);
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(600);
        }
        return $p['mode'] === 'delete' ? $this->delete($p, $c, $area, $ctx) : $this->undoInstall($p, $c, $area, $ctx);
    }

    /** The refusal list (SLICE-11 §2.1), also checked by the Validator. */
    public static function refuseScope(string $component): void
    {
        $parts = Components::parts($component);
        if ($parts === null) {
            throw new Refuse('E_POLICY', 'unsupported_component', true);
        }
        [$type, $dir] = $parts;
        if ($type === 'plugin' && $dir === Config::slug()) {
            throw new Refuse('E_POLICY', 'connector_self', true);
        }
        if ($type === 'theme') {
            if (get_stylesheet() === $dir) {
                throw new Refuse('E_POLICY', 'theme_active', true);
            }
            if (get_template() === $dir) {
                throw new Refuse('E_POLICY', 'theme_parent', true);
            }
            return;
        }
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        if (is_plugin_active_for_network(substr($component, 7))) {
            throw new Refuse('E_POLICY', 'network_active', true);
        }
    }

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function delete(array $p, Component $c, PrivateArea $area, CommandContext $ctx): array
    {
        if (!$c->installed()) {
            throw new Refuse('E_DRIFT', 'not_installed', true);
        }
        $version = $c->version();
        if ($version !== $p['expect_version']) {
            throw new Refuse('E_DRIFT', 'version_differs', true);
        }
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/theme.php';
        // checked before the copy: once the plugin is deactivated, the answer is never a refusal (below)
        if (!WP_Filesystem()) {
            throw new Refuse('E_ENV', 'filesystem');
        }
        ComponentInstall::refuseWhileJobRuns();

        // The copy, before anything changes.
        $db = new CoreDb();
        if ($db->siteBytes() > CoreDb::limit()) {
            throw new Refuse('E_POLICY', 'copy_too_large', true);
        }
        $dir = $area->sub('removed') . '/' . $ctx->cmd->opId;
        Fs::rmTree($dir);
        if (!Fs::mkdir($dir)) {
            throw new Refuse('E_ENV', 'cannot create the copy directory');
        }
        try {
            $files = Snapshot::create($c->dir, $dir . '/files');
            $tables = $db->siteTables();
            // each table's CHECKSUM right after it was copied, and the tables that moved since copied again right before
            // the uninstall: the row delta then holds seconds of other writers' rows at most, not minutes (review 2026-12-10)
            $dump = $db->dump($dir . '/db', $tables, true);
            $fresh = $db->refresh($dir . '/db', $dump['sha256'], (array) $dump['sums']);
            $dump['sha256'] = $fresh['sha256'];
            $sums = $fresh['sums'];
        } catch (\Throwable $e) {
            Fs::rmTree($dir);
            throw $e;
        }
        $active = $c->active();
        $uninstallable = $c->type === 'plugin' && is_uninstallable_plugin($c->ref);
        $now = time();
        $meta = [
            'op_id' => $ctx->cmd->opId, 'plan_id' => $p['plan_id'], 'component' => $c->id, 'type' => $c->type, 'ref' => $c->ref,
            'dir_name' => $c->dirName, 'version' => $version, 'active_before' => $active, 'files_sha256' => $files['sha256'],
            'files' => $files['files'], 'bytes' => $files['bytes'], 'db_sha256' => $dump['sha256'], 'tables' => $tables,
            'sums' => $sums, 'created_at' => $now, 'until' => $now + PrivateArea::COMPONENT_KEEP, 'restored_at' => null,
            'changed_tables' => [], 'dropped_tables' => [], 'foreign_tables' => [], 'measured_at' => null, 'deleted_at' => null, 'delta' => null,
        ];
        $meta['copy_sha256'] = self::copySha($meta);
        if (!Fs::writeRecord($dir . '/meta.php', $meta)) {
            Fs::rmTree($dir);
            throw new Refuse('E_ENV', 'cannot store the copy record');
        }
        PrivateArea::scheduleCron();

        // What the uninstall changed, row by row against the copy (0.8.3): recorded right after it, or at the end of the request
        // when the uninstaller ends it with a fatal error. Review 2026-12-10: only tables this request wrote (WriteLog; the
        // others changed by other writers are named in foreign_tables, never reverted), and the table lists are stored with
        // measured_at before the slow delta, so a request killed during it leaves "Przywróć" the list measured right after
        // the uninstall, not a comparison with a later day. Review 2026-12-11: the delta stores each table it finished
        // (smallest first, CoreDb::delta checkpoint), so such a kill loses only the table in progress and those after it;
        // and it runs once: the end of a request killed by a time limit during it does not start it again.
        $log = WriteLog::start();
        $started = false;
        $finish = static function () use (&$meta, &$started, $dir, $db, $tables, $sums, $dump, $log): void {
            if ($meta['deleted_at'] !== null) {
                return;
            }
            if (empty($meta['measured_at'])) {
                $log->stop();
                $after = $db->checksums($tables);
                $changed = [];
                $dropped = [];
                foreach ($sums as $t => $sum) {
                    if ($after[$t] === null && $sum !== null) {
                        $dropped[] = $t;
                    } elseif ($after[$t] !== $sum) {
                        $changed[] = $t;
                    }
                }
                [$own, $foreign] = $log->split($changed);
                $meta['changed_tables'] = $own;
                $meta['foreign_tables'] = $foreign;
                $meta['dropped_tables'] = $dropped;
                $meta['measured_at'] = time();
                Fs::writeRecord($dir . '/meta.php', $meta);
            }
            if ($started) {
                // the request ended during the delta: the tables it finished stay in the record, the rest are named
                $meta['delta_error'] = $meta['delta_error'] ?? 'interrupted';
            } elseif ($meta['changed_tables'] !== []) {
                $started = true;
                $save = static function (array $part) use (&$meta, $dir): void {
                    $meta['delta'] = $part;
                    Fs::writeRecord($dir . '/meta.php', $meta);
                };
                try {
                    $meta['delta'] = $db->delta($dir . '/db', $dump['sha256'], $meta['changed_tables'], $dir . '/delta', $save);
                } catch (\Throwable $e) {
                    // $meta['delta']: the tables finished before the error, if any
                    $meta['delta_error'] = substr($e->getMessage(), 0, 200);
                }
            }
            $meta['deleted_at'] = time();
            Fs::writeRecord($dir . '/meta.php', $meta);
        };
        register_shutdown_function(static function () use ($finish): void {
            try {
                $finish();
            } catch (\Throwable $e) {
                // the copy record stays: "Przywróć" falls back to the tables measured after the uninstall (or, when even
                // that was not recorded, only recreates tables that are gone and names the rest)
            }
        });

        // As WordPress: deactivation hook, uninstaller, files. From here on the site may change, so the answer is a done
        // receipt with the copy even when this fails (a refusal would tell the panel "nothing changed" and take away
        // "Przywróć"): files_removed false and the error (deactivation_error | uninstall_error | delete_failed).
        // A fatal error in the plugin's code: WordPress's fatal error handler steps aside (as during an activation), so the
        // shutdown function above still records what changed.
        if (!defined('WP_SANDBOX_SCRAPING')) {
            define('WP_SANDBOX_SCRAPING', true);
        }
        $error = null;
        $stage = 'deactivate';
        try {
            if ($c->type === 'plugin') {
                if ($active) {
                    deactivate_plugins([$c->ref], false, false);
                }
                $stage = 'delete';
                $r = delete_plugins([$c->ref]);
            } else {
                $stage = 'delete';
                $r = delete_theme($c->ref);
            }
            if ($r !== true) {
                $error = 'delete_failed';
            }
        } catch (\Throwable $e) {
            $error = $stage === 'deactivate' ? 'deactivation_error' : 'uninstall_error';
        }
        $c->forgetCaches();
        clearstatcache();
        try {
            $finish();
        } catch (\Throwable $e) {
            // the copy record of before the uninstall stays: "Przywróć" falls back to what it can verify
        }
        $removed = !is_dir($c->dir);
        if ($error === null && !$removed) {
            $error = 'delete_failed';
        }
        $log->stop();
        $delta = is_array($meta['delta'] ?? null) ? $meta['delta'] : null;
        $measured = !empty($meta['measured_at']);
        $foreign = array_values((array) ($meta['foreign_tables'] ?? []));
        // tables without a row record (the delta failed or did not finish them): "Przywróć" re-adds missing rows there, but
        // never into a shared table (posts, users, the shop): those are named with the skipped ones (review 2026-12-11)
        $rest = ComponentInstall::undelta((array) $meta['changed_tables'], $delta);
        $restShared = array_values(array_filter($rest, [$db, 'shared']));
        $readd = count($restShared) < count($rest);
        return [
            'changed_tables' => $meta['changed_tables'],
            'component' => $c->id,
            'copy' => [
                'db_sha256' => $dump['sha256'], 'files' => $files['files'], 'files_sha256' => $files['sha256'],
                'sha256' => $meta['copy_sha256'], 'tables' => count($tables), 'until' => gmdate('Y-m-d\TH:i:s\Z', $meta['until']),
            ],
            // 0.8.3: what "Przywróć" will put back (rows per table the uninstall added / changed / deleted, tables it dropped)
            'db_changes' => [
                'mode' => $delta !== null ? ($readd ? 'readd' : 'rows') : (!$measured ? 'unknown' : ($meta['changed_tables'] === [] ? 'none' : 'readd')),
                // tables no row of which goes back: no key, columns changed, changed only by other writers, or shared
                // without a row record
                'skipped' => array_values(array_unique(array_merge($delta !== null ? $delta['skipped'] : [], $foreign, $restShared))),
                'tables' => $delta !== null ? $delta['tables'] : [],
            ],
            'deactivated' => $c->type === 'plugin' && $active && !is_plugin_active($c->ref),
            'dropped_tables' => $meta['dropped_tables'],
            // review 2026-12-10: a delete that started and then failed is still a change (done, with its copy)
            'error' => $error,
            'files_removed' => $removed,
            'uninstalled' => $uninstallable && $stage === 'delete',
            'version' => $version,
        ];
    }

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function undoInstall(array $p, Component $c, PrivateArea $area, CommandContext $ctx): array
    {
        $rec = ComponentInstall::installRecord($area, (string) $p['install_op_id']);
        // the Validator names the main file from the package it checked when the install's answer was lost (review
        // 2026-12-10); this site's own record of that install decides which file of the same plugin directory it is
        $recParts = $rec === null ? null : Components::parts((string) ($rec['component'] ?? ''));
        if ($rec !== null && $recParts !== null && ($rec['component'] ?? '') !== $c->id && $recParts[0] === 'plugin'
            && Components::parts($c->id) === $recParts && $recParts[1] === ($rec['slug'] ?? null)) {
            self::refuseScope((string) $rec['component']);
            $c = Component::fromId((string) $rec['component']);
        }
        if ($rec === null || ($rec['component'] ?? '') !== $c->id) {
            throw new Refuse('E_DRIFT', 'install_unknown', true);
        }
        if ((int) $rec['created_at'] + PrivateArea::COMPONENT_KEEP < time()) {
            throw new Refuse('E_DRIFT', 'install_expired', true);
        }
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $was = in_array($c->ref, Component::activePlugins(), true);
        $restored = [];
        $left = [];
        $rows = ['removed' => 0, 'restored' => 0, 'kept' => 0];
        $mode = 'none';
        $unverified = [];
        $dbDir = $area->sub('installs') . '/' . $p['install_op_id'] . '-db';
        if (is_array($rec['db_copy'] ?? null) && is_dir($dbDir) && (int) $rec['activated_at'] + 7200 >= time()) {
            $db = new CoreDb();
            $before = (array) $rec['sums'];
            foreach ($db->siteTables() as $t) {
                if (!array_key_exists($t, $before)) {
                    $left[] = $t;   // made by the activation: left in place, named in the result
                }
            }
            $delta = is_array($rec['delta'] ?? null) ? $rec['delta'] : null;
            $deltaDir = $area->sub('installs') . '/' . $p['install_op_id'] . '-delta';
            if ($delta === null) {
                // 0.8.3 fallback: the activation ended the request before its changes were recorded. Only wp_options (the
                // plugin's settings) is compared now; other changed tables are named, never swapped back.
                $now = $db->checksums(array_keys($before));
                $changed = [];
                foreach ($now as $t => $sum) {
                    if ($sum !== null && $before[$t] !== null && $sum !== $before[$t]) {
                        $changed[] = $t;
                    }
                }
                $opts = $GLOBALS['wpdb']->prefix . 'options';
                $unverified = array_values(array_diff($changed, [$opts]));
                if (in_array($opts, $changed, true)) {
                    Fs::rmTree($deltaDir);
                    $delta = $db->delta($dbDir, (string) $rec['db_copy']['sha256'], [$opts], $deltaDir);
                    $mode = 'options_now';
                }
            } else {
                $mode = 'rows';
            }
            if ($delta !== null) {
                $r = $db->applyDelta($deltaDir, (string) $delta['sha256']);
                $restored = $r['tables'];
                $rows = ['removed' => $r['removed'], 'restored' => $r['restored'], 'kept' => $r['kept']];
                // shared tables (posts, users, shop, queue): only the rows the activation deleted came back
                $unverified = array_values(array_unique(array_merge($unverified, $r['missing'], (array) $delta['skipped'], (array) ($r['partial'] ?? []))));
            }
        }
        // Out of active_plugins without running the plugin's deactivation code (it may be what broke the site); after the
        // rows above, so the list keeps every change but this plugin.
        $list = Component::activePlugins();
        if (in_array($c->ref, $list, true)) {
            update_option('active_plugins', array_values(array_diff($list, [$c->ref])));
        }
        $removed = false;
        if (is_dir($c->dir) && !is_link($c->dir)) {
            $removed = Fs::rmTree($c->dir);
            Fs::opcacheInvalidate(dirname($c->dir));
        }
        $c->forgetCaches();
        $rec['undone_at'] = time();
        $rec['undo_op_id'] = $ctx->cmd->opId;
        ComponentInstall::saveRecord($area, (string) $p['install_op_id'], $rec);
        return [
            'component' => $c->id, 'db_mode' => $mode, 'deactivated' => $was, 'removed' => $removed, 'rows_kept' => $rows['kept'],
            'rows_removed' => $rows['removed'], 'rows_restored' => $rows['restored'], 'tables_left' => $left, 'tables_restored' => $restored,
            'tables_unverified' => $unverified,
        ];
    }

    /** SHA-256 of what identifies a copy: B keeps it from the signed receipt and puts it into the restore body. @param array<string,mixed> $m */
    public static function copySha(array $m): string
    {
        return hash('sha256', Json::canonical([
            'component' => $m['component'], 'db_sha256' => $m['db_sha256'], 'files_sha256' => $m['files_sha256'],
            'op_id' => $m['op_id'], 'version' => $m['version'],
        ]));
    }
}
