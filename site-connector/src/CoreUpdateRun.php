<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\CoreUpdate as CoreRules;
use Platform\X5f273c5d8f\Protocol\Crypto;
use Platform\X5f273c5d8f\Protocol\Grant;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `core.update` (R2, SLICE-2B §1): WordPress itself, from the official build of downloads.wordpress.org the Validator
 * checked against api.wordpress.org/core/checksums.
 *  1. preconditions: installed version and locale as in the body, the verified core snapshot of the same plan (when
 *     the body names one), writable core directories;
 *  2. download (hosts of this build profile only), size and SHA-256 before unzip (E_HASH);
 *  3. unpack the files outside wp-content/ into a working directory next to WordPress and check every one against the
 *     signed manifest (files.count, files.sha256) and version.php against to_version / db_version (E_HASH otherwise:
 *     nothing on the site changed);
 *  4. swap: wp-includes/, wp-admin/ and the root files are renamed in (each rename journaled and undone on failure);
 *     wp-content/ and wp-config.php are never touched;
 *  5. database upgrade the way WordPress does it (a request to wp-admin/upgrade.php?step=upgrade_db running the new
 *     code), in this request only when that request did not reach the new db_version;
 *  6. OPcache, object cache and page cache cleared; integrity of the installed files against the manifest recorded.
 * The rollback (update.rollback with the grant) restores the core files from the snapshot and, when db_version changed,
 * the core tables from the local copy. There is no local guard for core (the panel's external check decides).
 */
final class CoreUpdateRun implements Executor
{
    public function parse(string $body): ?array
    {
        try {
            return CoreRules::parse($body, Config::packageOrigins());
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        if (PrivateArea::current() === null || !class_exists('ZipArchive')) {
            return false;
        }
        require_once ABSPATH . 'wp-admin/includes/file.php';
        return get_filesystem_method([], ABSPATH, true) === 'direct';
    }

    public function run(array $p, CommandContext $ctx)
    {
        $area = PrivateArea::current();
        if ($area === null) {
            throw new Refuse('E_ENV', 'no private state area');
        }
        $root = CoreFiles::root();
        $c = Component::fromId($p['component']);

        $grant = null;
        if ($p['auto_rollback']) {
            try {
                $grantBytes = Bytes::fromB64u($p['grant']['msg']);
                $grantSig = Bytes::fromB64u($p['grant']['sig']);
                $grant = Grant::decode($grantBytes);
            } catch (ProtocolException $e) {
                throw new Refuse('E_SCHEMA', 'grant');
            }
            $t = $ctx->trust;
            if ($grant->generationB !== $t->certB->generation || !Crypto::verify($grantSig, $grantBytes, $t->certB->pub)
                || $grant->siteId !== $t->siteId || $grant->orgId !== $t->orgId || $grant->updateOpId !== $ctx->cmd->opId
                || $grant->notAfter < $ctx->now || $grant->notAfter > $ctx->cmd->iat + Grant::TTL + 60) {
                throw new Refuse('E_SCHEMA', 'grant does not belong to this update');
            }
        }

        // Row 20: preconditions.
        if (is_multisite()) {
            throw new Refuse('E_ENV', 'core updates of a multisite network are not supported');
        }
        $before = CoreFiles::versionOf($root . '/' . WPINC . '/version.php');
        if ($before === null || $before['version'] !== $p['from_version']) {
            throw new Refuse('E_DRIFT', 'installed WordPress version differs from from_version');
        }
        if ((string) get_locale() !== $p['locale']) {
            throw new Refuse('E_DRIFT', 'site locale differs from the package locale');
        }
        $snap = null;
        $marks = [];
        if (isset($p['snapshot_op_id'])) {
            $snap = $area->snapshotByOp($p['snapshot_op_id']);
            if ($snap === null || ($snap['component'] ?? '') !== $c->id || ($snap['version'] ?? null) !== $p['from_version']
                || !hash_equals((string) ($snap['snapshot_sha256'] ?? ''), $p['snapshot_sha256'])
                || Snapshot::load($area->snapshotDir((string) $snap['snapshot_id']), $p['snapshot_sha256']) === null) {
                throw new Refuse('E_DRIFT', 'snapshot missing or changed');
            }
            $marks = (array) ($snap['db_marks'] ?? []);
        }
        foreach (array_merge([$root], array_map(static fn ($d) => $root . '/' . $d, CoreFiles::DIRS)) as $d) {
            if (!is_dir($d) || is_link($d) || !is_writable($d)) {
                throw new Refuse('E_ENV', 'WordPress directories are not writable');
            }
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(900);
        }

        $zip = $area->sub('tmp') . '/' . $ctx->cmd->opId . '.zip';
        $work = null;
        try {
            Update::download($p['package_url'], $zip, (int) $p['size']);
            if (filesize($zip) !== (int) $p['size'] || !hash_equals($p['package_sha256'], (string) hash_file('sha256', $zip))) {
                throw new Refuse('E_HASH', 'package hash or size differs');
            }
            $work = CoreFiles::workDir($area, $ctx->cmd->opId);
            $paths = self::unpack($zip, $work . '/new');
            @unlink($zip);
            // Every unpacked file against the signed manifest, before anything on the site changes.
            $staged = CoreFiles::hashes($work . '/new', $paths);
            if ($staged === null || count($staged) !== $p['files']['count']
                || !hash_equals($p['files']['sha256'], hash('sha256', CoreRules::manifest($staged)))) {
                throw new Refuse('E_HASH', 'unpacked files differ from the signed checksums');
            }
            $new = CoreFiles::versionOf($work . '/new/' . WPINC . '/version.php');
            if ($new === null || $new['version'] !== $p['to_version'] || $new['db_version'] !== $p['db_version']) {
                throw new Refuse('E_HASH', 'version.php of the package differs from the body');
            }
            if ($snap === null) {
                $marks = DbMarks::take();
            }
            $db = new CoreDb();
            $dbBefore = $db->dbVersion();
            $roots = array_values(array_filter($paths, static fn ($x) => strpos($x, '/') === false));
            $added = array_values(array_filter($roots, static fn ($f) => !file_exists($root . '/' . $f)));

            // The rollback is possible from here on, even if this request dies during the swap.
            $notAfter = $grant !== null ? $grant->notAfter : $ctx->cmd->iat + Grant::TTL;
            $record = [
                'op_id' => $ctx->cmd->opId, 'op_kind' => CoreRules::KIND, 'plan_id' => $p['plan_id'], 'component' => $c->id, 'type' => 'core',
                'dir_name' => '', 'from_version' => $p['from_version'], 'to_version' => $p['to_version'], 'locale' => $p['locale'],
                'package_sha256' => $p['package_sha256'], 'snapshot_id' => $snap !== null ? $snap['snapshot_id'] : null,
                'snapshot_op_id' => $p['snapshot_op_id'] ?? null, 'snapshot_sha256' => $p['snapshot_sha256'] ?? null,
                'approval_digest' => bin2hex($ctx->cmd->approvalDigest), 'generation_b' => $ctx->cmd->generationB,
                'iat' => $ctx->cmd->iat, 'not_after' => $notAfter, 'auto_rollback' => $p['auto_rollback'],
                'grant' => $p['auto_rollback'] ? $p['grant']['msg'] : null, 'grant_sig' => $p['auto_rollback'] ? $p['grant']['sig'] : null,
                'active_before' => true, 'started_at' => $ctx->now, 'guard' => 'off', 'root_added' => $added,
                'db_version_before' => $dbBefore, 'db_version_expected' => $p['db_version'],
            ];
            if (!$area->saveUpdate($ctx->cmd->opId, $record) || !$area->setProbe($p['probe_key'], $ctx->cmd->iat + Grant::TTL)) {
                throw new Refuse('E_ENV', 'cannot store the update record');
            }

            self::swap($root, $work, $roots);
            if (!empty($p['reinstall'])) {
                // Slice 4 (D30 "Przywróć oryginał"): a reinstall overwrites only the package's files; files of the old
                // wp-admin / wp-includes that the package does not have go back to their place (never deleted here).
                $record['kept_extra'] = self::keepExtras($root, $work);
            }
            CoreFiles::opcacheInvalidate($root);
            $record['swapped_at'] = time();
            $area->saveUpdate($ctx->cmd->opId, $record);

            $upgrade = self::upgradeDatabase($db, $p['db_version'], $p['to_version'], $dbBefore);
            $installed = CoreFiles::hashes($root, $paths);
            $integrityOk = $installed !== null && hash_equals($p['files']['sha256'], hash('sha256', CoreRules::manifest($installed)));
        } finally {
            @unlink($zip);
            if ($work !== null) {
                Fs::rmTree($work);
            }
        }
        $c->forgetCaches();
        $purged = CachePurge::all();
        $to = $c->version();
        $dbAfter = $db->dbVersion();
        $record['to_version_installed'] = $to;
        $record['applied_at'] = time();
        $record['db_version_after'] = $dbAfter;
        $area->saveUpdate($ctx->cmd->opId, $record);
        return [
            'from_version' => $p['from_version'],
            'to_version' => $to,
            'locale' => $p['locale'],
            'package_sha256' => $p['package_sha256'],
            'db_version_before' => $dbBefore,
            'db_version_after' => $dbAfter,
            'db_version_expected' => $p['db_version'],
            'db_upgrade' => $upgrade,
            'integrity' => ['files' => count($paths), 'ok' => $integrityOk, 'manifest_sha256' => $p['files']['sha256']],
            'root_added' => $added,
            'db_changes' => DbMarks::diff($marks),
            'cache_purged' => $purged,
            'guard' => 'unavailable:core',
        ];
    }

    /**
     * Unpacks the files of "wordpress/" outside wp-content/ into $dir. Every name is checked first (only the one top
     * directory, no "..", no absolute paths). @return string[] relative paths of the files, sorted
     */
    public static function unpack(string $zip, string $dir): array
    {
        $z = new \ZipArchive();
        if ($z->open($zip) !== true) {
            throw new Refuse('E_HASH', 'not a ZIP');
        }
        $names = [];
        $paths = [];
        try {
            for ($i = 0; $i < $z->numFiles; $i++) {
                $n = (string) $z->getNameIndex($i);
                if (strncmp($n, 'wordpress/', 10) !== 0 || strpos($n, '\\') !== false || strpos($n, '..') !== false) {
                    throw new Refuse('E_HASH', 'package does not contain only the wordpress/ directory');
                }
                $rel = substr($n, 10);
                if ($rel === '' || substr($rel, -1) === '/') {
                    continue; // directory entries: created with their files
                }
                if (strncmp($rel, CoreRules::CONTENT_DIR . '/', strlen(CoreRules::CONTENT_DIR) + 1) === 0) {
                    continue; // wp-content/ is never touched
                }
                if (!CoreRules::isCorePath($rel)) {
                    throw new Refuse('E_HASH', 'unexpected file in the package');
                }
                $names[] = $n;
                $paths[] = $rel;
            }
            if ($names === [] || count($names) > CoreRules::MAX_FILES || !Fs::mkdir($dir, 0755)) {
                throw new Refuse('E_HASH', 'empty or oversized package');
            }
            $tmp = dirname($dir) . '/unzip';
            if (!$z->extractTo($tmp, $names)) {
                throw new Refuse('E_ENV', 'unzip failed');
            }
        } finally {
            $z->close();
        }
        if (!@rename($tmp . '/wordpress', $dir . '.tmp') || !Fs::rmTree($dir) || !@rename($dir . '.tmp', $dir)) {
            throw new Refuse('E_ENV', 'cannot place the unpacked files');
        }
        Fs::rmTree($tmp);
        sort($paths, SORT_STRING);
        return $paths;
    }

    /**
     * wp-includes/, wp-admin/ and the root files of $work/new into $root; the replaced ones to $work/old. Every rename
     * is journaled; a failure undoes them in reverse order (the site is as before) and refuses with E_ENV.
     * @param string[] $roots root files of the package
     */
    /** Move files of work/old/{wp-admin,wp-includes} that are missing in the new tree back into place. @return int moved back */
    private static function keepExtras(string $root, string $work): int
    {
        $n = 0;
        foreach (['wp-admin', 'wp-includes'] as $top) {
            $base = $work . '/old/' . $top;
            if (!is_dir($base)) {
                continue;
            }
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($base, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
            foreach ($it as $f) {
                /** @var \SplFileInfo $f */
                if ($f->isDir() && !$f->isLink()) {
                    continue;
                }
                $rel = $top . '/' . substr($f->getPathname(), strlen($base) + 1);
                $dest = $root . '/' . $rel;
                if (file_exists($dest) || is_link($dest)) {
                    continue;
                }
                if (!is_dir(dirname($dest))) {
                    @mkdir(dirname($dest), 0755, true);
                }
                if (@rename($f->getPathname(), $dest)) {
                    $n++;
                }
            }
        }
        return $n;
    }

    private static function swap(string $root, string $work, array $roots): void
    {
        if (!Fs::mkdir($work . '/old', 0755)) {
            throw new Refuse('E_ENV', 'cannot prepare the swap');
        }
        $journal = [];
        try {
            foreach (array_merge(['wp-includes', 'wp-admin'], $roots) as $top) {
                if (file_exists($root . '/' . $top)) {
                    CoreSnapshot::move($root . '/' . $top, $work . '/old/' . $top, $journal);
                }
                CoreSnapshot::move($work . '/new/' . $top, $root . '/' . $top, $journal);
            }
        } catch (Refuse $e) {
            CoreSnapshot::undo($journal);
            CoreFiles::opcacheInvalidate($root);
            throw $e;
        }
    }

    /**
     * Database upgrade with the new code (SLICE-2B §1): first as WordPress does it after its own core update, a request
     * to wp-admin/upgrade.php?step=upgrade_db; when db_version is still not the package's, wp_upgrade() in this request
     * with the new version's globals. @return string loopback | in_process | not_needed | failed
     */
    private static function upgradeDatabase(CoreDb $db, int $expected, string $version, ?int $before): string
    {
        if ($before === $expected) {
            return 'not_needed';
        }
        $url = admin_url('upgrade.php?step=upgrade_db');
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [CURLOPT_POST => true, CURLOPT_POSTFIELDS => '', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 60,
                CURLOPT_CONNECTTIMEOUT => 5, CURLOPT_FOLLOWLOCATION => false, CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
                CURLOPT_HTTPHEADER => ['Cache-Control: no-cache']]);
            curl_exec($ch);
            curl_close($ch);
        } else {
            wp_remote_post($url, ['timeout' => 60, 'sslverify' => false]);
        }
        if ($db->dbVersion() === $expected) {
            return 'loopback';
        }
        $GLOBALS['wp_db_version'] = $expected;
        $GLOBALS['wp_version'] = $version;
        wp_cache_delete('alloptions', 'options');
        wp_cache_delete('db_version', 'options');
        require_once ABSPATH . 'wp-admin/includes/upgrade.php';
        if (function_exists('wp_upgrade')) {
            wp_upgrade();
        }
        wp_cache_flush();
        return $db->dbVersion() === $expected ? 'in_process' : 'failed';
    }
}
