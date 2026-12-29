<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Crypto;
use Platform\X5f273c5d8f\Protocol\Grant;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * `plugin.update` / `theme.update` (R2, SLICE-2 §2, SECURITY_ARCHITECTURE §9.1–9.2):
 * preconditions (installed version, verified snapshot of the same plan), download only from the hosts of
 * this build profile, SHA-256 before unzip, install through the WordPress upgrader from the local file
 * (never from the site's update transient), active state kept, rollback grant and probe key stored,
 * the local guard armed when auto_rollback asks for it.
 * Slice 4: `reinstall: true` installs the same version again over the existing directory (no clear_destination), so only
 * the package's files are overwritten and extra files stay.
 * D55 (0.9.0): source "site" installs the version the site itself offers, downloaded by the vendor's own code after
 * SiteUpdater prepared WordPress as wp-admin does; no URL and no hash come from the panel, the hash goes back to it.
 */
final class Update implements Executor
{
    private string $opKind;

    public function __construct(string $opKind)
    {
        $this->opKind = $opKind;
    }

    public function parse(string $body): ?array
    {
        try {
            return Bodies::parseUpdate($this->opKind, $body, Config::packageOrigins());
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
        $c = Component::fromId($p['component']);

        // Grant of the plan (only with auto_rollback): B's signature, this site, this update, two hours at most.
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
        if (!$c->installed()) {
            throw new Refuse('E_DRIFT', 'component not installed');
        }
        $from = $c->version();
        if ($from !== $p['from_version']) {
            throw new Refuse('E_DRIFT', 'installed version differs from from_version');
        }
        // Slice 2c (D27): an update "without a copy" (auto_rollback false, no snapshot fields) has no snapshot precondition;
        // the database marks for db_changes are then taken here, just before the install.
        $snap = null;
        $marks = [];
        if (isset($p['snapshot_op_id'])) {
            $snap = $area->snapshotByOp($p['snapshot_op_id']);
            if ($snap === null || ($snap['component'] ?? '') !== $c->id || ($snap['version'] ?? null) !== $from
                || !hash_equals((string) ($snap['snapshot_sha256'] ?? ''), $p['snapshot_sha256'])
                || Snapshot::load($area->snapshotDir((string) $snap['snapshot_id']), $p['snapshot_sha256']) === null) {
                throw new Refuse('E_DRIFT', 'snapshot missing or changed');
            }
            $marks = (array) ($snap['db_marks'] ?? []);
        }
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(600);
        }

        // Download (allowed hosts only), size and SHA-256 before unzip.
        $zip = $area->sub('tmp') . '/' . $ctx->cmd->opId . '.zip';
        $fromSite = $p['source'] === Bodies::SOURCE_SITE;
        $host = null;
        $level = ob_get_level();
        if ($fromSite) {
            ob_start();   // whatever the vendor's code prints does not belong in the answer
        }
        try {
            if ($fromSite) {
                $host = $this->downloadFromSite(SiteUpdater::package($c->id, $p['to_version']), $c, $zip);
                $this->checkLayout($zip, $c, false);
                $p['package_sha256'] = (string) hash_file('sha256', $zip);
            } else {
                self::download($p['package_url'], $zip, (int) $p['size']);
                if (filesize($zip) !== (int) $p['size'] || !hash_equals($p['package_sha256'], (string) hash_file('sha256', $zip))) {
                    throw new Refuse('E_HASH', 'package hash or size differs');
                }
                $this->checkLayout($zip, $c);
            }
            if ($snap === null) {
                $marks = DbMarks::take();
            }

            $activeBefore = $c->active();
            // Rollback is possible from here on, even if this request dies during the install.
            $notAfter = $grant !== null ? $grant->notAfter : $ctx->cmd->iat + Grant::TTL;
            $record = [
                'op_id' => $ctx->cmd->opId, 'op_kind' => $this->opKind, 'plan_id' => $p['plan_id'], 'component' => $c->id,
                'type' => $c->type, 'dir_name' => $c->dirName, 'from_version' => $from, 'to_version' => $p['to_version'],
                'package_sha256' => $p['package_sha256'], 'source' => $p['source'], 'snapshot_id' => $snap !== null ? $snap['snapshot_id'] : null,
                'snapshot_op_id' => $p['snapshot_op_id'] ?? null, 'snapshot_sha256' => $p['snapshot_sha256'] ?? null,
                'approval_digest' => bin2hex($ctx->cmd->approvalDigest), 'generation_b' => $ctx->cmd->generationB,
                'iat' => $ctx->cmd->iat, 'not_after' => $notAfter, 'auto_rollback' => $p['auto_rollback'],
                'grant' => $p['auto_rollback'] ? $p['grant']['msg'] : null, 'grant_sig' => $p['auto_rollback'] ? $p['grant']['sig'] : null,
                'active_before' => $activeBefore, 'started_at' => $ctx->now, 'guard' => 'off',
            ];
            if (!$area->saveUpdate($ctx->cmd->opId, $record) || !$area->setProbe($p['probe_key'], $ctx->cmd->iat + Grant::TTL)) {
                throw new Refuse('E_ENV', 'cannot store the update record');
            }

            $guard = 'off';
            if ($grant !== null && $snap !== null) {
                $guard = GuardControl::arm($area, [
                    'op_id' => $ctx->cmd->opId, 'component' => $c->id, 'type' => $c->type, 'comp_dir' => $c->dir,
                    'snap_dir' => $area->snapshotDir((string) $snap['snapshot_id']), 'snapshot_sha256' => $p['snapshot_sha256'],
                    'quarantine' => $area->quarantineDir($ctx->cmd->opId), 'grant' => $p['grant']['msg'], 'grant_sig' => $p['grant']['sig'],
                    'b_pub' => bin2hex($ctx->trust->certB->pub), 'site_id' => $ctx->trust->siteId, 'org_id' => $ctx->trust->orgId,
                    'not_after' => $grant->notAfter, 'gap' => (float) $p['guard']['interval_s'],
                    'visitor_503' => (bool) $p['guard']['visitor_503'], 'grant_table' => WpStore::grantTable(),
                    'home' => rtrim(WpStore::rawOption('home'), '/'), 'site' => rtrim(WpStore::rawOption('siteurl'), '/'),
                ]);
                $record['guard'] = $guard;
                $area->saveUpdate($ctx->cmd->opId, $record);
                GuardControl::rescueAdd($c->id, $grant->notAfter);
            }

            try {
                $messages = $this->install($zip, $c, !empty($p['reinstall']), $fromSite ? $p['to_version'] : null);
            } finally {
                // Even after a failed install the files may have changed: the guard observes either way.
                if ($guard === 'armed') {
                    GuardControl::applied($area, $ctx->cmd->opId);
                }
            }
        } finally {
            @unlink($zip);
            while ($fromSite && ob_get_level() > $level) {
                ob_end_clean();
            }
        }
        $c->forgetCaches();
        if ($activeBefore) {
            $c->keepActive();
        }
        $to = $c->version();
        $record['to_version_installed'] = $to;
        $record['applied_at'] = time();
        $area->saveUpdate($ctx->cmd->opId, $record);
        return [
            'from_version' => $from,
            'to_version' => $to,
            'package_sha256' => $p['package_sha256'],
            'active_before' => $activeBefore,
            'active_after' => $c->active(),
            'upgrader_messages' => $messages,
            'db_changes' => DbMarks::diff($marks),
            'guard' => $guard,
        ] + ($fromSite ? ['source' => Bodies::SOURCE_SITE, 'package_host' => $host] : []);
    }

    /**
     * The package of a paid plugin or theme, downloaded as Plugin_Upgrader / Theme_Upgrader do it in wp-admin: the vendor's
     * filters may exchange the address (upgrader_package_options) or fetch the file themselves (upgrader_pre_download),
     * and find the same upgrader and skin as there. Nothing on the site is changed yet.
     *
     * @param mixed $package
     * @return string|null host the file came from (never the address: it carries the licence)
     */
    private function downloadFromSite($package, Component $c, string $zip): ?string
    {
        [$up, $hook, $dest] = $this->upgrader($c, true);
        if ($up->fs_connect([WP_CONTENT_DIR, $dest]) !== true) {
            throw new Refuse('E_ENV', 'filesystem');
        }
        $last = ['host' => null, 'status' => null];
        $seen = static function ($response, $args, $url) use (&$last) {
            $host = wp_parse_url((string) $url, PHP_URL_HOST);
            $last = ['host' => is_string($host) ? strtolower($host) : null, 'status' => (int) wp_remote_retrieve_response_code($response)];
            return $response;
        };
        add_filter('http_response', $seen, PHP_INT_MAX, 3);
        try {
            $options = apply_filters('upgrader_package_options', [
                'package' => $package, 'destination' => $dest, 'clear_destination' => true, 'abort_if_destination_exists' => false,
                'clear_working' => true, 'is_multi' => false, 'hook_extra' => $hook,
            ]);
            $package = is_array($options) && isset($options['package']) ? $options['package'] : $package;
            if (is_string($package) && stripos($package, 'http://') === 0 && Config::profile() !== 'dev') {
                throw new Refuse('E_ENV', 'vendor_insecure', true);
            }
            $file = $up->download_package($package, false, $hook);
        } catch (Refuse $e) {
            throw $e;
        } catch (\Throwable $e) {
            error_log('site connector: the download of ' . $c->id . ' failed: ' . get_class($e) . ' in ' . basename($e->getFile()) . ':' . $e->getLine());
            throw new Refuse('E_ENV', 'vendor_error', true);
        } finally {
            remove_filter('http_response', $seen, PHP_INT_MAX);
        }
        if (is_wp_error($file) || !is_string($file) || !is_file($file)) {
            $code = is_wp_error($file) ? (string) preg_replace('/[^a-z0-9_.-]/', '', strtolower((string) $file->get_error_code())) : 'no_file';
            if ($code === 'no_package') {
                throw new Refuse('E_ENV', 'vendor_no_package', true);
            }
            throw new Refuse('E_ENV', sprintf('vendor_download %s http=%d host=%s', substr($code, 0, 40), (int) $last['status'], (string) ($last['host'] ?? '-')), true);
        }
        $own = $file !== $package && strpos(wp_normalize_path($file), wp_normalize_path(get_temp_dir())) === 0;
        $size = (int) filesize($file);
        $copied = $size > 0 && $size <= Bodies::MAX_PACKAGE && @copy($file, $zip);
        if ($own) {
            @unlink($file);
        }
        if (!$copied) {
            throw new Refuse($size > Bodies::MAX_PACKAGE ? 'E_HASH' : 'E_DISK', $size > Bodies::MAX_PACKAGE ? 'vendor_too_large ' . $size : 'cannot store the package',
                $size > Bodies::MAX_PACKAGE);
        }
        return $last['host'];
    }

    /** Stream the package to $file through the WordPress HTTP API: no redirects, at most $size + 1 bytes. */
    public static function download(string $url, string $file, int $size): void
    {
        if (Bodies::packageOrigin($url, Config::packageOrigins()) === null) {
            throw new Refuse('E_SCHEMA', 'host not allowed');
        }
        @unlink($file);
        $r = wp_remote_get($url, [
            'timeout' => 300, 'redirection' => 0, 'stream' => true, 'filename' => $file,
            'limit_response_size' => $size + 1, 'sslverify' => true, 'decompress' => false,
            'headers' => ['Accept-Encoding' => 'identity'],
        ]);
        if (is_wp_error($r) || (int) wp_remote_retrieve_response_code($r) !== 200 || !is_file($file)) {
            @unlink($file);
            throw new Refuse('E_ENV', 'download failed');
        }
        clearstatcache(true, $file);
        if (filesize($file) > $size) {
            @unlink($file);
            throw new Refuse('E_HASH', 'package larger than size');
        }
    }

    /**
     * The ZIP must contain exactly the component's directory (and its main file / style.css). A vendor's own ZIP ($strict
     * false) may name its directory otherwise: wp-admin lets the vendor's code rename it, so only the paths are checked
     * here and the directory in sourceOf(), after that code ran.
     */
    private function checkLayout(string $zip, Component $c, bool $strict = true): void
    {
        $names = [];
        if (class_exists('ZipArchive')) {
            $z = new \ZipArchive();
            if ($z->open($zip) !== true) {
                throw new Refuse('E_HASH', 'not a ZIP');
            }
            for ($i = 0; $i < $z->numFiles; $i++) {
                $names[] = (string) $z->getNameIndex($i);
            }
            $z->close();
        } else {
            require_once ABSPATH . 'wp-admin/includes/class-pclzip.php';
            $z = new \PclZip($zip);
            $list = $z->listContent();
            if (!is_array($list)) {
                throw new Refuse('E_HASH', 'not a ZIP');
            }
            foreach ($list as $e) {
                $names[] = (string) $e['filename'];
            }
        }
        $prefix = $c->dirName . '/';
        $main = $c->type === 'plugin' ? $c->ref : $c->dirName . '/style.css';
        $hasMain = false;
        if (!$strict) {
            foreach ($names as $n) {
                if (strpos($n, '\\') !== false || strncmp($n, '/', 1) === 0 || in_array('..', explode('/', $n), true)) {
                    throw new Refuse('E_HASH', 'vendor_bad_zip', true);
                }
            }
            if ($names === []) {
                throw new Refuse('E_HASH', 'vendor_bad_zip', true);
            }
            return;
        }
        foreach ($names as $n) {
            if (strncmp($n, $prefix, strlen($prefix)) !== 0 || strpos($n, '..') !== false || strpos($n, '\\') !== false) {
                throw new Refuse('E_HASH', 'package does not contain only the component directory');
            }
            $hasMain = $hasMain || $n === $main;
        }
        if (!$hasMain) {
            throw new Refuse('E_HASH', 'package lacks the component main file');
        }
    }

    /** @return array{0:\WP_Upgrader,1:array<string,string>,2:string} upgrader, hook_extra, destination */
    private function upgrader(Component $c, bool $likeAdmin): array
    {
        require_once ABSPATH . 'wp-admin/includes/file.php';
        require_once ABSPATH . 'wp-admin/includes/misc.php';
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        require_once ABSPATH . 'wp-admin/includes/theme.php';
        require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
        if (!WP_Filesystem()) {
            throw new Refuse('E_ENV', 'filesystem');
        }
        $skin = $likeAdmin ? new \WP_Ajax_Upgrader_Skin() : new \Automatic_Upgrader_Skin();
        if ($c->type === 'plugin') {
            $up = new \Plugin_Upgrader($skin);
            $hook = ['plugin' => $c->ref, 'type' => 'plugin', 'action' => 'update'];
            $dest = WP_PLUGIN_DIR;
        } else {
            $up = new \Theme_Upgrader($skin);
            $hook = ['theme' => $c->ref, 'type' => 'theme', 'action' => 'update'];
            $dest = get_theme_root($c->ref);
        }
        $up->init();
        $up->upgrade_strings();
        if ($likeAdmin && $c->type === 'plugin') {
            // vendors recognise their own plugin by these fields, which bulk_upgrade() sets in wp-admin
            $skin->plugin = $c->ref;
            $skin->plugin_info = get_plugin_data(WP_PLUGIN_DIR . '/' . $c->ref, false, true);
            $skin->plugin_active = $c->active();
        } elseif ($likeAdmin) {
            $skin->theme = $c->ref;
            $skin->theme_info = wp_get_theme($c->ref);
        }
        return [$up, $hook, $dest];
    }

    /**
     * Unpacked package of a vendor, after the vendor's own filters: it must be this component in the promised version, in
     * a directory with the component's name. Refused here, the installed version stays as it is.
     *
     * @param mixed $source @return mixed
     */
    private static function sourceOf($source, string $remote, Component $c, string $version)
    {
        if (is_wp_error($source) || !is_string($source)) {
            return $source;
        }
        global $wp_filesystem;
        $dir = untrailingslashit($source);
        $main = $dir . '/' . ($c->type === 'plugin' ? basename($c->ref) : 'style.css');
        if (!is_file($main)) {
            return new \WP_Error('vendor_other_content');
        }
        $found = (string) (get_file_data($main, ['Version' => 'Version'])['Version'] ?? '');
        if (!self::sameVersion($found, $version)) {
            return new \WP_Error('vendor_other_content', $found);
        }
        if (basename($dir) !== $c->dirName) {
            $named = trailingslashit($remote) . $c->dirName;
            if (untrailingslashit($remote) === $dir || !$wp_filesystem->move($dir, $named, true)) {
                return new \WP_Error('vendor_other_content');
            }
            $dir = $named;
        }
        return trailingslashit($dir);
    }

    /** "5.1" and "5.1.0" are one version: vendors announce either. */
    private static function sameVersion(string $a, string $b): bool
    {
        $n = static function (string $v): string {
            return (string) preg_replace('/(\.0+)+\z/', '', ltrim(strtolower(trim($v)), 'v'));
        };
        return $a !== '' && ($a === $b || $n($a) === $n($b));
    }

    /**
     * @param string|null $vendorVersion version promised by the site's own offer (source "site"), else null
     * @return string[] upgrader messages
     */
    private function install(string $zip, Component $c, bool $reinstall = false, ?string $vendorVersion = null): array
    {
        [$up, $hook, $dest] = $this->upgrader($c, $vendorVersion !== null);
        $skin = $up->skin;
        // The file is already here and checked: no other plugin may substitute another download, and a vendor's download
        // filter is not run a second time.
        $kept = [];
        foreach (['upgrader_pre_download', 'upgrader_package_options'] as $h) {
            if ($vendorVersion !== null && isset($GLOBALS['wp_filter'][$h])) {
                $kept[$h] = $GLOBALS['wp_filter'][$h];
                unset($GLOBALS['wp_filter'][$h]);
            }
        }
        $pin = static function ($reply, $package) use ($zip) {
            return $package === $zip ? $zip : $reply;
        };
        $check = static function ($source, $remote) use ($c, $vendorVersion) {
            return self::sourceOf($source, (string) $remote, $c, (string) $vendorVersion);
        };
        add_filter('upgrader_pre_download', $pin, PHP_INT_MAX, 2);
        if ($vendorVersion !== null) {
            add_filter('upgrader_source_selection', $check, PHP_INT_MAX, 2);
        }
        try {
            $res = $up->run([
                // Slice 4 reinstall ("Przywróć oryginał", same version): copy over the existing directory, so only the package's
                // files are overwritten and files the package does not have stay (they are the platform's findings to decide on).
                'package' => $zip, 'destination' => $dest, 'clear_destination' => !$reinstall, 'abort_if_destination_exists' => false,
                'clear_working' => true, 'is_multi' => false, 'hook_extra' => $hook,
            ]);
        } finally {
            remove_filter('upgrader_pre_download', $pin, PHP_INT_MAX);
            remove_filter('upgrader_source_selection', $check, PHP_INT_MAX);
            foreach ($kept as $h => $callbacks) {
                $GLOBALS['wp_filter'][$h] = $callbacks;
            }
        }
        $messages = [];
        foreach ((array) $skin->get_upgrade_messages() as $m) {
            $m = trim(wp_strip_all_tags((string) $m));
            if ($m !== '' && count($messages) < 20) {
                $messages[] = function_exists('mb_substr') ? mb_substr($m, 0, 300) : substr($m, 0, 300);
            }
        }
        if (is_wp_error($res) && $res->get_error_code() === 'vendor_other_content') {
            throw new Refuse('E_HASH', trim('vendor_other_content ' . $res->get_error_message()), true);
        }
        if (is_wp_error($res) || $res === false || $res === null) {
            throw new Refuse('E_ENV', $vendorVersion !== null && is_wp_error($res)
                ? 'vendor_install ' . preg_replace('/[^a-z0-9_.-]/', '', strtolower((string) $res->get_error_code())) : 'upgrader failed', $vendorVersion !== null);
        }
        return $messages;
    }
}
