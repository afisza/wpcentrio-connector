<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;

/**
 * `diagnose` (R0): inventory and environment, SLICE-1 §7. Reads only.
 * Never returns secrets, option values other than home/siteurl, file contents,
 * user e-mails or user names (counts only). Update data comes from the site's
 * own update transients; no outbound request is made.
 *
 * With a scan body (SLICE-4 §4.1, SLICE-4-INTERFACES §2.1: scopes db_scan / integrity / malware_scan + rules) it starts a
 * scan job and answers at once with receipt status "accepted"; the job runs in job.tick / WP-Cron ticks (ScanJob).
 * Refusals: E_SCHEMA (body, rules, digest), E_BUSY (another job runs), E_ENV (no private area, no mysqli).
 *
 * Slice 5 (connector 0.6.0): scope db_health starts the database audit job (DbHealthJob, receipt "accepted", E_BUSY when
 * any job runs); scope profile arms / reads the guard's profile mode (ProfileControl, E_RATE); environment gains opcache,
 * object_cache_detail, cron, action_scheduler, database.autoload and connector.quarantine (SLICE-5-INTERFACES §3.8).
 *
 * Slice 6 (connector 0.7.0): scope seo answers at once with the inside SEO facts (SeoInside, ≤ 2 s, reads only).
 *
 * Slice 10 (connector 0.8.0): scope login (alone) answers at once with the panel login state (LoginPolicy::diagnose:
 * switch, https, ≤ 50 enabled accounts without e-mails, 2FA plugin by slug, sessions, lockout, 24 h count).
 *
 * Connector 0.9.0 (D55): plugins[].update and themes[].update gain `source` ("wordpress.org", or "site" = the vendor's own
 * update server) and `package` (false: the vendor gives no download, usually because the licence is not active).
 * Connector 0.8.1: inventory.core gains db_version, db_version_required and auto_update (CoreState).
 */
final class Diagnose implements Executor
{
    public function parse(string $body): ?array
    {
        return DiagnoseParams::parse($body);
    }

    /** @param array{scopes:string[],scan:array<string,mixed>} $params @return array<string,mixed> */
    private function startScan(array $params, CommandContext $ctx): array
    {
        $pa = PrivateArea::current();
        if ($pa === null || !JobDb::available()) {
            throw new Refuse('E_ENV', 'no private area or no mysqli');
        }
        WpStore::ensureSchema();
        $db = new JobDb();
        Jobs::housekeeping($db, $ctx->now);
        if (JobStore::running($db) !== null) {
            throw new Refuse('E_BUSY', 'another job runs');
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        $job = ScanJob::create($db, $pa, $ctx->cmd->opId, $params, $this->inventory(), $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => 'scan', 'job_op_id' => $ctx->cmd->opId, 'scan_id' => (string) $params['scan']['scan_id'], 'state' => 'running',
            'phase' => (string) $job['phase']];
    }

    public function environmentOk(): bool
    {
        return is_file(ABSPATH . 'wp-admin/includes/plugin.php') && function_exists('wp_get_themes');
    }

    /** @param array<string,mixed> $db the body's "db" object @return array<string,mixed> */
    private function startDbHealth(array $db, CommandContext $ctx): array
    {
        $pa = PrivateArea::current();
        if ($pa === null || !JobDb::available()) {
            throw new Refuse('E_ENV', 'no private area or no mysqli');
        }
        WpStore::ensureSchema();
        $jdb = new JobDb();
        Jobs::housekeeping($jdb, $ctx->now);
        if (JobStore::running($jdb) !== null) {
            throw new Refuse('E_BUSY', 'another job runs');
        }
        $cmd = ['m_hash' => bin2hex(Bytes::sha256($ctx->m)), 'body_hash' => bin2hex($ctx->cmd->bodyHash)];
        DbHealthJob::create($jdb, $ctx->cmd->opId, $db, $ctx->now, $cmd);
        Jobs::scheduleCron();
        $ctx->receiptStatus = 'accepted';
        return ['job' => DbHealthJob::KIND, 'job_op_id' => $ctx->cmd->opId, 'audit_id' => (string) $db['audit_id'], 'state' => 'running'];
    }

    public function run(array $params, CommandContext $ctx)
    {
        if ($params['scopes'] === ['login']) {
            WpStore::ensureSchema();
            return LoginPolicy::diagnose();
        }
        if (($params['manage'] ?? null) !== null) {
            return ManageRead::run($params['manage']);   // SLICE-15
        }
        if (($params['seo'] ?? null) !== null) {
            return SeoInside::read($params['seo']['urls']);
        }
        if (($params['scan'] ?? null) !== null) {
            return $this->startScan($params, $ctx);
        }
        if (($params['db'] ?? null) !== null) {
            return $this->startDbHealth($params['db'], $ctx);
        }
        if (($params['profile'] ?? null) !== null) {
            return ProfileControl::run($params['profile'], $ctx->now);
        }
        $out = [
            'scopes' => $params['scopes'],
            'measured_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
        if (in_array('inventory', $params['scopes'], true)) {
            $out['inventory'] = $this->inventory();
        }
        if (in_array('environment', $params['scopes'], true)) {
            $out['environment'] = $this->environment();
        }
        return $out;
    }

    /** @return array<string,mixed> */
    public function inventory(): array
    {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $checked = [];

        $core = get_site_transient('update_core');
        $coreUpdate = null;
        if (is_object($core)) {
            $checked[] = (int) ($core->last_checked ?? 0);
            foreach ((array) ($core->updates ?? []) as $u) {
                if (is_object($u) && ($u->response ?? '') === 'upgrade' && !empty($u->current)) {
                    $coreUpdate = ['version' => self::text((string) $u->current, 32)];
                    break;
                }
            }
        }

        $pu = get_site_transient('update_plugins');
        $pluginUpdates = [];
        if (is_object($pu)) {
            $checked[] = (int) ($pu->last_checked ?? 0);
            foreach ((array) ($pu->response ?? []) as $file => $u) {
                $offer = SiteUpdater::describe($u);
                if ($offer !== null) {
                    $pluginUpdates[(string) $file] = ['version' => self::text($offer['version'], 32)] + $offer;
                }
            }
        }
        $autoUpdate = (array) get_site_option('auto_update_plugins', []);
        $plugins = [];
        foreach (get_plugins() as $file => $data) {
            $file = (string) $file;
            $dir = dirname($file);
            $plugins[] = [
                'file' => self::text($file, 255),
                'slug' => self::text($dir === '.' ? basename($file, '.php') : $dir, 100),
                'name' => self::text((string) ($data['Name'] ?? ''), 200),
                'version' => self::text((string) ($data['Version'] ?? ''), 64),
                'active' => is_plugin_active($file),
                'network_active' => is_multisite() && is_plugin_active_for_network($file),
                'update' => $pluginUpdates[$file] ?? null,
                'requires_php' => !empty($data['RequiresPHP']) ? self::text((string) $data['RequiresPHP'], 16) : null,
                'auto_update' => in_array($file, $autoUpdate, true),
            ];
        }

        $mu = [];
        foreach (get_mu_plugins() as $file => $data) {
            $mu[] = [
                'file' => self::text((string) $file, 255),
                'name' => self::text((string) ($data['Name'] ?? ''), 200),
                'version' => !empty($data['Version']) ? self::text((string) $data['Version'], 64) : null,
            ];
        }

        $tu = get_site_transient('update_themes');
        $themeUpdates = [];
        if (is_object($tu)) {
            $checked[] = (int) ($tu->last_checked ?? 0);
            foreach ((array) ($tu->response ?? []) as $ss => $u) {
                $offer = SiteUpdater::describe($u);
                if ($offer !== null) {
                    $themeUpdates[(string) $ss] = ['version' => self::text($offer['version'], 32)] + $offer;
                }
            }
        }
        $active = get_stylesheet();
        $themes = [];
        foreach (wp_get_themes() as $ss => $theme) {
            $ss = (string) $ss;
            $template = (string) $theme->get_template();
            $themes[] = [
                'stylesheet' => self::text($ss, 100),
                'name' => self::text((string) $theme->get('Name'), 200),
                'version' => self::text((string) $theme->get('Version'), 64),
                'active' => $ss === $active,
                'parent' => $template !== '' && $template !== $ss ? self::text($template, 100) : null,
                'update' => $themeUpdates[$ss] ?? null,
            ];
        }

        $last = $checked === [] ? 0 : max($checked);
        $wpVersion = self::text(self::wpVersion(), 32);
        return [
            // connector 0.8.1: db_version (stored) vs db_version_required (files) and WordPress's own background updates
            'core' => [
                'version' => $wpVersion,
                'locale' => self::text((string) get_locale(), 16),
                'multisite' => is_multisite(),
                'update' => $coreUpdate,
            ] + CoreState::read($wpVersion),
            'plugins' => $plugins,
            'mu_plugins' => $mu,
            'dropins' => array_values(array_map(static function ($f) {
                return self::text((string) $f, 64);
            }, array_keys(get_dropins()))),
            'themes' => $themes,
            // connector 0.11.0 (D85): language packs WordPress offers for itself, the plugins and the themes
            'translations' => is_multisite() ? null : Translations::offered(),
            'updates_checked_at' => $last > 0 ? gmdate('Y-m-d\TH:i:s\Z', $last) : null,
        ];
    }

    /** @return array<string,mixed> */
    private function environment(): array
    {
        global $wpdb;
        $disabled = array_values(array_filter(array_map('trim', explode(',', (string) ini_get('disable_functions'))), static function ($f) {
            return $f !== '' && preg_match('/\A[A-Za-z0-9_]{1,64}\z/', $f) === 1;
        }));

        $dbVersion = (string) $wpdb->get_var('SELECT VERSION()');
        preg_match('/\A(\d+\.\d+\.\d+)/', $dbVersion, $vm);
        $like = $wpdb->esc_like($wpdb->prefix) . '%';
        $size = $wpdb->get_row($wpdb->prepare(
            'SELECT COUNT(*) AS n, COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS bytes FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME LIKE %s',
            $like
        ), ARRAY_A);

        $users = count_users();
        $home = WpStore::rawOption('home');
        $free = null;
        if (function_exists('disk_free_space') && !in_array('disk_free_space', $disabled, true)) {
            $f = @disk_free_space(ABSPATH);
            $free = is_float($f) || is_int($f) ? (int) $f : null;
        }
        $state = WpStore::state();

        return [
            'php' => [
                'version' => PHP_VERSION,
                'sapi' => PHP_SAPI,
                'memory_limit' => self::text((string) ini_get('memory_limit'), 16),
                'max_execution_time' => (int) ini_get('max_execution_time'),
                'extensions' => [
                    'sodium' => extension_loaded('sodium'),
                    'curl' => extension_loaded('curl'),
                    'zip' => extension_loaded('zip'),
                    'intl' => extension_loaded('intl'),
                    'imagick' => extension_loaded('imagick'),
                    'opcache' => extension_loaded('Zend OPcache'),
                ],
                'disabled_functions' => $disabled,
                'opcache' => DiagnoseFive::opcache(),
            ],
            'server' => [
                'software' => self::serverSoftware(),
                'os' => PHP_OS_FAMILY,
                'https' => strpos($home, 'https://') === 0,
            ],
            'database' => [
                'server' => stripos($dbVersion, 'mariadb') !== false ? 'MariaDB' : 'MySQL',
                'version' => $vm[1] ?? null,
                'tables' => is_array($size) ? (int) $size['n'] : null,
                'size_bytes' => is_array($size) ? (int) $size['bytes'] : null,
                'autoload' => DiagnoseFive::autoload(),
            ],
            'wordpress' => [
                'debug' => defined('WP_DEBUG') && WP_DEBUG,
                'debug_display' => defined('WP_DEBUG') && WP_DEBUG && (!defined('WP_DEBUG_DISPLAY') || WP_DEBUG_DISPLAY),
                'cron_disabled' => defined('DISABLE_WP_CRON') && DISABLE_WP_CRON,
                'cron_overdue' => self::cronOverdue(),
                'object_cache' => (bool) wp_using_ext_object_cache(),
                'object_cache_detail' => DiagnoseFive::objectCache(),
                'cron' => DiagnoseFive::cron(time()),
                'action_scheduler' => DiagnoseFive::actionScheduler(time()),
                'page_cache' => self::pageCache(),
                'users' => [
                    'administrators' => (int) ($users['avail_roles']['administrator'] ?? 0),
                    'total' => (int) ($users['total_users'] ?? 0),
                ],
                'home' => self::text($home, 2048),
                'siteurl' => self::text(WpStore::rawOption('siteurl'), 2048),
            ],
            'disk' => ['free_bytes' => $free],
            'connector' => [
                'version' => Config::version(),
                'sodium' => Plugin::cryptoBackend(),
                'state_file' => $state !== null ? (string) ($state['file_mode'] ?? StateFiles::NONE) : StateFiles::NONE,
                // SLICE-2B: what the local copies before updates take on the hosting (count, core copies, bytes)
                'snapshots' => self::snapshots(),
                // SLICE-5-INTERFACES §3.8 / §7a: security quarantine items present (the App marks missing ones expired)
                'quarantine' => DiagnoseFive::quarantine(),
            ],
        ];
    }

    /** @return array{count:int,core:int,bytes:int,quarantine_bytes:int}|null */
    private static function snapshots(): ?array
    {
        $pa = PrivateArea::current();
        return $pa === null ? null : $pa->usage();
    }

    private static function wpVersion(): string
    {
        if (function_exists('wp_get_wp_version')) {
            return (string) wp_get_wp_version();
        }
        // The real version from the file, not the global another plugin may have changed.
        $wp_version = '';
        include ABSPATH . WPINC . '/version.php';
        return (string) $wp_version;
    }

    private static function cronOverdue(): int
    {
        if (!function_exists('_get_cron_array')) {
            return 0;
        }
        $n = 0;
        $limit = time() - 600;
        foreach ((array) _get_cron_array() as $ts => $hooks) {
            if ((int) $ts < $limit) {
                foreach ((array) $hooks as $events) {
                    $n += count((array) $events);
                }
            }
        }
        return $n;
    }

    private static function pageCache(): ?string
    {
        $advanced = defined('WP_CACHE') && WP_CACHE && is_file(WP_CONTENT_DIR . '/advanced-cache.php');
        $known = [
            'litespeed-cache/litespeed-cache.php' => 'litespeed',
            'wp-rocket/wp-rocket.php' => 'wp-rocket',
            'w3-total-cache/w3-total-cache.php' => 'w3-total-cache',
            'wp-super-cache/wp-cache.php' => 'wp-super-cache',
            'wp-fastest-cache/wpFastestCache.php' => 'wp-fastest-cache',
            'sg-cachepress/sg-cachepress.php' => 'sg-optimizer',
            'breeze/breeze.php' => 'breeze',
            'cache-enabler/cache-enabler.php' => 'cache-enabler',
        ];
        foreach ($known as $file => $name) {
            if (is_plugin_active($file)) {
                return $name;
            }
        }
        return $advanced ? 'advanced-cache' : null;
    }

    private static function serverSoftware(): ?string
    {
        $s = isset($_SERVER['SERVER_SOFTWARE']) && is_string($_SERVER['SERVER_SOFTWARE']) ? $_SERVER['SERVER_SOFTWARE'] : '';
        if ($s === '') {
            return null;
        }
        foreach (['LiteSpeed', 'OpenLiteSpeed', 'nginx', 'Apache', 'Microsoft-IIS', 'Caddy'] as $name) {
            if (stripos($s, $name) !== false) {
                return $name;
            }
        }
        if (stripos($s, 'Development Server') !== false) {
            return 'PHP built-in server';
        }
        return self::text((string) strtok($s, '/ '), 40);
    }

    /** Plain text: valid UTF-8, no tags, no control characters, bounded. */
    private static function text(string $s, int $max): string
    {
        $s = wp_check_invalid_utf8($s, true);
        $s = wp_strip_all_tags($s);
        $s = (string) preg_replace('/[\x00-\x1f\x7f]/', '', $s);
        if (strlen($s) > $max) {
            $s = function_exists('mb_strcut') ? mb_strcut($s, 0, $max, 'UTF-8') : substr($s, 0, $max);
            $s = wp_check_invalid_utf8($s, true);
        }
        return $s;
    }
}
