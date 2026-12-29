<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * `diagnose` environment additions of connector 0.6.0 (SLICE-5 §6.3–6.4, SLICE-5-INTERFACES §3.8). Reads only; no
 * outbound request; integers only (canonical JSON has no floats). Readers ignore unknown fields.
 */
final class DiagnoseFive
{
    public const TOP_CRON = 10;
    public const TOP_FAILING = 5;
    public const MAX_QIDS = 2000;

    /** environment.php.opcache @return array<string,mixed> */
    public static function opcache(): array
    {
        if (!extension_loaded('Zend OPcache')) {
            return ['available' => false, 'reason' => 'not_loaded'];
        }
        if (!function_exists('opcache_get_status') || Fs::disabled('opcache_get_status')) {
            return ['available' => false, 'reason' => 'restricted'];
        }
        $restrict = (string) ini_get('opcache.restrict_api');
        if ($restrict !== '' && strpos((string) ($_SERVER['SCRIPT_FILENAME'] ?? ''), $restrict) !== 0) {
            return ['available' => false, 'reason' => 'restricted'];
        }
        $s = @opcache_get_status(false);
        if (!is_array($s)) {
            $on = PHP_SAPI === 'cli' || PHP_SAPI === 'cli-server' ? ini_get('opcache.enable_cli') : ini_get('opcache.enable');
            return ['available' => false, 'reason' => $on ? 'restricted' : 'disabled'];
        }
        $m = (array) ($s['memory_usage'] ?? []);
        $st = (array) ($s['opcache_statistics'] ?? []);
        return [
            'available' => true,
            'enabled' => (bool) ($s['opcache_enabled'] ?? false),
            'memory_used' => (int) ($m['used_memory'] ?? 0),
            'memory_free' => (int) ($m['free_memory'] ?? 0),
            'wasted_pct' => (int) round((float) ($m['current_wasted_percentage'] ?? 0)),
            'cache_full' => (bool) ($s['cache_full'] ?? false),
            'hit_rate' => (int) round((float) ($st['opcache_hit_rate'] ?? 0)),
            'cached_scripts' => (int) ($st['num_cached_scripts'] ?? 0),
            'max_accelerated_files' => (int) ini_get('opcache.max_accelerated_files'),
            'validate_timestamps' => (bool) ini_get('opcache.validate_timestamps'),
        ];
    }

    /** environment.wordpress.object_cache_detail @return array<string,mixed> */
    public static function objectCache(): array
    {
        $dropin = null;
        $file = WP_CONTENT_DIR . '/object-cache.php';
        if (is_file($file) && function_exists('get_file_data')) {
            $d = get_file_data($file, ['name' => 'Plugin Name']);
            $dropin = DbSite::ascii(trim((string) ($d['name'] ?? '')), 100);
            if ($dropin === '') {
                $dropin = 'object-cache.php';
            }
        }
        $round = null;
        if (function_exists('wp_using_ext_object_cache') && wp_using_ext_object_cache()) {
            $k = 'nwp_rt_' . bin2hex(random_bytes(6));
            $v = bin2hex(random_bytes(8));
            $ok = wp_cache_set($k, $v, 'site-connector', 60) && wp_cache_get($k, 'site-connector', true) === $v;
            wp_cache_delete($k, 'site-connector');
            $round = $ok ? 'ok' : 'failed';
        }
        return ['dropin' => $dropin, 'roundtrip' => $round];
    }

    /** environment.wordpress.cron: overdue = scheduled more than 10 minutes ago. @return array<string,mixed> */
    public static function cron(int $now): array
    {
        $hooks = [];
        $overdue = 0;
        $oldest = null;
        foreach (function_exists('_get_cron_array') ? (array) _get_cron_array() : [] as $ts => $list) {
            $ts = (int) $ts;
            if ($ts >= $now - 600) {
                continue;
            }
            foreach ((array) $list as $hook => $events) {
                $n = count((array) $events);
                $overdue += $n;
                $oldest = $oldest === null ? $ts : min($oldest, $ts);
                $h = DbSite::ascii((string) $hook, 120);
                if (!isset($hooks[$h])) {
                    $hooks[$h] = ['hook' => $h, 'late_s' => 0, 'count' => 0];
                }
                $hooks[$h]['late_s'] = max($hooks[$h]['late_s'], $now - $ts);
                $hooks[$h]['count'] += $n;
            }
        }
        $top = array_values($hooks);
        usort($top, static function (array $a, array $b): int {
            return [$b['late_s'], $a['hook']] <=> [$a['late_s'], $b['hook']];
        });
        return [
            'disabled' => defined('DISABLE_WP_CRON') && DISABLE_WP_CRON,
            'alternate' => defined('ALTERNATE_WP_CRON') && ALTERNATE_WP_CRON,
            'overdue' => $overdue,
            'oldest_overdue_s' => $oldest === null ? null : $now - $oldest,
            'top_overdue' => array_slice($top, 0, self::TOP_CRON),
        ];
    }

    /** environment.wordpress.action_scheduler: null without its tables. @return array<string,mixed>|null */
    public static function actionScheduler(int $now): ?array
    {
        if (!JobDb::available()) {
            return null;
        }
        $db = new JobDb();
        $site = new DbSite($db);
        if (!$site->hasActionScheduler()) {
            return null;
        }
        $a = JobDb::ident($site->t('actionscheduler_actions'));
        $as = DbHealthJob::actionScheduler($db, $site);
        $oldest = $db->value("SELECT MIN(scheduled_date_gmt) FROM {$a} WHERE status = 'pending' AND scheduled_date_gmt > '1970-01-02'");
        $oldestTs = is_string($oldest) ? strtotime($oldest . ' UTC') : false;
        $top = [];
        foreach ($db->rows("SELECT hook, COUNT(*) AS n FROM {$a} WHERE status = 'failed' AND last_attempt_gmt > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)"
            . ' GROUP BY hook ORDER BY n DESC, hook LIMIT ' . self::TOP_FAILING) as $r) {
            $top[] = ['hook' => DbSite::ascii((string) $r['hook'], 120), 'count' => (int) $r['n']];
        }
        return [
            'version' => $as['version'],
            'pending_past_due' => $as['pending_past_due'],
            'failed_24h' => $as['failed_24h'],
            'failed_7d' => (int) $db->value("SELECT COUNT(*) FROM {$a} WHERE status = 'failed' AND last_attempt_gmt > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)"),
            'oldest_pending_s' => $oldestTs === false ? null : max(0, $now - (int) $oldestTs),
            'top_failing' => $top,
        ];
    }

    /** environment.database.autoload @return array{count:int,bytes:int} */
    public static function autoload(): array
    {
        global $wpdb;
        $in = implode(',', array_map(static function (string $v) use ($wpdb): string {
            return "'" . esc_sql($v) . "'";
        }, DbSite::autoloadValues()));
        $r = $wpdb->get_row("SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(option_value)), 0) AS b FROM {$wpdb->options} WHERE autoload IN ({$in})", ARRAY_A);
        return ['count' => (int) ($r['n'] ?? 0), 'bytes' => (int) ($r['b'] ?? 0)];
    }

    /** environment.connector.quarantine: security quarantine items present (SLICE-5-INTERFACES §7a). @return array<string,mixed> */
    public static function quarantine(): array
    {
        $pa = PrivateArea::current();
        $root = $pa === null ? '' : $pa->dir() . '/' . SecQuarantine::DIR;
        $qids = [];
        $bytes = 0;
        if ($root !== '' && is_dir($root)) {
            foreach (glob($root . '/*', GLOB_ONLYDIR) ?: [] as $d) {
                $q = basename($d);
                if (preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $q) !== 1) {
                    continue;
                }
                $qids[] = $q;
                $bytes += Fs::size($d);
            }
        }
        sort($qids, SORT_STRING);
        return ['items' => count($qids), 'bytes' => $bytes, 'qids' => array_slice($qids, 0, self::MAX_QIDS)];
    }
}
