<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Connector 0.8.1 (incident 2026-12-09): what the inventory says about WordPress itself beyond its version. Reads only.
 *
 *  - db_version            the db_version option as stored (read with a plain query, never from the object cache);
 *  - db_version_required   $wp_db_version of wp-includes/version.php on disk (read as text). When db_version is lower,
 *                          WordPress sends every wp-admin page to wp-admin/upgrade.php until the database upgrade ran
 *                          (e.g. after WordPress updated its own files in the background);
 *  - auto_update           WordPress's own background updates of core: whether the automatic updater runs at all, the
 *                          WP_AUTO_UPDATE_CORE constant, the auto_update_core_major option, and whether WordPress itself
 *                          would install the next minor release / the next major release (Core_Upgrader's own decision,
 *                          filters included). null where this WordPress cannot answer. Since 0.8.5 also `panel`: who
 *                          installs major releases (CoreMajor::state, SLICE-12).
 */
final class CoreState
{
    /** @return array{db_version:?int,db_version_required:?int,auto_update:array<string,mixed>} */
    public static function read(string $version): array
    {
        return [
            'db_version' => self::storedDbVersion(),
            'db_version_required' => self::requiredDbVersion(),
            'auto_update' => self::autoUpdate($version),
        ];
    }

    public static function storedDbVersion(): ?int
    {
        global $wpdb;
        if (!is_object($wpdb)) {
            return null;
        }
        $v = $wpdb->get_var("SELECT option_value FROM {$wpdb->options} WHERE option_name = 'db_version' LIMIT 1");
        return is_string($v) && $v !== '' && ctype_digit($v) && strlen($v) <= 10 ? (int) $v : null;
    }

    public static function requiredDbVersion(): ?int
    {
        $v = CoreFiles::versionOf(CoreFiles::root() . '/' . WPINC . '/version.php');
        return $v === null ? null : $v['db_version'];
    }

    /** @return array{enabled:?bool,file_mods:bool,vcs:?bool,constant:?string,option_major:?string,minor:?bool,major:?bool,panel:array<string,mixed>} */
    public static function autoUpdate(string $version): array
    {
        $constant = null;
        if (defined('WP_AUTO_UPDATE_CORE')) {
            $c = constant('WP_AUTO_UPDATE_CORE');
            if (is_bool($c)) {
                $constant = $c ? 'true' : 'false';
            } elseif (is_string($c) && preg_match('/\A[a-z-]{1,24}\z/', $c) === 1) {
                $constant = $c;
            } else {
                $constant = 'other';
            }
        }
        $opt = get_site_option('auto_update_core_major', null);
        $out = [
            'enabled' => null,
            'file_mods' => !(defined('DISALLOW_FILE_MODS') && constant('DISALLOW_FILE_MODS')),
            'vcs' => null,
            'constant' => $constant,
            'option_major' => is_string($opt) && in_array($opt, ['enabled', 'disabled', 'unset'], true) ? $opt : null,
            'minor' => null,
            'major' => null,
        ];
        try {
            if (!class_exists('WP_Automatic_Updater', false) || !class_exists('Core_Upgrader', false)) {
                require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
            }
            if (class_exists('WP_Automatic_Updater', false)) {
                $u = new \WP_Automatic_Updater();
                $out['enabled'] = !$u->is_disabled();
                if (method_exists($u, 'is_vcs_checkout')) {
                    $out['vcs'] = (bool) $u->is_vcs_checkout(ABSPATH);
                }
            }
            $next = self::nextVersions($version);
            if ($next !== null && class_exists('Core_Upgrader', false) && method_exists('Core_Upgrader', 'should_update_to_version')) {
                $out['minor'] = (bool) \Core_Upgrader::should_update_to_version($next['minor']);
                $out['major'] = (bool) \Core_Upgrader::should_update_to_version($next['major']);
            }
        } catch (\Throwable $e) {
            // an answer this WordPress cannot give stays null
        }
        // SLICE-12 (connector 0.8.5): who installs major releases — the panel or WordPress — and the conflicts
        $out['panel'] = CoreMajor::state($version, $out);
        return $out;
    }

    /**
     * The next minor (x.y.z+1) and the next major (x.y+1, after x.9 the next x+1.0) release of $version.
     * @return array{minor:string,major:string}|null
     */
    public static function nextVersions(string $version): ?array
    {
        if (preg_match('/\A(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?\z/', $version, $m) !== 1) {
            return null;
        }
        $x = (int) $m[1];
        $y = (int) $m[2];
        $z = isset($m[3]) ? (int) $m[3] : 0;
        return ['minor' => "$x.$y." . ($z + 1), 'major' => $y >= 9 ? ($x + 1) . '.0' : "$x." . ($y + 1)];
    }
}
