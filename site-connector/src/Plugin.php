<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Crypto;

final class Plugin
{
    private static string $crypto = 'none';
    private static string $problem = '';

    public static function boot(string $file): void
    {
        if (PHP_INT_SIZE !== 8) {
            self::$problem = 'php32';
        } elseif (!Config::load($file)) {
            self::$problem = 'unbuilt';
        } else {
            self::initCrypto();
        }
        register_activation_hook($file, [self::class, 'activate']);
        register_deactivation_hook($file, [self::class, 'deactivate']);
        add_action('init', [self::class, 'textdomain']);
        if (self::$problem === '') {
            SiteUpdater::boot();   // D55: before the plugins loaded after this one ask whether they are in wp-admin
            Probe::maybeMark();
            add_action('rest_api_init', [Rest::class, 'register']);
            add_filter('cron_schedules', [Jobs::class, 'schedules']);
            add_action(Jobs::hook(), [Jobs::class, 'cron']);
            // SLICE-2B: local snapshots do not pile up on the hosting (hourly while any exist)
            add_action(PrivateArea::cronHook(), [PrivateArea::class, 'cron']);
            add_action(Jobs::housekeepHook(), [Jobs::class, 'housekeepCron']);
            // a restore cut off in the middle of its swap is undone at the next request (SLICE-3B §4)
            add_action('plugins_loaded', [RestoreJob::class, 'bootCheck'], 1);
            // after the connector itself was updated, the guard copy in mu-plugins follows (once per version)
            add_action('init', [GuardControl::class, 'sync'], 20);
            // slice 10: panel login — the receive route exists only while the site is open for it; panel sessions are checked
            LoginRoute::boot();
            LoginSessions::boot();
            // SLICE-12 (D38): major WordPress releases from the panel while the setting says so
            CoreMajor::boot();
            // D86: new versions of the connector itself, in WordPress's list of updates
            SelfUpdate::boot();
            if (is_admin() && !SiteUpdater::active()) {
                Admin::init();
            }
        }
        add_action('admin_notices', [self::class, 'notice']);
    }

    public static function textdomain(): void
    {
        load_plugin_textdomain('site-connector', false, dirname(plugin_basename(Config::loaded() ? Config::pluginFile() : __DIR__)) . '/languages');
    }

    /**
     * ext-sodium when loaded; otherwise WordPress's own sodium_compat, loaded by
     * absolute path and accepted only when the class really comes from wp-includes.
     */
    private static function initCrypto(): void
    {
        if (extension_loaded('sodium')) {
            Crypto::useExtension();
            self::$crypto = 'ext';
            return;
        }
        $dir = ABSPATH . WPINC . '/sodium_compat';
        if (!class_exists('ParagonIE_Sodium_Compat', false) && is_file($dir . '/autoload.php')) {
            require_once $dir . '/autoload.php';
        }
        if (class_exists('ParagonIE_Sodium_Compat', true)) {
            $ref = new \ReflectionClass('ParagonIE_Sodium_Compat');
            $real = realpath((string) $ref->getFileName());
            $base = realpath($dir);
            if ($real !== false && $base !== false && strpos($real, $base . DIRECTORY_SEPARATOR) === 0) {
                Crypto::useCompat();
                self::$crypto = 'compat';
                return;
            }
        }
        self::$problem = 'crypto';
    }

    public static function cryptoReady(): bool
    {
        return self::$problem === '' && self::$crypto !== 'none';
    }

    public static function cryptoBackend(): string
    {
        return self::$crypto;
    }

    public static function activate(): void
    {
        if (PHP_INT_SIZE !== 8) {
            wp_die(esc_html__('This plugin needs 64-bit PHP.', 'site-connector'));
        }
        if (Config::loaded()) {
            WpStore::createTable();
        }
    }

    /**
     * Deactivation (not uninstall): every session opened from the panel ends — without the connector nobody would check
     * them any more (review L4). The switch and the accounts' consent stay for a reactivation.
     */
    public static function deactivate(): void
    {
        if (self::$problem === '' && Config::loaded()) {
            LoginSessions::endAll('deactivated');
        }
    }

    public static function notice(): void
    {
        if (self::$problem === '' || !current_user_can('manage_options')) {
            return;
        }
        $messages = [
            'php32' => __('This plugin needs 64-bit PHP. It is inactive.', 'site-connector'),
            'unbuilt' => __('This copy of the connector was not built (generated/build.php is missing or invalid). It is inactive.', 'site-connector'),
            'crypto' => __('No trustworthy Ed25519 library was found (neither ext-sodium nor the sodium_compat bundled with WordPress). The connector is inactive.', 'site-connector'),
        ];
        printf('<div class="notice notice-error"><p>%s</p></div>', esc_html($messages[self::$problem] ?? self::$problem));
    }
}
