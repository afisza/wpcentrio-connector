<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Connector side of the local guard (SLICE-2 §2, D23): installs the must-use file shipped in this
 * package (byte for byte, SHA-256 from the build manifest), arms it for one update, reports "applied",
 * and stops it when the command route rolled back or the site is unpaired.
 */
final class GuardControl
{
    private const CLASS_NAME = '\\Platform\\X5f273c5d8f\\Guard\\Guard';

    /** Copy the guard to mu-plugins when missing or different, and load it. null = ok, else a reason. */
    public static function install(): ?string
    {
        $src = Config::guardSource();
        if (!is_file($src) || !hash_equals(Config::guardSha256(), (string) hash_file('sha256', $src))) {
            return 'guard_file_mismatch';
        }
        $dir = defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins';
        if (!is_dir($dir)) {
            $old = umask(022);
            $made = @mkdir($dir, 0755, true);
            umask($old);
            if (!$made && !is_dir($dir)) {
                return 'mu_plugins_not_writable';
            }
        }
        $dst = $dir . '/' . Config::guardFileName();
        if (!is_file($dst) || !hash_equals(Config::guardSha256(), (string) hash_file('sha256', $dst))) {
            if (!is_writable($dir)) {
                return 'mu_plugins_not_writable';
            }
            $tmp = $dir . '/.' . Config::guardFileName() . '.' . bin2hex(random_bytes(4));
            if (!@copy($src, $tmp) || !hash_equals(Config::guardSha256(), (string) hash_file('sha256', $tmp))) {
                @unlink($tmp);
                return 'mu_plugins_not_writable';
            }
            @chmod($tmp, 0644);
            if (!@rename($tmp, $dst)) {
                @unlink($tmp);
                return 'mu_plugins_not_writable';
            }
            if (function_exists('opcache_invalidate') && !Fs::disabled('opcache_invalidate')) {
                @opcache_invalidate($dst, true);
            }
        }
        if (!class_exists(self::CLASS_NAME, false)) {
            require_once $dst;
        }
        return class_exists(self::CLASS_NAME, false) ? null : 'guard_not_loadable';
    }

    /**
     * Keeps the guard copy in mu-plugins in step with this package after the connector itself was updated (before 0.7.2
     * it was refreshed only when an update was armed or a quarantine ran, so the old copy stayed and the scan flagged it).
     * Once per package version, cheap otherwise (one autoloaded option): nothing to do when no copy is installed or it is
     * already this package's; a copy that is not a released guard is left alone (evidence for the scan, which flags it as
     * struct.mu_unknown); never while an update is armed (the guard is working then; retried on a later request).
     * A failure is logged and retried after a day; it never breaks the request.
     */
    public static function sync(): void
    {
        try {
            $key = Config::key('guard_sync');
            $st = get_option($key, []);
            $st = is_array($st) ? $st : [];
            $version = Config::version();
            if (($st['v'] ?? null) === $version && empty($st['retry_at'])) {
                return;
            }
            if (!empty($st['retry_at']) && ($st['v'] ?? null) === $version && (int) $st['retry_at'] > time()) {
                return;
            }
            $opt = get_option(Config::key('guard'), []);
            if (is_array($opt) && !empty($opt['armed'])) {
                return;
            }
            $dst = (defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins') . '/' . Config::guardFileName();
            $why = null;
            if (is_file($dst)) {
                $have = (string) hash_file('sha256', $dst);
                // only a released guard is replaced; other content under the name stays for the scan (struct.mu_unknown)
                if (!hash_equals(Config::guardSha256(), $have) && in_array($have, Config::guardKnown(), true)) {
                    $why = self::install();
                }
            }
            if ($why === null) {
                update_option($key, ['v' => $version], true);
                return;
            }
            error_log('site connector: guard copy in mu-plugins not refreshed after the update to ' . $version . ': ' . $why);
            update_option($key, ['v' => $version, 'retry_at' => time() + 86400, 'reason' => $why], true);
        } catch (\Throwable $e) {
            error_log('site connector: guard refresh failed: ' . get_class($e));
        }
    }

    /**
     * Arm for one update; returns "armed" or "unavailable:<reason>".
     * @param array<string,mixed> $spec see Guard::arm()
     */
    public static function arm(PrivateArea $area, array $spec): string
    {
        $why = self::install();
        if ($why !== null) {
            return 'unavailable:' . $why;
        }
        if (!function_exists('curl_init') && !ini_get('allow_url_fopen')) {
            return 'unavailable:no_http_client';
        }
        $class = self::CLASS_NAME;
        $r = $class::arm($spec, $area->sub('guard'));
        return !empty($r['ok']) ? 'armed' : 'unavailable:' . preg_replace('/[^a-z0-9_]/', '', (string) ($r['reason'] ?? 'unknown'));
    }

    public static function applied(PrivateArea $area, string $opId): bool
    {
        if (!class_exists(self::CLASS_NAME, false)) {
            return false;
        }
        $class = self::CLASS_NAME;
        return (bool) $class::applied($opId, $area->sub('guard'));
    }

    /** Stop an armed guard without acting (rollback by command, unpair). */
    public static function stop(string $guardDir, string $outcome): void
    {
        if (!class_exists(self::CLASS_NAME, false)) {
            $dst = (defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins') . '/' . Config::guardFileName();
            if (!is_file($dst)) {
                update_option(Config::key('guard'), ['dir' => $guardDir, 'armed' => false], true);
                return;
            }
            require_once $dst;
        }
        $class = self::CLASS_NAME;
        if (class_exists($class, false)) {
            $class::stop($guardDir, $outcome);
        }
        update_option(Config::key('guard'), ['dir' => $guardDir, 'armed' => false], true);
    }

    /** Outcome of the guard for one update (history), or null. @return array<string,mixed>|null */
    public static function history(PrivateArea $area, string $opId): ?array
    {
        return Fs::readRecord($area->sub('guard') . '/history/' . $opId . '.php');
    }

    /**
     * Rescue list read by the guard file (see Guard::rescue()): while the grant of an update is valid, a rollback
     * request loads WordPress without that component, so a component that dies on load cannot block its own rollback.
     */
    public static function rescueAdd(string $component, int $until): void
    {
        $list = [];
        foreach ((array) get_option(Config::key('rescue'), []) as $e) {
            if (is_array($e) && isset($e['component'], $e['until']) && (int) $e['until'] >= time() && $e['component'] !== $component) {
                $list[] = ['component' => (string) $e['component'], 'until' => (int) $e['until']];
            }
        }
        $list[] = ['component' => $component, 'until' => $until];
        update_option(Config::key('rescue'), array_slice($list, -10), true);
    }

    public static function rescueRemove(string $component): void
    {
        $list = [];
        foreach ((array) get_option(Config::key('rescue'), []) as $e) {
            if (is_array($e) && isset($e['component'], $e['until']) && (int) $e['until'] >= time() && $e['component'] !== $component) {
                $list[] = $e;
            }
        }
        $list === [] ? delete_option(Config::key('rescue')) : update_option(Config::key('rescue'), $list, true);
    }

    /** Remove the must-use file (uninstall). */
    public static function uninstall(): void
    {
        $dst = (defined('WPMU_PLUGIN_DIR') ? (string) WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins') . '/' . Config::guardFileName();
        if (is_file($dst)) {
            @unlink($dst);
        }
        delete_option(Config::key('guard'));
        delete_option(Config::key('rescue'));
        delete_option(Config::key('guard_sync'));
    }
}
