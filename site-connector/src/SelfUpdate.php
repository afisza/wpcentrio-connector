<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\ConnectorRelease;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * D86 (connector 0.12.0): new versions of the connector itself, in WordPress's own list of updates.
 *
 * WordPress asks this class through the "Update URI" of the plugin (filter update_plugins_{host}), as for any plugin outside
 * WordPress.org. It then shows „Aktualizuj” on the Plugins screen and installs with its own upgrader; the connector never
 * writes its own code. The releases lie in a public GitHub repository, which is only a place to download from: the description of
 * a release is signed with the root key, and the package must have exactly the size and hash that are signed. Nothing about the
 * site is sent: it is an ordinary download of a public file.
 */
final class SelfUpdate
{
    /** WordPress asks twice a day; „Sprawdź ponownie” and the install right after it do not ask GitHub again. */
    private const FRESH_S = 600;
    /** When GitHub does not answer, an offer already seen stays on the list. */
    private const KEEP_S = 2592000;
    private const LIST_TIMEOUT_S = 8;

    public static function boot(): void
    {
        $host = parse_url(Config::updates(), PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return;
        }
        add_filter('update_plugins_' . $host, [self::class, 'offer'], 10, 3);
        add_filter('plugins_api', [self::class, 'details'], 10, 3);
        // last: whatever another plugin prepared for this package is not used
        add_filter('upgrader_pre_download', [self::class, 'download'], PHP_INT_MAX, 4);
    }

    /**
     * @param mixed $update
     * @param mixed $data
     * @param mixed $file
     * @return mixed
     */
    public static function offer($update, $data = null, $file = '')
    {
        if ($file !== self::basename()) {
            return $update;
        }
        $r = self::release(time());
        if ($r === null) {
            return $update;
        }
        // the installed version is answered too: WordPress then shows the switch for automatic updates
        return ['slug' => $r['slug'], 'version' => $r['version'], 'url' => Config::updates(), 'package' => $r['package'], 'tested' => $r['tested'],
            'requires' => $r['requires'], 'requires_php' => $r['requires_php']];
    }

    /**
     * „Zobacz szczegóły wersji”.
     * @param mixed $result
     * @param mixed $action
     * @param mixed $args
     * @return mixed
     */
    public static function details($result, $action = '', $args = null)
    {
        if ($action !== 'plugin_information' || !is_object($args) || ($args->slug ?? null) !== Config::slug()) {
            return $result;
        }
        $r = self::release(time());
        if ($r === null) {
            return $result;
        }
        $list = '';
        foreach ($r['changes'] as $c) {
            $list .= '<li>' . esc_html($c) . '</li>';
        }
        return (object) ['name' => Config::name(), 'slug' => $r['slug'], 'version' => $r['version'], 'homepage' => Config::updates(), 'requires' => $r['requires'],
            'requires_php' => $r['requires_php'], 'tested' => $r['tested'], 'last_updated' => $r['released_at'], 'download_link' => $r['package'], 'external' => true,
            'sections' => ['changelog' => '<h4>' . esc_html($r['version']) . '</h4><ul>' . $list . '</ul>']];
    }

    /**
     * The download of this plugin's own update, on every way through the WordPress upgrader (wp-admin, automatic, WP-CLI).
     * @param mixed $reply
     * @param mixed $package
     * @param mixed $upgrader
     * @param mixed $extra
     * @return mixed the path of a verified file, or \WP_Error
     */
    public static function download($reply, $package = '', $upgrader = null, $extra = [])
    {
        if (!is_array($extra) || ($extra['plugin'] ?? null) !== self::basename()) {
            return $reply;
        }
        $r = self::release(time());
        if ($r === null) {
            return self::error('no_release', __('The signed description of the new version could not be read. Nothing was changed; try again later.', 'site-connector'));
        }
        if (version_compare($r['version'], Config::version(), '<=')) {
            return self::error('not_newer', __('This version is already installed. Nothing was changed.', 'site-connector'));
        }
        if (self::restoring()) {
            return self::error('restoring', __('A backup is being restored on this site. Update the plugin when it ends.', 'site-connector'));
        }
        $file = wp_tempnam($r['slug'] . '.zip');
        if (!is_string($file) || $file === '') {
            return self::error('no_file', __('WordPress cannot write a temporary file. Nothing was changed.', 'site-connector'));
        }
        $a = wp_remote_get($r['package'], ['timeout' => 120, 'redirection' => 5, 'stream' => true, 'filename' => $file, 'limit_response_size' => $r['size'] + 1,
            'sslverify' => true, 'decompress' => false, 'headers' => ['Accept-Encoding' => 'identity']]);
        clearstatcache(true, $file);
        if (is_wp_error($a) || (int) wp_remote_retrieve_response_code($a) !== 200 || !is_file($file)) {
            @unlink($file);
            return self::error('download', __('The new version could not be downloaded. Nothing was changed; try again later.', 'site-connector'));
        }
        if (filesize($file) !== $r['size'] || !hash_equals($r['sha256'], (string) hash_file('sha256', $file))) {
            @unlink($file);
            delete_option(Config::key('release'));
            return self::error('hash', __('The downloaded file is not the signed version, so it was not installed. Nothing was changed.', 'site-connector'));
        }
        return $file;
    }

    /**
     * The newest release with a valid signature for this plugin and this kind of build; null = none known.
     * @return array<string,mixed>|null
     */
    private static function release(int $now): ?array
    {
        $kept = get_option(Config::key('release'));
        $kept = is_array($kept) && is_int($kept['at'] ?? null) && is_string($kept['doc'] ?? null) && $kept['at'] <= $now ? $kept : null;
        if ($kept !== null && $now - $kept['at'] < self::FRESH_S && ($r = self::read($kept['doc'])) !== null) {
            return $r;
        }
        $a = wp_remote_get(Config::updates() . '/releases/latest/download/' . Config::slug() . '.json',
            ['timeout' => self::LIST_TIMEOUT_S, 'redirection' => 5, 'sslverify' => true, 'limit_response_size' => ConnectorRelease::MAX_BYTES + 1]);
        if (!is_wp_error($a) && (int) wp_remote_retrieve_response_code($a) === 200) {
            $doc = (string) wp_remote_retrieve_body($a);
            $r = self::read($doc);
            $old = $kept !== null ? self::read($kept['doc']) : null;
            // an older signed description never takes the place of a newer one
            if ($r !== null && ($old === null || version_compare($r['version'], $old['version'], '>='))) {
                update_option(Config::key('release'), ['at' => $now, 'doc' => $doc], false);
                return $r;
            }
        }
        return $kept !== null && $now - $kept['at'] < self::KEEP_S ? self::read($kept['doc']) : null;
    }

    /** @return array<string,mixed>|null */
    private static function read(string $doc): ?array
    {
        if (!Plugin::cryptoReady()) {
            return null;
        }
        try {
            $r = ConnectorRelease::parse($doc, Config::rootPub());
        } catch (ProtocolException $e) {
            return null;
        }
        $from = Config::updates() . '/releases/download/';
        return $r['slug'] === Config::slug() && $r['profile'] === Config::profile() && strncmp($r['package'], $from, strlen($from)) === 0 ? $r : null;
    }

    private static function restoring(): bool
    {
        try {
            $job = JobStore::running(new JobDb());
        } catch (\Throwable $e) {
            return false; // no job tables yet
        }
        return $job !== null && strncmp((string) ($job['kind'] ?? ''), 'restore', 7) === 0;
    }

    private static function basename(): string
    {
        return plugin_basename(Config::pluginFile());
    }

    private static function error(string $code, string $message): \WP_Error
    {
        return new \WP_Error(Config::key('update_' . $code), $message);
    }
}
