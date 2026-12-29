<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Registries;
use Platform\X5f273c5d8f\Protocol\Registry;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * Build configuration, written by tools/build-connector.php into
 * generated/build.php: brand slug/name/header prefix, version, pinned root
 * public key, compiled registry.
 */
final class Config
{
    /** @var array<string,mixed>|null */
    private static ?array $c = null;
    private static ?Registry $registry = null;
    private static ?Registries $registries = null;
    private static string $file = '';

    public static function load(string $pluginFile): bool
    {
        $path = dirname($pluginFile) . '/generated/build.php';
        if (!is_file($path)) {
            return false;
        }
        $c = include $path;
        if (!is_array($c)) {
            return false;
        }
        foreach (['slug', 'name', 'header_prefix', 'version', 'root_pub', 'registry_json', 'registry_digest'] as $k) {
            if (!isset($c[$k]) || !is_string($c[$k]) || $c[$k] === '') {
                return false;
            }
        }
        if (preg_match('/\A[a-z0-9][a-z0-9-]{1,40}\z/', $c['slug']) !== 1
            || preg_match('/\A[A-Za-z][A-Za-z0-9-]{1,40}\z/', $c['header_prefix']) !== 1
            || preg_match('/\A[0-9a-f]{64}\z/', $c['root_pub']) !== 1) {
            return false;
        }
        $origins = $c['package_origins'] ?? [];
        if (!is_array($origins) || !isset($c['guard_sha256']) || !is_string($c['guard_sha256'])
            || preg_match('/\A[0-9a-f]{64}\z/', $c['guard_sha256']) !== 1) {
            return false;
        }
        // released guards (sha256 => version, protocol/guard-releases.json); optional in builds before 0.7.2
        $rel = $c['guard_released'] ?? [];
        if (!is_array($rel)) {
            return false;
        }
        foreach ($rel as $h => $v) {
            if (!is_string($h) || preg_match('/\A[0-9a-f]{64}\z/', $h) !== 1 || !is_string($v)) {
                return false;
            }
        }
        foreach ($origins as $o) {
            if (!is_string($o) || preg_match('#\Ahttps?://[a-z0-9.-]+(:[0-9]{1,5})?\z#', $o) !== 1) {
                return false;
            }
        }
        // Slice 3: storage host allow-list and the App origin of this build.
        $hosts = $c['storage_hosts'] ?? null;
        // app_origin "" = pull mode (default since 2026-12-04): storage URLs come with job.tick, the site never calls the App.
        if (!is_array($hosts) || $hosts === [] || !isset($c['app_origin']) || !is_string($c['app_origin'])
            || ($c['app_origin'] !== '' && preg_match('#\Ahttps?://[a-z0-9.-]+(:[0-9]{1,5})?\z#', $c['app_origin']) !== 1)) {
            return false;
        }
        foreach ($hosts as $h) {
            if (!is_string($h) || ($h !== Storage::R2_HOSTS && !Storage::isHost(ltrim($h, '*.')))) {
                return false;
            }
        }
        // D69: origin of the panel, which posts the login form (receive route of the panel login); optional in builds before 0.8.0,
        // "" = a release built without panel login (tools/build-connector.php --without-login)
        if (isset($c['panel_origin']) && $c['panel_origin'] !== '' && (!is_string($c['panel_origin'])
            || preg_match('#\Ahttps?://[a-z0-9.-]+(:[0-9]{1,5})?\z#', $c['panel_origin']) !== 1
            || (($c['profile'] ?? 'release') !== 'dev' && strncmp($c['panel_origin'], 'https://', 8) !== 0))) {
            return false;
        }
        // D86: where new versions of the connector lie (a GitHub repository); optional, "" = WordPress is offered none
        if (isset($c['updates']) && $c['updates'] !== '' && (!is_string($c['updates'])
            || preg_match('#\Ahttps?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._-]+)+\z#', $c['updates']) !== 1
            || (($c['profile'] ?? 'release') !== 'dev' && strncmp($c['updates'], 'https://', 8) !== 0))) {
            return false;
        }
        $reg = Registry::fromJson($c['registry_json']);
        if ($reg->digest() !== $c['registry_digest']) {
            return false;
        }
        // Slice 5: the previous registry (CONTRACT 1.4) is compiled too; M of a 1.4 kind carries its digest (Registries).
        $prev = null;
        if (isset($c['registry_prev_json'])) {
            if (!is_string($c['registry_prev_json']) || !isset($c['registry_prev_digest'])) {
                return false;
            }
            $prev = Registry::fromJson($c['registry_prev_json']);
            if ($prev->digest() !== $c['registry_prev_digest']) {
                return false;
            }
        }
        // SLICE-12: every older supported registry (1.4, 1.5), oldest first; registry_prev_* is the first of them
        $older = $prev !== null ? [$prev] : [];
        if (isset($c['registry_older'])) {
            if (!is_array($c['registry_older']) || $c['registry_older'] === []) {
                return false;
            }
            $older = [];
            foreach ($c['registry_older'] as $o) {
                if (!is_array($o) || !isset($o['json'], $o['digest']) || !is_string($o['json'])) {
                    return false;
                }
                $r = Registry::fromJson($o['json']);
                if ($r->digest() !== $o['digest']) {
                    return false;
                }
                $older[] = $r;
            }
            if ($prev !== null && $older[0]->digest() !== $prev->digest()) {
                return false;
            }
        }
        try {
            $regs = new Registries($reg, $older);
        } catch (\Platform\X5f273c5d8f\Protocol\ProtocolException $e) {
            return false;
        }
        self::$c = $c;
        self::$registry = $reg;
        self::$registries = $regs;
        self::$file = $pluginFile;
        return true;
    }

    public static function loaded(): bool
    {
        return self::$c !== null;
    }

    public static function slug(): string
    {
        return (string) self::$c['slug'];
    }

    public static function name(): string
    {
        return (string) self::$c['name'];
    }

    public static function version(): string
    {
        return (string) self::$c['version'];
    }

    public static function pluginFile(): string
    {
        return self::$file;
    }

    /** Build profile: "dev" or "release". */
    public static function profile(): string
    {
        return (string) (self::$c['profile'] ?? 'release');
    }

    /** Origins a package may be downloaded from (build profile; SLICE-2 §7.1). @return string[] */
    public static function packageOrigins(): array
    {
        return array_values((array) (self::$c['package_origins'] ?? []));
    }

    /** Storage hosts objects may be uploaded to / downloaded from (SLICE-3 §1). @return string[] */
    public static function storageHosts(): array
    {
        return array_values((array) (self::$c['storage_hosts'] ?? []));
    }

    /**
     * Origin of the App for site-signed requests (/connector/v1/uploads|downloads) = push mode. Empty (the default
     * of every build without --app-origin) = pull mode: the site never calls the App; storage URLs come in job.tick
     * bodies (Transfers). A dev build honours SITE_CONNECTOR_APP_ORIGIN from wp-config.php when it is a loopback
     * http origin (local fake App, connector/tests/backup-integration.php TRANSFER=push).
     */
    public static function appOrigin(): string
    {
        $o = (string) (self::$c['app_origin'] ?? '');
        if (self::profile() === 'dev' && defined('SITE_CONNECTOR_APP_ORIGIN') && is_string(SITE_CONNECTOR_APP_ORIGIN)
            && preg_match('#\Ahttp://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?\z#', SITE_CONNECTOR_APP_ORIGIN) === 1) {
            $o = SITE_CONNECTOR_APP_ORIGIN;
        }
        return $o;
    }

    /**
     * Origin of the panel, compared exactly with the Origin header of the panel login receive route
     * (SLICE-10 §4.3 step 2, D69). dev: http://localhost:5180; release: https only (build constant). "" = none.
     */
    public static function panelOrigin(): string
    {
        return (string) (self::$c['panel_origin'] ?? '');
    }

    /** D86: address of the repository with the released versions, the same as "Update URI" of the plugin; "" = none. */
    public static function updates(): string
    {
        return (string) (self::$c['updates'] ?? '');
    }

    /** SHA-256 hex of the guard must-use file shipped in this package (build manifest). */
    public static function guardSha256(): string
    {
        return (string) self::$c['guard_sha256'];
    }

    /**
     * SHA-256 of every guard must-use file this connector accepts as its own in mu-plugins: the one of this package and
     * those of released packages (build manifest). Exact hashes only; any other content under the name is unknown.
     * @return string[]
     */
    public static function guardKnown(): array
    {
        $rel = (array) (self::$c['guard_released'] ?? []);
        return array_values(array_unique(array_merge([self::guardSha256()], array_map('strval', array_keys($rel)))));
    }

    /** Path of the guard file inside the connector package. */
    public static function guardSource(): string
    {
        return dirname(self::$file) . '/guard/' . self::slug() . '-guard.php';
    }

    /** Name of the guard must-use file. */
    public static function guardFileName(): string
    {
        return self::slug() . '-guard.php';
    }

    /** Header name as sent on the wire, e.g. "X-Site-Connector-Marker". */
    public static function wireHeader(string $suffix): string
    {
        return self::$c['header_prefix'] . '-' . $suffix;
    }

    /** Header name of WP_REST_Request::get_header() for a suffix like "Envelope". */
    public static function header(string $suffix): string
    {
        return strtolower(str_replace('-', '_', self::$c['header_prefix'] . '-' . $suffix));
    }

    public static function rootPub(): string
    {
        return Bytes::fromHex((string) self::$c['root_pub'], 32);
    }

    public static function registry(): Registry
    {
        return self::$registry;
    }

    /** Current and previous registry (check 13, SLICE-5-INTERFACES §1). */
    public static function registries(): Registries
    {
        return self::$registries;
    }

    /**
     * D50 (connector 0.8.6): the emergency fuse per site and hour (Pipeline::FUSE_PER_HOUR, 6000 since 0.9.0). Only the site itself may
     * change it, with the constant <KEY>_FUSE_PER_HOUR (e.g. SITE_CONNECTOR_FUSE_PER_HOUR) in wp-config.php: an integer of
     * at least 60; anything else is ignored. No command of the panel sets it.
     */
    public static function fusePerHour(): int
    {
        $name = strtoupper(self::key('fuse_per_hour'));
        $v = defined($name) ? constant($name) : null;
        return is_int($v) && $v >= 60 ? $v : Pipeline::FUSE_PER_HOUR;
    }

    /** Prefix for options, table, actions: slug with underscores. */
    public static function key(string $suffix = ''): string
    {
        $k = str_replace('-', '_', self::slug());
        return $suffix === '' ? $k : $k . '_' . $suffix;
    }

    /** REST namespace. */
    public static function ns(): string
    {
        return self::slug() . '/v1';
    }
}
