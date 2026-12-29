<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * WordPress core updates (SLICE-2B §1): the `core.update` body (builder for the Validator, strict parser for the
 * connector, check 19) and the core file manifest both sides compute.
 *
 * Body (canonical JSON, R2):
 *   {"plan_id":"plan_…","component":"core:wordpress","from_version":"7.0.9","to_version":"7.1.5","locale":"en_US",
 *    "package_url":"https://downloads.wordpress.org/release/wordpress-7.1.5.zip","package_sha256":"<hex>","size":123,
 *    "source":"wordpress.org","files":{"count":1980,"sha256":"<hex of the manifest>"},"db_version":61833,
 *    "snapshot_op_id":"<uuid>","snapshot_sha256":"<hex>","auto_rollback":true,"grant":{"msg":"…","sig":"…"},
 *    "probe_key":"<hex>"}
 * Rules:
 *  - versions: releases only (digits "X.Y" or "X.Y.Z"; no beta, RC or nightly), to_version newer than from_version
 *  - locale: "en_US" or a wordpress.org locale such as "pl_PL", "de_DE_formal", "pt_PT_ao90"
 *  - package_url: an allowed origin of the build profile and the path "/release/wordpress-<to>.zip" (en_US) or
 *    "/release/<locale>/wordpress-<to>.zip"
 *  - files: the manifest (CoreUpdate::manifest) of every file of the package outside wp-content/, computed by the
 *    Validator from the ZIP it checked against api.wordpress.org/core/checksums; the connector checks the unpacked
 *    files against it before anything is swapped
 *  - db_version: $wp_db_version of the package's wp-includes/version.php
 *  - snapshot fields both or none; auto_rollback true needs the snapshot and the grant; there is no guard for core
 *  - reinstall (slice 4): optional, only `true`; then to_version == from_version (the same release again)
 */
final class CoreUpdate
{
    public const KIND = 'core.update';
    public const COMPONENT = Grant::CORE;
    /** Top-level part of a core package that is never touched (themes, plugins, uploads of the site). */
    public const CONTENT_DIR = 'wp-content';
    /** Never part of the core file set (site configuration). */
    public const CONFIG_FILE = 'wp-config.php';
    public const MAX_FILES = 100000;

    private const RELEASE = '/\A[1-9][0-9]{0,2}\.[0-9]{1,3}(?:\.[0-9]{1,3})?\z/';
    private const LOCALE = '/\A[a-z]{2,3}(?:_[A-Z]{2})?(?:_[a-z0-9]{2,12})?\z/';

    /** A release version (no beta, RC, nightly or suffix). */
    public static function isRelease(string $v): bool
    {
        return preg_match(self::RELEASE, $v) === 1;
    }

    public static function isLocale(string $l): bool
    {
        return strlen($l) <= 32 && preg_match(self::LOCALE, $l) === 1;
    }

    /** Official download path of a release for a locale ("/release/…"). */
    public static function packagePath(string $version, string $locale): string
    {
        return '/release/' . ($locale === 'en_US' ? '' : $locale . '/') . 'wordpress-' . $version . '.zip';
    }

    /**
     * Relative path inside the package (without the "wordpress/" prefix) that belongs to the core file set:
     * not in wp-content/, not wp-config.php, no empty, "." or ".." segments.
     */
    public static function isCorePath(string $p): bool
    {
        if ($p === '' || $p[0] === '/' || strpos($p, '\\') !== false || strpos($p, "\0") !== false || strlen($p) > 1024
            || preg_match('//u', $p) !== 1) {
            return false;
        }
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        $top = (string) strstr($p . '/', '/', true);
        return $top !== self::CONTENT_DIR && $p !== self::CONFIG_FILE;
    }

    /**
     * Manifest of a core file set: one line "<sha256 hex> <path>\n" per file, sorted by path (byte order).
     * @param array<string,string> $files path => sha256 hex
     */
    public static function manifest(array $files): string
    {
        $paths = array_map('strval', array_keys($files));
        sort($paths, SORT_STRING);
        $out = '';
        foreach ($paths as $p) {
            $h = $files[$p];
            if (!self::isCorePath($p) || !is_string($h) || preg_match('/\A[0-9a-f]{64}\z/', $h) !== 1) {
                throw new ProtocolException('core manifest: bad entry ' . $p);
            }
            $out .= $h . ' ' . $p . "\n";
        }
        return $out;
    }

    /** @param array<string,string> $files path => sha256 hex @return array{count:int,sha256:string} */
    public static function filesField(array $files): array
    {
        return ['count' => count($files), 'sha256' => hash('sha256', self::manifest($files))];
    }

    /* ------------------------------------------------------------ body */

    /** @param array<string,mixed> $f keys as in the JSON body @param string[] $allowedOrigins */
    public static function body(array $f, array $allowedOrigins = [Bodies::WPORG_ORIGIN]): string
    {
        self::check($f, $allowedOrigins);
        return Json::canonical($f);
    }

    /** @param string[] $allowedOrigins @return array<string,mixed> */
    public static function parse(string $body, array $allowedOrigins): array
    {
        $v = Json::decode($body, 5);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        $b = self::toArray($v);
        self::check($b, $allowedOrigins);
        return $b;
    }

    /** @param array<string,mixed> $b @param string[] $allowedOrigins */
    private static function check(array $b, array $allowedOrigins): void
    {
        $auto = $b['auto_rollback'] ?? null;
        if (!is_bool($auto)) {
            throw new ProtocolException('auto_rollback: boolean');
        }
        $withSnapshot = array_key_exists('snapshot_op_id', $b) || array_key_exists('snapshot_sha256', $b);
        if ($auto && !$withSnapshot) {
            throw new ProtocolException('auto_rollback needs snapshot_op_id and snapshot_sha256');
        }
        $required = ['auto_rollback', 'component', 'db_version', 'files', 'from_version', 'locale', 'package_sha256', 'package_url',
            'plan_id', 'probe_key', 'size', 'source', 'to_version'];
        if ($withSnapshot) {
            $required = array_merge($required, ['snapshot_op_id', 'snapshot_sha256']);
        }
        if ($auto) {
            $required[] = 'grant';
        }
        // Slice 4 (D30 "Przywróć oryginał"): "reinstall": true (present only when true) = the same release again.
        $reinstall = array_key_exists('reinstall', $b);
        if ($reinstall && $b['reinstall'] !== true) {
            throw new ProtocolException('reinstall: only true (absent = an update)');
        }
        if ($reinstall) {
            $required[] = 'reinstall';
        }
        self::keys($b, $required);
        foreach (['component', 'from_version', 'locale', 'package_sha256', 'package_url', 'plan_id', 'probe_key', 'source', 'to_version'] as $k) {
            if (!is_string($b[$k]) || $b[$k] === '' || strlen($b[$k]) > 2048) {
                throw new ProtocolException($k . ': non-empty string');
            }
        }
        if ($b['component'] !== self::COMPONENT) {
            throw new ProtocolException('component: core:wordpress');
        }
        if (!Bodies::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
        if (!self::isRelease($b['from_version']) || !self::isRelease($b['to_version'])) {
            throw new ProtocolException('versions: releases only (no beta, RC or nightly)');
        }
        if ($reinstall) {
            if ($b['to_version'] !== $b['from_version']) {
                throw new ProtocolException('reinstall: to_version must equal from_version');
            }
        } elseif (version_compare($b['to_version'], $b['from_version'], '<=')) {
            throw new ProtocolException('to_version must be newer than from_version (no downgrades)');
        }
        if (!self::isLocale($b['locale'])) {
            throw new ProtocolException('locale: bad syntax');
        }
        $origin = Bodies::packageOrigin($b['package_url'], $allowedOrigins);
        if ($origin === null) {
            throw new ProtocolException('package_url: host not allowed by this build profile');
        }
        if (substr($b['package_url'], strlen($origin)) !== self::packagePath($b['to_version'], $b['locale'])) {
            throw new ProtocolException('package_url: not the official build of to_version for this locale');
        }
        if (!isset(Bodies::SOURCES[$origin]) || Bodies::SOURCES[$origin] !== $b['source']) {
            throw new ProtocolException('source does not match package_url');
        }
        if (!is_int($b['size']) || $b['size'] < 1 || $b['size'] > Bodies::MAX_PACKAGE) {
            throw new ProtocolException('size: 1 .. ' . intdiv(Bodies::MAX_PACKAGE, 1048576) . ' MiB');
        }
        if (!is_int($b['db_version']) || $b['db_version'] < 1 || $b['db_version'] > 2147483647) {
            throw new ProtocolException('db_version: positive integer');
        }
        $files = $b['files'];
        if (!is_array($files)) {
            throw new ProtocolException('files: object');
        }
        self::keys($files, ['count', 'sha256']);
        if (!is_int($files['count']) || $files['count'] < 1 || $files['count'] > self::MAX_FILES
            || !is_string($files['sha256']) || preg_match('/\A[0-9a-f]{64}\z/', $files['sha256']) !== 1) {
            throw new ProtocolException('files: {count 1..' . self::MAX_FILES . ', sha256 hex}');
        }
        foreach ($withSnapshot ? ['package_sha256', 'snapshot_sha256', 'probe_key'] : ['package_sha256', 'probe_key'] as $k) {
            if (!is_string($b[$k]) || preg_match('/\A[0-9a-f]{64}\z/', $b[$k]) !== 1) {
                throw new ProtocolException($k . ': 64 lower-case hex');
            }
        }
        if ($withSnapshot && (!is_string($b['snapshot_op_id']) || !Uuid::isCanonical($b['snapshot_op_id']))) {
            throw new ProtocolException('snapshot_op_id: uuid');
        }
        if ($auto) {
            $g = $b['grant'];
            if (!is_array($g)) {
                throw new ProtocolException('grant: object');
            }
            self::keys($g, ['msg', 'sig']);
            if (!is_string($g['msg']) || !is_string($g['sig']) || $g['msg'] === '' || strlen($g['msg']) > 1024
                || strlen(Bytes::fromB64u($g['sig'])) !== Crypto::SIG_BYTES) {
                throw new ProtocolException('grant: msg/sig');
            }
            $grant = Grant::decode(Bytes::fromB64u($g['msg']));
            if ($grant->component !== self::COMPONENT || $grant->snapshotHex() !== $b['snapshot_sha256']) {
                throw new ProtocolException('grant does not match component or snapshot');
            }
        }
    }

    /** @param array<string,mixed> $b @param string[] $required exactly these keys */
    private static function keys(array $b, array $required): void
    {
        foreach ($required as $k) {
            if (!array_key_exists($k, $b)) {
                throw new ProtocolException('missing ' . $k);
            }
        }
        foreach (array_keys($b) as $k) {
            if (!in_array((string) $k, $required, true)) {
                throw new ProtocolException('unknown field ' . $k);
            }
        }
    }

    /** @return array<string,mixed> */
    private static function toArray(\stdClass $o): array
    {
        $out = [];
        foreach (get_object_vars($o) as $k => $v) {
            if ($v instanceof \stdClass) {
                $v = self::toArray($v);
            } elseif (is_array($v) || is_float($v) || $v === null) {
                throw new ProtocolException('body: lists, floats and null are not allowed');
            }
            $out[(string) $k] = $v;
        }
        return $out;
    }
}
