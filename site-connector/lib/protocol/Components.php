<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * SLICE-11 (connector 0.8.2): bodies of plugin.delete / theme.delete / plugin.install / theme.install (all R3 in registry
 * 1.4, A+B, synchronous). Exactly these shapes (SLICE-11-INTERFACES §1); anything else is E_SCHEMA on the connector.
 *
 *   plugin.delete|theme.delete  mode delete        {"component","expect_version","mode":"delete","plan_id"}
 *   plugin.delete               mode undo_install  {"component","install_op_id","mode":"undo_install","plan_id"}
 *   plugin.install              mode wporg         {"activate","files":{"count","sha256"},"mode":"wporg","package_sha256",
 *                                                   "package_url","plan_id","size","slug","source","version"}
 *   plugin.install|theme.install mode restore      {"component","copy_sha256","delete_op_id","mode":"restore","plan_id"}
 *
 * The component of a plugin is always "plugin:<dir>/<file>.php" (a plugin in its own directory: single-file plugins,
 * must-use plugins and drop-ins are never a component here), of a theme "theme:<stylesheet>".
 * files.sha256 = Components::filesDigest() of the package's files relative to the plugin directory: the very list the
 * Validator checked file by file against wordpress.org's plugin-checksums, recomputed by the connector from the ZIP.
 */
final class Components
{
    public const KINDS = ['plugin.delete', 'theme.delete', 'plugin.install', 'theme.install'];
    public const MODES = [
        'plugin.delete' => ['delete', 'undo_install'],
        'theme.delete' => ['delete'],
        'plugin.install' => ['wporg', 'restore'],
        'theme.install' => ['restore'],
    ];
    public const MAX_FILES = 100000;
    /** Refusal details of the executors (unsigned "reason" next to the signed E_POLICY / E_DRIFT). */
    public const DETAILS = ['connector_self', 'theme_active', 'theme_parent', 'network_active', 'not_installed', 'version_differs',
        'already_installed', 'copy_missing', 'copy_used', 'copy_expired', 'install_unknown', 'install_expired', 'layout', 'files_digest',
        'unsupported_component', 'copy_too_large'];

    private const SLUG = '/\A[a-z0-9][a-z0-9_-]{0,99}\z/';
    private const PLUGIN = '#\Aplugin:([A-Za-z0-9][A-Za-z0-9._-]{0,99})/[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.php\z#';
    private const THEME = '#\Atheme:[A-Za-z0-9][A-Za-z0-9._-]{0,99}\z#';

    /** @param array<string,mixed> $o */
    public static function delete(string $opKind, array $o): string
    {
        self::checkDelete($opKind, $o);
        return Json::canonical($o);
    }

    /** @return array<string,mixed> */
    public static function parseDelete(string $opKind, string $body): array
    {
        $b = self::object($body);
        self::checkDelete($opKind, $b);
        return $b;
    }

    /**
     * @param array<string,mixed> $o
     * @param string[] $allowedOrigins package origins of the build profile (Bodies::WPORG_ORIGIN, dev: Bodies::DEV_ORIGIN)
     */
    public static function install(string $opKind, array $o, array $allowedOrigins = [Bodies::WPORG_ORIGIN]): string
    {
        self::checkInstall($opKind, $o, $allowedOrigins);
        return Json::canonical($o);
    }

    /** @param string[] $allowedOrigins @return array<string,mixed> */
    public static function parseInstall(string $opKind, string $body, array $allowedOrigins): array
    {
        $b = self::object($body);
        self::checkInstall($opKind, $b, $allowedOrigins);
        return $b;
    }

    /**
     * Digest of a package's file list: hex SHA-256 of the canonical JSON object {relative path: lower-case hex SHA-256}
     * (keys sorted by Json::canonical). Paths are relative to the plugin directory, "/" separated, no "..", no leading "/".
     * @param array<string,string> $files
     */
    public static function filesDigest(array $files): string
    {
        if ($files === [] || count($files) > self::MAX_FILES) {
            throw new ProtocolException('files: 1..' . self::MAX_FILES);
        }
        foreach ($files as $path => $sha) {
            if (!self::isRelPath((string) $path) || !is_string($sha) || preg_match('/\A[0-9a-f]{64}\z/', $sha) !== 1) {
                throw new ProtocolException('files: bad path or hash');
            }
        }
        return hash('sha256', Json::canonical((object) $files));
    }

    /**
     * Connector 0.8.3: the copy reference B records before it sends a delete (SLICE-11 §2.2, lost answer). A restore body
     * may carry it as copy_sha256 instead of the copy hash of the signed delete receipt: the connector finds the copy by
     * delete_op_id and checks the copy itself (record, files manifest, database index) as for the receipt's hash.
     * = hex SHA-256 of the canonical JSON {"component","delete_op_id","expect_version","format":"NWP-COPY-REF/1"}.
     */
    public static function copyRef(string $component, string $deleteOpId, string $expectVersion): string
    {
        return hash('sha256', Json::canonical([
            'component' => $component, 'delete_op_id' => $deleteOpId, 'expect_version' => $expectVersion, 'format' => 'NWP-COPY-REF/1',
        ]));
    }

    /** A relative path inside a package: printable, "/"-separated segments, none empty, ".", ".." or hidden-traversal. */
    public static function isRelPath(string $p): bool
    {
        if ($p === '' || strlen($p) > 1024 || preg_match('/[\x00-\x1f\x7f\\\\]/', $p) === 1 || $p[0] === '/' || substr($p, -1) === '/') {
            return false;
        }
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        return preg_match('//u', $p) === 1;
    }

    public static function isSlug(string $s): bool
    {
        return preg_match(self::SLUG, $s) === 1;
    }

    /** "plugin:<dir>/<file>.php" (own directory) or "theme:<stylesheet>"; returns [type, dir] or null. @return array{0:string,1:string}|null */
    public static function parts(string $component): ?array
    {
        if (strlen($component) <= 210 && preg_match(self::PLUGIN, $component, $m) === 1 && strpos($component, '..') === false) {
            return ['plugin', $m[1]];
        }
        if (preg_match(self::THEME, $component) === 1 && strpos($component, '..') === false) {
            return ['theme', substr($component, 6)];
        }
        return null;
    }

    /* ------------------------------------------------------------- checks */

    /** @param array<string,mixed> $b */
    private static function checkDelete(string $opKind, array $b): void
    {
        if ($opKind !== 'plugin.delete' && $opKind !== 'theme.delete') {
            throw new ProtocolException('op_kind: plugin.delete or theme.delete');
        }
        $mode = $b['mode'] ?? null;
        if (!is_string($mode) || !in_array($mode, self::MODES[$opKind], true)) {
            throw new ProtocolException('mode: ' . implode(' | ', self::MODES[$opKind]));
        }
        self::keys($b, $mode === 'delete' ? ['component', 'expect_version', 'mode', 'plan_id'] : ['component', 'install_op_id', 'mode', 'plan_id']);
        self::planId($b);
        self::component($opKind, $b['component']);
        if ($mode === 'delete') {
            if (!is_string($b['expect_version']) || !Bodies::isVersion($b['expect_version'])) {
                throw new ProtocolException('expect_version: bad syntax');
            }
        } elseif (!is_string($b['install_op_id']) || !Uuid::isCanonical($b['install_op_id'])) {
            throw new ProtocolException('install_op_id: uuid');
        }
    }

    /** @param array<string,mixed> $b @param string[] $origins */
    private static function checkInstall(string $opKind, array $b, array $origins): void
    {
        if ($opKind !== 'plugin.install' && $opKind !== 'theme.install') {
            throw new ProtocolException('op_kind: plugin.install or theme.install');
        }
        $mode = $b['mode'] ?? null;
        if (!is_string($mode) || !in_array($mode, self::MODES[$opKind], true)) {
            throw new ProtocolException('mode: ' . implode(' | ', self::MODES[$opKind]));
        }
        if ($mode === 'restore') {
            self::keys($b, ['component', 'copy_sha256', 'delete_op_id', 'mode', 'plan_id']);
            self::planId($b);
            self::component($opKind, $b['component']);
            self::hex($b, 'copy_sha256');
            if (!is_string($b['delete_op_id']) || !Uuid::isCanonical($b['delete_op_id'])) {
                throw new ProtocolException('delete_op_id: uuid');
            }
            return;
        }
        self::keys($b, ['activate', 'files', 'mode', 'package_sha256', 'package_url', 'plan_id', 'size', 'slug', 'source', 'version']);
        self::planId($b);
        if (!is_bool($b['activate'])) {
            throw new ProtocolException('activate: boolean');
        }
        if (!is_string($b['slug']) || !self::isSlug($b['slug'])) {
            throw new ProtocolException('slug: ^[a-z0-9][a-z0-9_-]{0,99}$');
        }
        if (!is_string($b['version']) || !Bodies::isVersion($b['version'])) {
            throw new ProtocolException('version: bad syntax');
        }
        self::hex($b, 'package_sha256');
        if (!is_int($b['size']) || $b['size'] < 1 || $b['size'] > Bodies::MAX_PACKAGE) {
            throw new ProtocolException('size: 1 .. ' . intdiv(Bodies::MAX_PACKAGE, 1048576) . ' MiB');
        }
        $f = $b['files'];
        if (!is_array($f)) {
            throw new ProtocolException('files: object');
        }
        self::keys($f, ['count', 'sha256']);
        if (!is_int($f['count']) || $f['count'] < 1 || $f['count'] > self::MAX_FILES) {
            throw new ProtocolException('files.count: 1..' . self::MAX_FILES);
        }
        self::hex($f, 'sha256');
        if (!is_string($b['package_url']) || !is_string($b['source'])) {
            throw new ProtocolException('package_url, source: strings');
        }
        $origin = Bodies::packageOrigin($b['package_url'], $origins);
        if ($origin === null) {
            throw new ProtocolException('package_url: host not allowed by this build profile');
        }
        if ((Bodies::SOURCES[$origin] ?? null) !== $b['source']) {
            throw new ProtocolException('source does not match package_url');
        }
        // wordpress.org: exactly the plugin download of this slug (https://downloads.wordpress.org/plugin/<slug>[.<version>].zip)
        $path = (string) substr($b['package_url'], strlen($origin));
        $re = $origin === Bodies::WPORG_ORIGIN ? '#\A/plugin/' . preg_quote($b['slug'], '#') . '(\.[0-9A-Za-z.+_~-]{1,64})?\.zip\z#' : '#\A/' . preg_quote($b['slug'], '#') . '\.[0-9A-Za-z.+_~-]{1,64}\.zip\z#';
        if (preg_match($re, $path) !== 1) {
            throw new ProtocolException('package_url: not the download of this plugin');
        }
    }

    /** @param mixed $c */
    private static function component(string $opKind, $c): void
    {
        $want = strpos($opKind, 'plugin.') === 0 ? 'plugin' : 'theme';
        $p = is_string($c) ? self::parts($c) : null;
        if ($p === null || $p[0] !== $want) {
            throw new ProtocolException('component does not fit op_kind');
        }
    }

    /** @param array<string,mixed> $b */
    private static function planId(array $b): void
    {
        if (!is_string($b['plan_id']) || !Bodies::isPlanId($b['plan_id'])) {
            throw new ProtocolException('plan_id: plan_<uuid>');
        }
    }

    /** @param array<string,mixed> $b */
    private static function hex(array $b, string $k): void
    {
        if (!is_string($b[$k]) || preg_match('/\A[0-9a-f]{64}\z/', $b[$k]) !== 1) {
            throw new ProtocolException($k . ': 64 lower-case hex');
        }
    }

    /** @param array<string,mixed> $b @param string[] $required */
    private static function keys(array $b, array $required): void
    {
        foreach ($required as $k) {
            if (!array_key_exists($k, $b)) {
                throw new ProtocolException('missing ' . $k);
            }
        }
        foreach (array_keys($b) as $k) {
            if (!in_array($k, $required, true)) {
                throw new ProtocolException('unknown field ' . $k);
            }
        }
    }

    /** @return array<string,mixed> */
    private static function object(string $body): array
    {
        if (strlen($body) > 4096) {
            throw new ProtocolException('body: too large');
        }
        $v = Json::decode($body, 4);
        if (!($v instanceof \stdClass)) {
            throw new ProtocolException('body: JSON object');
        }
        return self::arr($v);
    }

    /** @return array<string,mixed> */
    private static function arr(\stdClass $o): array
    {
        $out = [];
        foreach (get_object_vars($o) as $k => $v) {
            if ($v instanceof \stdClass) {
                $v = self::arr($v);
            } elseif (is_array($v)) {
                throw new ProtocolException('body: no lists');
            }
            $out[$k] = $v;
        }
        return $out;
    }
}
