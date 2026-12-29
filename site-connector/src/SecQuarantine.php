<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Security quarantine of the private area (SLICE-4 §4.4): <private>/sec-quarantine/<qid>/<sha256>.bin (mode 0400) with
 * record.php (original path, mode, uid/gid, mtime, ctime, size, SHA-256, finding, scan, op, time) written before the move,
 * and a deny .htaccess + empty index.php in every directory. Not one of PrivateArea::SUBDIRS: no housekeeping, unpair or
 * uninstall removes it (kept 90 days; deletion only by quarantine.purge, R4, not built). Nothing is ever deleted here:
 * quarantine moves files in, restore moves them back and marks the record.
 *
 * Never-move list (E_POLICY; KB: moving these whole breaks the site or the hosting account): paths outside ABSPATH,
 * symbolic links, the connector's own plugin directory and private area, any wp-config.php, every .user.ini / php.ini,
 * the root .htaccess and index.php, any theme's functions.php, files of the active theme and its parent, drop-ins unless a
 * strong content rule of the same scan matched them and no installed plugin ships that drop-in, and every current
 * auto_prepend_file / auto_append_file target (ini_get, root .user.ini/php.ini/.htaccess, the file's own directory, the scan).
 */
final class SecQuarantine
{
    public const DIR = 'sec-quarantine';
    public const EVIDENCE_FILE = 262144;
    public const EVIDENCE_TOTAL = 1048576;

    public static function root(PrivateArea $pa): string
    {
        $d = $pa->dir() . '/' . self::DIR;
        if (!is_dir($d)) {
            Fs::mkdir($d);
        }
        self::guard($d);
        return $d;
    }

    /** Deny rule + empty index.php in a quarantine directory. */
    public static function guard(string $dir): void
    {
        if (!is_file($dir . '/.htaccess')) {
            @file_put_contents($dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        }
        if (!is_file($dir . '/index.php')) {
            @file_put_contents($dir . '/index.php', "<?php\nexit;\n");
        }
    }

    public static function wpRoot(): string
    {
        return rtrim(str_replace('\\', '/', (string) realpath(ABSPATH)), '/');
    }

    /** Path of $abs relative to the root, '' when outside. */
    public static function relOf(string $abs): string
    {
        $root = self::wpRoot();
        $r = realpath($abs);
        if ($r === false) {
            return '';
        }
        $r = rtrim(str_replace('\\', '/', $r), '/');
        return strncmp($r . '/', $root . '/', strlen($root) + 1) === 0 ? ltrim(substr($r, strlen($root)), '/') : '';
    }

    private static function under(string $rel, string $dir): bool
    {
        return $dir !== '' && ($rel === $dir || strncmp($rel, $dir . '/', strlen($dir) + 1) === 0);
    }

    /**
     * Context of the never-move checks (computed once per command).
     * @param array<string,mixed>|null $scanJob the scan job of the body's scan_id (strong drop-ins, prepend targets), if kept
     * @return array<string,mixed>
     */
    public static function context(PrivateArea $pa, ?array $scanJob): array
    {
        $own = [];
        foreach ([$pa->dir(), dirname(Config::pluginFile())] as $d) {
            $r = self::relOf($d);
            if ($r !== '') {
                $own[] = $r;
            }
        }
        $themes = self::relOf(function_exists('get_theme_root') ? get_theme_root() : WP_CONTENT_DIR . '/themes');
        $active = [];
        foreach ([function_exists('get_stylesheet_directory') ? get_stylesheet_directory() : '', function_exists('get_template_directory') ? get_template_directory() : ''] as $d) {
            $r = $d !== '' ? self::relOf($d) : '';
            if ($r !== '') {
                $active[] = $r;
            }
        }
        $targets = [];
        $root = self::wpRoot();
        foreach (['auto_prepend_file', 'auto_append_file'] as $ini) {
            $v = (string) ini_get($ini);
            if ($v !== '' && strtolower($v) !== 'none') {
                $targets[] = ScanEngine::relTarget($v, '', $root);
            }
        }
        foreach (['.user.ini' => 'ini', 'php.ini' => 'ini', '.htaccess' => 'htaccess'] as $f => $subject) {
            $data = is_file($root . '/' . $f) ? (string) @file_get_contents($root . '/' . $f, false, null, 0, 1048576) : '';
            foreach (ScanEngine::prependTargets($data, $subject, $f, $root) as $t) {
                $targets[] = $t;
            }
        }
        $strongDropins = [];
        $shippers = [];
        if ($scanJob !== null) {
            foreach ((array) (((array) $scanJob['cur'])['prepend'] ?? []) as $t) {
                $targets[] = (string) $t;
            }
            $strongDropins = array_values((array) (((array) $scanJob['cur'])['strong_dropins'] ?? []));
            $shippers = (array) (((array) $scanJob['params'])['dropins'] ?? []);
        }
        return ['own' => $own, 'themes' => $themes, 'active' => $active, 'targets' => array_values(array_unique($targets)),
            'content' => self::relOf(WP_CONTENT_DIR), 'strong_dropins' => $strongDropins, 'shippers' => $shippers];
    }

    /** Why a path must not be moved (E_POLICY), or null. @param array<string,mixed> $ctx */
    public static function policy(string $rel, array $ctx): ?string
    {
        $base = basename($rel);
        foreach ((array) $ctx['own'] as $o) {
            if (self::under($rel, (string) $o)) {
                return 'connector file or private area';
            }
        }
        if (strtolower($base) === 'wp-config.php') {
            return 'wp-config.php';
        }
        if ($base === '.user.ini' || strtolower($base) === 'php.ini') {
            return 'php configuration file';
        }
        if ($rel === '.htaccess' || $rel === 'index.php') {
            return 'root ' . $base;
        }
        $themes = (string) $ctx['themes'];
        if ($themes !== '' && self::under($rel, $themes) && $base === 'functions.php') {
            return 'functions.php of a theme';
        }
        foreach ((array) $ctx['active'] as $a) {
            if (self::under($rel, (string) $a)) {
                return 'file of the active theme (switch the theme first)';
            }
        }
        if ((string) $ctx['content'] !== '' && dirname($rel) === (string) $ctx['content'] && in_array($base, ScanEngine::DROPINS, true)) {
            $shipped = (array) ($ctx['shippers'][$base] ?? []);
            if (!in_array($rel, (array) $ctx['strong_dropins'], true) || $shipped !== []) {
                return 'drop-in without a strong marker of this scan, or shipped by a plugin';
            }
        }
        if (in_array($rel, (array) $ctx['targets'], true)) {
            return 'target of auto_prepend_file/auto_append_file (remove the directive first)';
        }
        return null;
    }

    /** Prepend/append targets named in the .user.ini / .htaccess of a file's own directory (and its parents up to the root). @return string[] */
    public static function localTargets(string $rel): array
    {
        $root = self::wpRoot();
        $out = [];
        $dir = dirname($rel);
        while ($dir !== '.' && $dir !== '' && $dir !== '/') {
            foreach (['.user.ini' => 'ini', 'php.ini' => 'ini', '.htaccess' => 'htaccess'] as $f => $subject) {
                $p = $root . '/' . $dir . '/' . $f;
                if (is_file($p)) {
                    foreach (ScanEngine::prependTargets((string) @file_get_contents($p, false, null, 0, 1048576), $subject, $dir . '/' . $f, $root) as $t) {
                        $out[] = $t;
                    }
                }
            }
            $dir = dirname($dir);
        }
        return $out;
    }

    /** Record of a quarantined file. @return array<string,mixed>|null */
    public static function record(PrivateArea $pa, string $qid): ?array
    {
        $d = $pa->dir() . '/' . self::DIR . '/' . $qid;
        return is_dir($d) ? Fs::readRecord($d . '/record.php') : null;
    }

    public static function saveRecord(PrivateArea $pa, string $qid, array $rec): bool
    {
        return Fs::writeRecord($pa->dir() . '/' . self::DIR . '/' . $qid . '/record.php', $rec);
    }
}
