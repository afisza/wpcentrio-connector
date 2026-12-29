<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\CoreUpdate as CoreRules;

/**
 * The WordPress core file set of this site (SLICE-2B §1): wp-admin/, wp-includes/ and the files directly in ABSPATH
 * (*.php except wp-config.php, license.txt, readme.html). wp-content/ is never part of it.
 */
final class CoreFiles
{
    public const DIRS = ['wp-admin', 'wp-includes'];
    public const ROOT_EXTRA = ['license.txt', 'readme.html'];

    /** ABSPATH without the trailing slash, with "/" separators. */
    public static function root(): string
    {
        return rtrim(str_replace('\\', '/', ABSPATH), '/');
    }

    /**
     * $wp_version and $wp_db_version of a version.php, read as text (never included: the running request keeps the
     * values it loaded with, and the file may be newer). @return array{version:string,db_version:int}|null
     */
    public static function versionOf(string $file): ?array
    {
        $src = @file_get_contents($file, false, null, 0, 65536);
        if (!is_string($src) || preg_match('/^\$wp_version\s*=\s*\'([0-9A-Za-z.+_-]{1,64})\'\s*;/m', $src, $v) !== 1
            || preg_match('/^\$wp_db_version\s*=\s*([0-9]{1,10})\s*;/m', $src, $d) !== 1) {
            return null;
        }
        return ['version' => $v[1], 'db_version' => (int) $d[1]];
    }

    /**
     * Relative paths of the core file set present under $root, sorted. null when a core directory is missing, holds a
     * symbolic link or an unreadable entry. @return string[]|null
     */
    public static function present(string $root): ?array
    {
        $out = [];
        foreach (self::DIRS as $d) {
            $list = Fs::files($root . '/' . $d);
            if ($list === null) {
                return null;
            }
            foreach ($list as $rel) {
                $out[] = $d . '/' . $rel;
            }
        }
        foreach (@scandir($root) ?: [] as $e) {
            $p = $root . '/' . $e;
            if ($e === '.' || $e === '..' || is_link($p) || !is_file($p)) {
                continue;
            }
            if ((substr($e, -4) === '.php' && $e !== CoreRules::CONFIG_FILE) || in_array($e, self::ROOT_EXTRA, true)) {
                $out[] = $e;
            }
        }
        sort($out, SORT_STRING);
        foreach ($out as $p) {
            if (!CoreRules::isCorePath($p)) {
                return null;
            }
        }
        return $out;
    }

    /** @param string[] $paths @return array<string,string>|null path => sha256 hex (null when a file is missing) */
    public static function hashes(string $root, array $paths): ?array
    {
        $out = [];
        foreach ($paths as $p) {
            $f = $root . '/' . $p;
            if (!is_file($f) || is_link($f)) {
                return null;
            }
            $h = hash_file('sha256', $f);
            if (!is_string($h)) {
                return null;
            }
            $out[$p] = $h;
        }
        return $out;
    }

    /**
     * A writable working directory on the same file system as ABSPATH, so that swapping a core directory is a rename:
     * the private state area when it is on the same device, else wp-content/upgrade/ (where WordPress unpacks its own
     * updates), with an index.php and a deny-all .htaccess.
     */
    public static function workDir(PrivateArea $area, string $opId): string
    {
        $root = self::root();
        $tmp = $area->sub('tmp');
        $dev = @stat($root);
        $tdev = @stat($tmp);
        $base = is_array($dev) && is_array($tdev) && $dev['dev'] === $tdev['dev'] ? $tmp : rtrim(str_replace('\\', '/', WP_CONTENT_DIR), '/') . '/upgrade';
        if (!Fs::mkdir($base, 0755)) {
            throw new Refuse('E_ENV', 'no writable working directory next to WordPress');
        }
        if (substr($base, -8) === '/upgrade') {
            if (!is_file($base . '/index.php')) {
                @file_put_contents($base . '/index.php', "<?php\n// Silence is golden.\n");
            }
            if (!is_file($base . '/.htaccess')) {
                @file_put_contents($base . '/.htaccess', "Require all denied\nDeny from all\n");
            }
        }
        $dir = $base . '/' . Config::key('core') . '-' . substr(hash('sha256', $opId), 0, 16);
        Fs::rmTree($dir);
        if (!Fs::mkdir($dir, 0755)) {
            throw new Refuse('E_ENV', 'cannot create the working directory');
        }
        return $dir;
    }

    /** OPcache of every core file. */
    public static function opcacheInvalidate(string $root): void
    {
        foreach (self::DIRS as $d) {
            Fs::opcacheInvalidate($root . '/' . $d);
        }
        if (function_exists('opcache_invalidate') && !Fs::disabled('opcache_invalidate')) {
            foreach (glob($root . '/*.php') ?: [] as $f) {
                @opcache_invalidate($f, true);
            }
        }
    }
}
