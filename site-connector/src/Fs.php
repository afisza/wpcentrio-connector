<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/** Small file helpers (no WordPress). Never follows symbolic links when deleting. */
final class Fs
{
    public const HEAD = "<?php exit; ?>\n";

    /** Remove a file or a directory tree; a symbolic link is removed, not followed. */
    public static function rmTree(string $path): bool
    {
        if (is_link($path) || is_file($path)) {
            return @unlink($path);
        }
        if (!is_dir($path)) {
            return true;
        }
        $ok = true;
        foreach (scandir($path) ?: [] as $e) {
            if ($e !== '.' && $e !== '..') {
                $ok = self::rmTree($path . '/' . $e) && $ok;
            }
        }
        return @rmdir($path) && $ok;
    }

    public static function mkdir(string $dir, int $mode = 0700): bool
    {
        if (is_dir($dir)) {
            return true;
        }
        $old = umask(0);
        $ok = @mkdir($dir, $mode, true);
        umask($old);
        return $ok || is_dir($dir);
    }

    /**
     * Regular files below $dir, relative paths with "/", sorted by byte value.
     * @return string[]|null null when a symbolic link or an unreadable entry is found
     */
    public static function files(string $dir): ?array
    {
        if (!is_dir($dir) || is_link($dir)) {
            return null;
        }
        $out = [];
        $stack = [''];
        while ($stack !== []) {
            $rel = array_pop($stack);
            $abs = $rel === '' ? $dir : $dir . '/' . $rel;
            $list = @scandir($abs);
            if ($list === false) {
                return null;
            }
            foreach ($list as $e) {
                if ($e === '.' || $e === '..') {
                    continue;
                }
                $r = $rel === '' ? $e : $rel . '/' . $e;
                $p = $dir . '/' . $r;
                if (is_link($p)) {
                    return null;
                }
                if (is_dir($p)) {
                    $stack[] = $r;
                } elseif (is_file($p)) {
                    $out[] = $r;
                } else {
                    return null;
                }
            }
        }
        sort($out, SORT_STRING);
        return $out;
    }

    /** Total size in bytes of the regular files below $dir (0 when unreadable). */
    public static function size(string $dir): int
    {
        $n = 0;
        foreach (self::files($dir) ?? [] as $r) {
            $n += (int) @filesize($dir . '/' . $r);
        }
        return $n;
    }

    /** PHP file that exits first, JSON inside base64 (same format as StateFiles), written atomically, mode 0600. */
    public static function writeRecord(string $file, array $data): bool
    {
        $json = json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json) || !self::mkdir(dirname($file))) {
            return false;
        }
        $tmp = dirname($file) . '/.' . basename($file) . '.' . bin2hex(random_bytes(6));
        $old = umask(077);
        $ok = @file_put_contents($tmp, self::HEAD . base64_encode($json) . "\n", LOCK_EX) !== false;
        umask($old);
        if (!$ok || !@rename($tmp, $file)) {
            @unlink($tmp);
            return false;
        }
        @chmod($file, 0600);
        return true;
    }

    /** @return array<string,mixed>|null */
    public static function readRecord(string $file): ?array
    {
        $raw = is_file($file) ? @file_get_contents($file) : false;
        if (!is_string($raw) || strncmp($raw, self::HEAD, strlen(self::HEAD)) !== 0) {
            return null;
        }
        $json = base64_decode(trim(substr($raw, strlen(self::HEAD))), true);
        $v = is_string($json) ? json_decode($json, true) : null;
        return is_array($v) ? $v : null;
    }

    /** Invalidate OPcache for every PHP file below $dir (when the host allows it). */
    public static function opcacheInvalidate(string $dir): int
    {
        if (!function_exists('opcache_invalidate') || self::disabled('opcache_invalidate')) {
            return 0;
        }
        $n = 0;
        foreach (self::files($dir) ?? [] as $r) {
            if (substr($r, -4) === '.php') {
                @opcache_invalidate($dir . '/' . $r, true);
                $n++;
            }
        }
        return $n;
    }

    public static function disabled(string $fn): bool
    {
        $list = array_map('trim', explode(',', (string) ini_get('disable_functions')));
        return in_array($fn, $list, true);
    }
}
