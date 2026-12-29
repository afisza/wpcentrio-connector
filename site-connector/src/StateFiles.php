<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * State file and key file of SECURITY_ARCHITECTURE §4.7.
 *
 * Location, chosen once at "Connect" and kept in the pairing/state option:
 *  - outside_webroot: a hidden directory next to the WordPress directory when
 *    that place is writable and not below DOCUMENT_ROOT;
 *  - in_wp_content: {uploads}/{slug}-private/ with .htaccess deny and index.php;
 *  - none: the host allows neither; keys then live in a non-autoloaded option
 *    and there is no rewind protection (shown in wp-admin and in diagnose).
 * Files are PHP files that exit first, mode 0600, written atomically.
 * Keys are not encrypted with the wp-config.php salts (§4.7).
 */
final class StateFiles
{
    public const OUTSIDE = 'outside_webroot';
    public const IN_CONTENT = 'in_wp_content';
    public const NONE = 'none';

    private const HEAD = "<?php exit; ?>\n";

    private string $mode;
    private string $dir;

    public function __construct(string $mode, string $dir)
    {
        $this->mode = in_array($mode, [self::OUTSIDE, self::IN_CONTENT], true) && $dir !== '' ? $mode : self::NONE;
        $this->dir = $this->mode === self::NONE ? '' : $dir;
    }

    /** @return array{0:string,1:string} [mode, dir] */
    public static function choose(): array
    {
        global $wpdb;
        $slug = Config::slug();
        $suffix = substr(hash('sha256', ABSPATH . '|' . DB_NAME . '|' . $wpdb->prefix), 0, 12);
        $abs = rtrim(ABSPATH, '/\\');
        $parent = dirname($abs);
        $docroot = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) && $_SERVER['DOCUMENT_ROOT'] !== ''
            ? @realpath($_SERVER['DOCUMENT_ROOT']) : false;
        $realParent = @realpath($parent);
        if ($docroot !== false && $realParent !== false && @is_dir($realParent) && @is_writable($realParent)
            && strpos($realParent . '/', rtrim($docroot, '/') . '/') !== 0) {
            $dir = $realParent . '/.' . $slug . '-' . $suffix;
            if (self::prepare($dir, false)) {
                return [self::OUTSIDE, $dir];
            }
        }
        $up = wp_upload_dir(null, false);
        if (empty($up['error']) && !empty($up['basedir'])) {
            $dir = rtrim($up['basedir'], '/\\') . '/' . $slug . '-private';
            if (self::prepare($dir, true)) {
                return [self::IN_CONTENT, $dir];
            }
        }
        return [self::NONE, ''];
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function dir(): string
    {
        return $this->dir;
    }

    /** @param array<string,mixed> $keys */
    public function writeKeys(array $keys): bool
    {
        if ($this->mode === self::NONE) {
            return update_option(Config::key('keys'), base64_encode((string) wp_json_encode($keys)), false)
                || get_option(Config::key('keys')) === base64_encode((string) wp_json_encode($keys));
        }
        return $this->write('keys.php', $keys);
    }

    /** @return array<string,mixed>|null */
    public function readKeys(): ?array
    {
        if ($this->mode === self::NONE) {
            $raw = get_option(Config::key('keys'));
            return is_string($raw) ? self::decode(base64_decode($raw, true)) : null;
        }
        return $this->read('keys.php');
    }

    /** @param array<string,mixed> $state */
    public function writeState(array $state): bool
    {
        return $this->mode === self::NONE ? true : $this->write('state.php', $state);
    }

    /** @return array<string,mixed>|null null = no file (no rewind protection) */
    public function readState(): ?array
    {
        return $this->mode === self::NONE ? null : $this->read('state.php');
    }

    /** Remove keys and state, files and directory (unpair, cancel). */
    public function wipe(): void
    {
        delete_option(Config::key('keys'));
        if ($this->mode === self::NONE) {
            return;
        }
        PrivateArea::wipeAt($this->dir);
        // .DS_Store / Thumbs.db: written by desktop file managers, would keep the directory from being removed.
        // A failed restore undo keeps jobs/ and restore-quarantine/ (site files, for a person), and the security quarantine
        // (SLICE-4, sec-quarantine/: files moved out of the site, 90 days, never removed by unpair/uninstall) always stays:
        // then the guard files stay too.
        // A security quarantine that never held a file (only its guard files) does not keep the directory.
        $sq = $this->dir . '/' . SecQuarantine::DIR;
        if (is_dir($sq) && array_diff((array) @scandir($sq), ['.', '..', 'index.php', '.htaccess']) === []) {
            @unlink($sq . '/index.php');
            @unlink($sq . '/.htaccess');
            @rmdir($sq);
        }
        $kept = is_dir($this->dir . '/jobs') || is_dir($this->dir . '/restore-quarantine') || is_dir($sq);
        foreach (['keys.php', 'state.php', 'index.php', '.htaccess', '.DS_Store', 'Thumbs.db'] as $f) {
            if ($kept && in_array($f, ['index.php', '.htaccess'], true)) {
                continue;
            }
            $p = $this->dir . '/' . $f;
            if (is_file($p)) {
                if (in_array($f, ['keys.php', 'state.php'], true)) {
                    // Overwrite before unlinking; best effort on journaling file systems.
                    @file_put_contents($p, str_repeat("\0", (int) @filesize($p)));
                }
                @unlink($p);
            }
        }
        @rmdir($this->dir);
    }

    private static function prepare(string $dir, bool $inWebRoot): bool
    {
        if (!is_dir($dir) && !@mkdir($dir, 0700, true)) {
            return false;
        }
        @chmod($dir, 0700);
        if ($inWebRoot) {
            $ok = @file_put_contents($dir . '/.htaccess', "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n") !== false;
            $ok = $ok && @file_put_contents($dir . '/index.php', "<?php\nexit;\n") !== false;
            if (!$ok) {
                return false;
            }
        }
        $probe = $dir . '/.probe-' . bin2hex(random_bytes(4));
        if (@file_put_contents($probe, 'x') !== 1) {
            return false;
        }
        @unlink($probe);
        return true;
    }

    /** @param array<string,mixed> $data */
    private function write(string $name, array $data): bool
    {
        if (!is_dir($this->dir) && !self::prepare($this->dir, $this->mode === self::IN_CONTENT)) {
            return false;
        }
        $json = wp_json_encode($data);
        if (!is_string($json)) {
            return false;
        }
        $tmp = $this->dir . '/.' . $name . '.' . bin2hex(random_bytes(6));
        $old = umask(077);
        $ok = @file_put_contents($tmp, self::HEAD . base64_encode($json) . "\n", LOCK_EX) !== false;
        umask($old);
        if (!$ok) {
            @unlink($tmp);
            return false;
        }
        @chmod($tmp, 0600);
        if (!@rename($tmp, $this->dir . '/' . $name)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    /** @return array<string,mixed>|null */
    private function read(string $name): ?array
    {
        $p = $this->dir . '/' . $name;
        if (!is_file($p)) {
            return null;
        }
        $raw = @file_get_contents($p);
        if (!is_string($raw) || strncmp($raw, self::HEAD, strlen(self::HEAD)) !== 0) {
            return null;
        }
        return self::decode(base64_decode(trim(substr($raw, strlen(self::HEAD))), true));
    }

    /**
     * @param string|false $json
     * @return array<string,mixed>|null
     */
    private static function decode($json): ?array
    {
        if (!is_string($json)) {
            return null;
        }
        $v = json_decode($json, true);
        return is_array($v) ? $v : null;
    }
}
