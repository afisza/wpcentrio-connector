<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\SiteAction;

/**
 * SLICE-15 (D75): one constant of wp-config.php. The file is read as PHP tokens, so a define() in a comment or a string is never
 * touched; a constant defined twice or with anything but a plain value is refused (E_CONFLICT config_complex). The new file must
 * parse, replaces the old one in one step, and the old one comes back when the home page stops answering. The content of the
 * file (it holds the database password) and the new keys never leave the site.
 */
final class ConfigFile
{
    private const KEYS = ['AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT'];

    private static function path(): ?string
    {
        $here = ABSPATH . 'wp-config.php';
        if (is_file($here)) {
            return $here;
        }
        $up = dirname(ABSPATH) . '/wp-config.php';   // as wp-load.php looks for it
        return is_file($up) && !is_file(dirname(ABSPATH) . '/wp-settings.php') ? $up : null;
    }

    public static function editable(): bool
    {
        $p = self::path();
        return $p !== null && !is_link($p) && is_writable($p) && is_writable(dirname($p)) && !(defined('DISALLOW_FILE_MODS') && DISALLOW_FILE_MODS);
    }

    /** Every key is set, none is the text of the sample file, all differ. */
    public static function keysOk(): bool
    {
        $seen = [];
        foreach (self::KEYS as $k) {
            $v = defined($k) ? (string) constant($k) : '';
            if (strlen($v) < 32 || stripos($v, 'put your unique phrase here') !== false) {
                return false;
            }
            $seen[$v] = true;
        }
        return count($seen) === count(self::KEYS);
    }

    /** @param bool|string|null $value @return array<string,mixed> */
    public static function change(string $name, $value): array
    {
        if (!self::editable()) {
            throw new Refuse('E_POLICY', 'config_not_editable', true);
        }
        $path = (string) self::path();
        $old = (string) file_get_contents($path);
        $new = $old;
        if ($name === SiteAction::KEYS) {
            foreach (self::KEYS as $k) {
                // no quote and no backslash in the value, so it stands in a PHP string as it is
                $new = self::set($new, $k, "'" . str_replace(["'", '\\', '"', '$'], ['(', ')', '[', ']'], wp_generate_password(64, true, true)) . "'");
            }
        } else {
            $new = self::set($old, $name, is_bool($value) ? ($value ? 'true' : 'false') : "'" . $value . "'");
        }
        $result = ['action' => $name === SiteAction::KEYS ? 'keys' : $name, 'done' => $new === $old ? 0 : 1, 'left' => 0];
        if ($new === $old) {
            return $result;
        }
        $before = HomeCheck::status();
        self::write($path, $new);
        if (HomeCheck::broke($before)) {
            self::write($path, $old);
            throw new Refuse('E_ENV', 'site_broke_undone', true);
        }
        return $result;
    }

    /** The source with define($name, …) set to the PHP literal $literal; added before wp-settings.php when it is not there. */
    public static function set(string $src, string $name, string $literal): string
    {
        $found = [];
        $settings = null;
        $tokens = self::tokens($src);
        $n = count($tokens);
        for ($i = 0; $i < $n; $i++) {
            [$id, $text, $at] = $tokens[$i];
            if ($id === T_REQUIRE_ONCE || $id === T_REQUIRE) {
                $settings = $at;   // the last require of the file is wp-settings.php
            }
            if ($id !== T_STRING || strcasecmp($text, 'define') !== 0) {
                continue;
            }
            $a = [];
            for ($j = $i + 1; $j < $n && count($a) < 6; $j++) {
                if (!in_array($tokens[$j][0], [T_WHITESPACE, T_COMMENT, T_DOC_COMMENT], true)) {
                    $a[] = $tokens[$j];
                }
            }
            if (count($a) < 5 || $a[0][1] !== '(' || $a[1][0] !== T_CONSTANT_ENCAPSED_STRING || trim($a[1][1], "'\"") !== $name) {
                continue;
            }
            $plain = $a[2][1] === ',' && in_array($a[3][0], [T_STRING, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER], true) && $a[4][1] === ')';
            if (!$plain) {
                throw new Refuse('E_CONFLICT', 'config_complex', true);
            }
            $found[] = [$a[3][2], strlen($a[3][1])];
        }
        if (count($found) > 1) {
            throw new Refuse('E_CONFLICT', 'config_complex', true);
        }
        if ($found !== []) {
            $new = substr_replace($src, $literal, $found[0][0], $found[0][1]);
        } elseif ($settings !== null) {
            $new = substr_replace($src, "define( '" . $name . "', " . $literal . " );\n", $settings, 0);
        } else {
            throw new Refuse('E_CONFLICT', 'config_complex', true);
        }
        self::tokens($new);   // still PHP
        return $new;
    }

    /** @return array<int,array{0:int,1:string,2:int}> [id, text, byte offset] */
    private static function tokens(string $src): array
    {
        try {
            $raw = token_get_all($src, TOKEN_PARSE);
        } catch (\Throwable $e) {
            throw new Refuse('E_CONFLICT', 'config_complex', true);
        }
        $out = [];
        $at = 0;
        foreach ($raw as $t) {
            $text = is_array($t) ? $t[1] : $t;
            $out[] = [is_array($t) ? $t[0] : 0, $text, $at];
            $at += strlen($text);
        }
        return $out;
    }

    private static function write(string $path, string $content): void
    {
        $tmp = dirname($path) . '/.wp-config-' . bin2hex(random_bytes(8)) . '.php';
        $mode = fileperms($path) & 0777;
        $ok = @file_put_contents($tmp, $content, LOCK_EX) === strlen($content) && @chmod($tmp, $mode) && @rename($tmp, $path);
        if (!$ok) {
            if (is_file($tmp)) {
                @unlink($tmp);
            }
            throw new Refuse('E_ENV', 'config_not_written', true);
        }
        clearstatcache(true, $path);
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($path, true);
        }
    }
}
