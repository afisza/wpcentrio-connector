<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Grant;

/** A plugin (in its own directory), a theme or WordPress itself ("core:wordpress", SLICE-2B), resolved on this site. */
final class Component
{
    public string $id;
    /** plugin | theme | core */
    public string $type;
    /** plugin file "x/x.php" or theme stylesheet */
    public string $ref;
    /** directory name below the plugins / theme root */
    public string $dirName;
    /** absolute directory of the component */
    public string $dir;

    private function __construct(string $id, string $type, string $ref, string $dirName, string $dir)
    {
        $this->id = $id;
        $this->type = $type;
        $this->ref = $ref;
        $this->dirName = $dirName;
        $this->dir = $dir;
    }

    /**
     * Syntax and scope (E_SCHEMA): plugins in their own directory only, never the connector itself.
     * Existence on the site is checked by installed().
     */
    public static function fromId(string $id): self
    {
        if (!Grant::isComponent($id)) {
            throw new Refuse('E_SCHEMA', 'component syntax');
        }
        [$type, $ref] = Grant::componentParts($id);
        if ($type === 'core') {
            return new self($id, 'core', $ref, '', rtrim(str_replace('\\', '/', ABSPATH), '/'));
        }
        if ($type === 'plugin') {
            if (strpos($ref, '/') === false) {
                throw new Refuse('E_SCHEMA', 'single-file plugins are not supported');
            }
            $dirName = (string) strstr($ref, '/', true);
            if ($dirName === Config::slug()) {
                throw new Refuse('E_SCHEMA', 'the connector never updates itself this way');
            }
            return new self($id, 'plugin', $ref, $dirName, rtrim(str_replace('\\', '/', WP_PLUGIN_DIR), '/') . '/' . $dirName);
        }
        $root = function_exists('get_theme_root') ? get_theme_root($ref) : WP_CONTENT_DIR . '/themes';
        return new self($id, 'theme', $ref, $ref, rtrim(str_replace('\\', '/', (string) $root), '/') . '/' . $ref);
    }

    public function installed(): bool
    {
        if ($this->type === 'core') {
            return is_file($this->dir . '/' . WPINC . '/version.php');
        }
        if (!is_dir($this->dir) || is_link($this->dir)) {
            return false;
        }
        if ($this->type === 'plugin') {
            return is_file(WP_PLUGIN_DIR . '/' . $this->ref);
        }
        return is_file($this->dir . '/style.css');
    }

    /** Version from the file header (no cache). */
    public function version(): string
    {
        if ($this->type === 'core') {
            return (string) (CoreFiles::versionOf($this->dir . '/' . WPINC . '/version.php')['version'] ?? '');
        }
        if ($this->type === 'plugin') {
            if (!function_exists('get_plugin_data')) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            $d = get_plugin_data(WP_PLUGIN_DIR . '/' . $this->ref, false, false);
            return (string) ($d['Version'] ?? '');
        }
        $d = get_file_data($this->dir . '/style.css', ['Version' => 'Version']);
        return (string) ($d['Version'] ?? '');
    }

    public function active(): bool
    {
        if ($this->type === 'core') {
            return true;
        }
        if ($this->type === 'plugin') {
            if (!function_exists('is_plugin_active')) {
                require_once ABSPATH . 'wp-admin/includes/plugin.php';
            }
            return is_plugin_active($this->ref);
        }
        return get_stylesheet() === $this->ref || get_template() === $this->ref;
    }

    /** Make sure an active plugin stays in active_plugins without running its activation code. */
    public function keepActive(): void
    {
        $list = self::activePlugins();
        if ($this->type !== 'plugin' || in_array($this->ref, $list, true)) {
            return;
        }
        $list[] = $this->ref;
        sort($list);
        update_option('active_plugins', $list);
    }

    /**
     * active_plugins as stored. get_option() may answer with less: the guard leaves plugins out of a rollback request, and
     * some plugins switch others off for single pages; such a list written back would deactivate them for good.
     *
     * @return string[]
     */
    public static function activePlugins(): array
    {
        $list = maybe_unserialize(WpStore::rawOption('active_plugins'));
        return is_array($list) ? array_values(array_unique(array_map('strval', $list))) : [];
    }

    /** Clear WordPress' caches of plugin and theme headers after files changed. */
    public function forgetCaches(): void
    {
        if ($this->type === 'core') {
            wp_cache_flush();
            delete_site_transient('update_core');
            return;
        }
        if ($this->type === 'plugin') {
            if (function_exists('wp_clean_plugins_cache')) {
                wp_clean_plugins_cache(false);
            }
        } elseif (function_exists('wp_clean_themes_cache')) {
            wp_clean_themes_cache(false);
        }
    }
}
