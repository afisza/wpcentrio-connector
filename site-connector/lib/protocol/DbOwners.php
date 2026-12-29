<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Catalog of database owners (SLICE-5 §2, SLICE-5-INTERFACES §2), format "db-owners/1", file protocol/db-owners.json:
 *
 *   {"format":"db-owners/1","version":"1.0.0","released_at":"2026-12-07",
 *    "owners":[{"slug":"woocommerce","name":"WooCommerce","tables":["wc_","woocommerce_"],"options":["woocommerce_","wc_"],
 *               "cron":["woocommerce_","wc_"]},
 *              {"slug":"action-scheduler","name":"Action Scheduler (biblioteka)","tables":["actionscheduler_"],"options":[…],
 *               "cron":[…],"shipped_by":["woocommerce","…"]}, …]}
 *
 *  - slug      wordpress.org slug (= plugin directory), [a-z0-9] then [a-z0-9-], ≤ 100 bytes, unique
 *  - name      display name, 1..200 bytes of UTF-8 without control characters
 *  - tables    table-name prefixes WITHOUT the site's $table_prefix (matched as <site prefix><entry>), [A-Za-z0-9_$], 2..64
 *  - options   option-name prefixes, cron = hook-name prefixes: printable ASCII without spaces, 2..191 bytes
 *  - shipped_by optional: slugs of plugins that ship this library; the owner counts as installed when any of them is
 *  - every list ≤ 100 entries, unique; ≤ 2000 owners
 * Matching: longest prefix wins over all owners; core tables / core options are never owned by a plugin.
 * digest = lower-case hex SHA-256 of Json::canonical(document) (= owners_digest of the db_health body).
 * The labels in the panel say „przypisane po nazwie” (it can be wrong) and „właściciel nieznany” for no match.
 */
final class DbOwners
{
    public const FORMAT = 'db-owners/1';
    public const MAX_OWNERS = 2000;
    public const MAX_LIST = 100;
    public const OWNER_KEYS = ['cron', 'name', 'options', 'slug', 'tables'];

    /** Core tables of a single site (without the prefix); multisite global tables too, never owned by a plugin. */
    public const CORE_TABLES = ['commentmeta', 'comments', 'links', 'options', 'postmeta', 'posts', 'term_relationships', 'term_taxonomy',
        'termmeta', 'terms', 'usermeta', 'users', 'blogmeta', 'blogs', 'blog_versions', 'registration_log', 'signups', 'site', 'sitemeta'];

    /** Core option names (populate_options of WordPress 7.1 and options core writes later). */
    public const CORE_OPTIONS = ['active_plugins', 'admin_email', 'admin_email_lifespan', 'auto_core_update_notified', 'auto_plugin_theme_update_emails',
        'auto_update_core_dev', 'auto_update_core_major', 'auto_update_core_minor', 'auto_update_plugins', 'auto_update_themes', 'avatar_default',
        'avatar_rating', 'blog_charset', 'blog_public', 'blogdescription', 'blogname', 'can_compress_scripts', 'category_base', 'category_children',
        'close_comments_days_old', 'close_comments_for_old_posts', 'comment_max_links', 'comment_moderation', 'comment_order',
        'comment_previously_approved', 'comment_registration', 'comments_notify', 'comments_per_page', 'cron', 'current_theme', 'date_format',
        'db_upgraded', 'db_version', 'default_category', 'default_comment_status', 'default_comments_page', 'default_email_category',
        'default_link_category', 'default_ping_status', 'default_pingback_flag', 'default_post_format', 'default_role', 'dismissed_update_core',
        'disallowed_keys', 'finished_splitting_shared_terms', 'finished_updating_comment_type', 'fresh_site', 'gmt_offset', 'hack_file', 'home',
        'html_type', 'https_detection_errors', 'image_default_align', 'image_default_link_type', 'image_default_size', 'initial_db_version',
        'large_size_h', 'large_size_w', 'link_manager_enabled', 'links_updated_date_format', 'mailserver_login', 'mailserver_pass', 'mailserver_port',
        'mailserver_url', 'medium_large_size_h', 'medium_large_size_w', 'medium_size_h', 'medium_size_w', 'moderation_keys', 'moderation_notify',
        'nav_menu_options', 'page_comments', 'page_for_posts', 'page_on_front', 'permalink_structure', 'ping_sites', 'posts_per_page', 'posts_per_rss',
        'recently_activated', 'recently_edited', 'recovery_keys', 'recovery_mode_email_last_sent', 'require_name_email', 'rewrite_rules',
        'rss_use_excerpt', 'show_avatars', 'show_comments_cookies_opt_in', 'show_on_front', 'sidebars_widgets', 'site_icon', 'site_logo', 'siteurl',
        'start_of_week', 'sticky_posts', 'stylesheet', 'tag_base', 'template', 'theme_switched', 'thread_comments', 'thread_comments_depth',
        'thumbnail_crop', 'thumbnail_size_h', 'thumbnail_size_w', 'time_format', 'timezone_string', 'uninstall_plugins', 'upload_path',
        'upload_url_path', 'uploads_use_yearmonth_folders', 'use_balanceTags', 'use_smilies', 'use_trackback', 'user_count', 'users_can_register',
        'widget_archives', 'widget_block', 'widget_calendar', 'widget_categories', 'widget_custom_html', 'widget_media_audio', 'widget_media_gallery',
        'widget_media_image', 'widget_media_video', 'widget_meta', 'widget_nav_menu', 'widget_pages', 'widget_recent-comments', 'widget_recent-posts',
        'widget_rss', 'widget_search', 'widget_tag_cloud', 'widget_text', 'wp_attachment_pages_enabled', 'wp_calendar_block_has_published_posts',
        'wp_force_deactivated_plugins', 'wp_notes_notify', 'wp_page_for_privacy_policy', 'WPLANG'];
    /** Core option-name prefixes (transients, theme mods). "<site prefix>user_roles" is core too (isCoreOption). */
    public const CORE_OPTION_PREFIXES = ['_site_transient_', '_transient_', 'theme_mods_'];

    /** @var array<int,array<string,mixed>> */
    private array $owners;
    /** @var array<string,array<int,array{0:string,1:int}>> kind => [[prefix, owner index]] sorted by prefix length desc */
    private array $index = ['tables' => [], 'options' => [], 'cron' => []];
    private string $digest;
    private string $version;

    /** @param array<string,mixed> $doc a validated document */
    private function __construct(array $doc)
    {
        $this->owners = array_values($doc['owners']);
        $this->version = (string) $doc['version'];
        $this->digest = self::digest($doc);
        foreach ($this->owners as $i => $o) {
            foreach (['tables', 'options', 'cron'] as $k) {
                foreach ($o[$k] as $p) {
                    $this->index[$k][] = [(string) $p, $i];
                }
            }
        }
        foreach ($this->index as $k => $list) {
            usort($list, static function (array $a, array $b): int {
                return [strlen($b[0]), $a[0], $a[1]] <=> [strlen($a[0]), $b[0], $b[1]];
            });
            $this->index[$k] = $list;
        }
    }

    /** @param array<string,mixed>|\stdClass $doc */
    public static function digest($doc): string
    {
        return hash('sha256', Json::canonical($doc));
    }

    /** Strict check (exact keys, enums, unique slugs); throws ProtocolException. @param array<string,mixed> $doc */
    public static function validate(array $doc): void
    {
        self::exactKeys($doc, ['format', 'owners', 'released_at', 'version'], [], 'owners file');
        if ($doc['format'] !== self::FORMAT) {
            throw new ProtocolException('owners: format must be ' . self::FORMAT);
        }
        if (!is_string($doc['version']) || preg_match('/\A[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\z/', $doc['version']) !== 1) {
            throw new ProtocolException('owners: version X.Y.Z');
        }
        if (!is_string($doc['released_at']) || preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z/', $doc['released_at']) !== 1) {
            throw new ProtocolException('owners: released_at YYYY-MM-DD');
        }
        $owners = $doc['owners'];
        if (!is_array($owners) || $owners === [] || array_keys($owners) !== range(0, count($owners) - 1) || count($owners) > self::MAX_OWNERS) {
            throw new ProtocolException('owners: list of 1..' . self::MAX_OWNERS);
        }
        $slugs = [];
        foreach ($owners as $i => $o) {
            if (!is_array($o)) {
                throw new ProtocolException('owners[' . $i . ']: object');
            }
            self::exactKeys($o, self::OWNER_KEYS, ['shipped_by'], 'owners[' . $i . ']');
            if (!is_string($o['slug']) || !self::isSlug($o['slug'])) {
                throw new ProtocolException('owners[' . $i . ']: slug');
            }
            if (isset($slugs[$o['slug']])) {
                throw new ProtocolException('owners: duplicate slug ' . $o['slug']);
            }
            $slugs[$o['slug']] = true;
            if (!is_string($o['name']) || $o['name'] === '' || strlen($o['name']) > 200 || preg_match('//u', $o['name']) !== 1
                || preg_match('/[\x00-\x1f\x7f]/', $o['name']) === 1) {
                throw new ProtocolException('owners[' . $i . ']: name');
            }
            self::list($o['tables'], '/\A[A-Za-z0-9_$]{2,64}\z/', 'owners[' . $i . '].tables');
            self::list($o['options'], '/\A[\x21-\x7e]{2,191}\z/', 'owners[' . $i . '].options');
            self::list($o['cron'], '/\A[\x21-\x7e]{2,191}\z/', 'owners[' . $i . '].cron');
            if (array_key_exists('shipped_by', $o)) {
                self::list($o['shipped_by'], '/\A[a-z0-9][a-z0-9-]{0,99}\z/', 'owners[' . $i . '].shipped_by');
                if ($o['shipped_by'] === []) {
                    throw new ProtocolException('owners[' . $i . '].shipped_by: not empty (absent = none)');
                }
            }
        }
    }

    /** @param array<string,mixed> $doc */
    public static function fromArray(array $doc): self
    {
        self::validate($doc);
        return new self($doc);
    }

    /** Read and validate a db-owners/1 file. */
    public static function load(string $file): self
    {
        $json = @file_get_contents($file);
        if (!is_string($json)) {
            throw new ProtocolException('owners: cannot read ' . $file);
        }
        $doc = ScanRules::plain(Json::decode($json, 8));
        if (!is_array($doc)) {
            throw new ProtocolException('owners: object');
        }
        return self::fromArray($doc);
    }

    public static function isSlug(string $s): bool
    {
        return preg_match('/\A[a-z0-9][a-z0-9-]{0,99}\z/', $s) === 1;
    }

    public function digestHex(): string
    {
        return $this->digest;
    }

    public function version(): string
    {
        return $this->version;
    }

    /** @return array<int,array<string,mixed>> */
    public function owners(): array
    {
        return $this->owners;
    }

    /** Is the table (name WITHOUT the site prefix) a core table? */
    public static function isCoreTable(string $bare): bool
    {
        return in_array($bare, self::CORE_TABLES, true);
    }

    /** Is the option a core option ($sitePrefix: "<prefix>user_roles" is core)? */
    public static function isCoreOption(string $name, string $sitePrefix = ''): bool
    {
        if (in_array($name, self::CORE_OPTIONS, true) || ($sitePrefix !== '' && $name === $sitePrefix . 'user_roles')) {
            return true;
        }
        foreach (self::CORE_OPTION_PREFIXES as $p) {
            if (strncmp($name, $p, strlen($p)) === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Owner of a table given WITHOUT the site prefix (longest catalog prefix), null for core tables and unknown ones.
     * @return array<string,mixed>|null
     */
    public function tableOwner(string $bare): ?array
    {
        return self::isCoreTable($bare) ? null : $this->match('tables', $bare);
    }

    /** @return array<string,mixed>|null */
    public function optionOwner(string $name, string $sitePrefix = ''): ?array
    {
        return self::isCoreOption($name, $sitePrefix) ? null : $this->match('options', $name);
    }

    /** @return array<string,mixed>|null */
    public function cronOwner(string $hook): ?array
    {
        return $this->match('cron', $hook);
    }

    /**
     * Is the owner installed? $installed = plugin directories (slugs) present on the site, active or not.
     * @param array<string,mixed> $owner @param string[] $installed
     */
    public static function installed(array $owner, array $installed): bool
    {
        if (in_array($owner['slug'], $installed, true)) {
            return true;
        }
        foreach ((array) ($owner['shipped_by'] ?? []) as $s) {
            if (in_array($s, $installed, true)) {
                return true;
            }
        }
        return false;
    }

    /** @return array<string,mixed>|null */
    private function match(string $kind, string $name): ?array
    {
        foreach ($this->index[$kind] as [$p, $i]) {
            if (strncmp($name, $p, strlen($p)) === 0) {
                return $this->owners[$i];
            }
        }
        return null;
    }

    /** @param mixed $list */
    private static function list($list, string $re, string $what): void
    {
        if (!is_array($list) || ($list !== [] && array_keys($list) !== range(0, count($list) - 1)) || count($list) > self::MAX_LIST) {
            throw new ProtocolException($what . ': list of at most ' . self::MAX_LIST);
        }
        $seen = [];
        foreach ($list as $e) {
            if (!is_string($e) || preg_match($re, $e) !== 1) {
                throw new ProtocolException($what . ': bad entry');
            }
            if (isset($seen[$e])) {
                throw new ProtocolException($what . ': duplicate entry ' . $e);
            }
            $seen[$e] = true;
        }
    }

    /**
     * @param array<string,mixed> $a @param string[] $keys @param string[] $optional
     */
    private static function exactKeys(array $a, array $keys, array $optional, string $what): void
    {
        foreach ($keys as $k) {
            if (!array_key_exists($k, $a)) {
                throw new ProtocolException($what . ': missing ' . $k);
            }
        }
        foreach (array_keys($a) as $k) {
            if (!in_array($k, $keys, true) && !in_array($k, $optional, true)) {
                throw new ProtocolException($what . ': unknown field ' . $k);
            }
        }
    }
}
