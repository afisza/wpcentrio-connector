<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * `diagnose` scope seo (connector 0.7.0, SLICE-6 §3.1, SLICE-6-INTERFACES §1.1): the inside facts the SEO guard and audit
 * compare with what they see from outside. R0, synchronous, reads only (no option, post or file is written; no outbound
 * request), integers only, budget 2 s: fields not reached in time are null and `partial` is true.
 *
 * SEO plugins (in this order; the first active one is reported, else the first installed one with active:false): Yoast SEO,
 * Rank Math, SEOPress, All in One SEO, The SEO Framework. Option keys and post meta are only those confirmed in each plugin's
 * own source (wordpress.org packages read 2026-12-07: wordpress-seo 29.0, seo-by-rank-math 1.0.283, wp-seopress 10.4,
 * all-in-one-seo-pack 5.0.6.2, autodescription 5.2.3); anything not confirmed is null, never guessed:
 *  - Yoast: option wpseo_titles noindex-<post type> / noindex-tax-<taxonomy> (true = noindex); option wpseo enable_xml_sitemap
 *    (true: Yoast's sitemap, core sitemaps disabled by Yoast); post meta _yoast_wpseo_meta-robots-noindex "1" (= noindex,
 *    "2" = index, "0" = type default); meta description _yoast_wpseo_metadesc.
 *  - Rank Math: option rank-math-options-titles: pt_<type>_custom_robots "on" → pt_<type>_robots, else robots_global (arrays,
 *    "noindex" member); same with tax_<taxonomy>_*; option rank_math_modules contains "sitemap"; post meta rank_math_robots
 *    (serialized array with "noindex"); meta description rank_math_description.
 *  - SEOPress: option seopress_titles_option_name: seopress_titles_noindex "1" (whole site), seopress_titles_single_titles
 *    [<type>][noindex], seopress_titles_tax_titles[<taxonomy>][noindex]; option seopress_toggle toggle-xml-sitemap "1"; post
 *    meta _seopress_robots_index "yes"; meta description _seopress_titles_desc.
 *  - The SEO Framework: option autodescription-site-settings noindex_post_types[<type>], noindex_taxonomies[<taxonomy>],
 *    sitemaps_output; post meta _genesis_noindex 1; meta description _genesis_description.
 *  - All in One SEO: settings are JSON in its own format and per-post robots live in its own table: only detected (all null).
 */
final class SeoInside
{
    public const BUDGET_S = 2.0;
    public const MAX_NOINDEX_SAMPLE = 50;
    public const MAX_CATALOG_SAMPLE = 20;
    public const MAX_HTACCESS = 1048576;

    /** slug => [main file, display name] in the order of the contract. */
    public const PLUGINS = [
        'wordpress-seo' => ['wordpress-seo/wp-seo.php', 'Yoast SEO'],
        'seo-by-rank-math' => ['seo-by-rank-math/rank-math.php', 'Rank Math SEO'],
        'wp-seopress' => ['wp-seopress/seopress.php', 'SEOPress'],
        'all-in-one-seo-pack' => ['all-in-one-seo-pack/all_in_one_seo_pack.php', 'All in One SEO'],
        'autodescription' => ['autodescription/autodescription.php', 'The SEO Framework'],
    ];
    /** slug => [noindex post meta key, value, compare] (LIKE for Rank Math's serialized array). */
    private const NOINDEX_META = [
        'wordpress-seo' => ['_yoast_wpseo_meta-robots-noindex', '1', '='],
        'seo-by-rank-math' => ['rank_math_robots', '%"noindex"%', 'LIKE'],
        'wp-seopress' => ['_seopress_robots_index', 'yes', '='],
        'autodescription' => ['_genesis_noindex', '1', '='],
    ];
    private const DESC_META = [
        'wordpress-seo' => '_yoast_wpseo_metadesc',
        'seo-by-rank-math' => 'rank_math_description',
        'wp-seopress' => '_seopress_titles_desc',
        'autodescription' => '_genesis_description',
    ];

    private float $deadline;
    private bool $partial = false;

    private function __construct(float $start)
    {
        $this->deadline = $start + self::budget();
    }

    /** 2 s; dev builds honour the env NWP_TEST_SEO_BUDGET_MS so the live test can provoke `partial`. */
    private static function budget(): float
    {
        if (Config::loaded() && Config::profile() === 'dev') {
            $e = getenv('NWP_TEST_SEO_BUDGET_MS');
            if (is_string($e) && preg_match('/\A[0-9]{1,5}\z/', $e) === 1) {
                return ((int) $e) / 1000;
            }
        }
        return self::BUDGET_S;
    }

    /**
     * @param string[] $urls key URLs (already checked by Bodies::parseDiagnose)
     * @return array{seo:array<string,mixed>}
     */
    public static function read(array $urls, ?float $start = null): array
    {
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        $start = $start ?? microtime(true);
        $me = new self($start);
        $out = [
            'blog_public' => (string) get_option('blog_public'),
            'environment_type' => function_exists('wp_get_environment_type') ? (string) wp_get_environment_type() : 'production',
            'permalink_structure' => (string) get_option('permalink_structure'),
            'home' => (string) get_option('home'),
            'siteurl' => (string) get_option('siteurl'),
            'show_on_front' => get_option('show_on_front') === 'page' ? 'page' : 'posts',
            'page_on_front' => (int) get_option('page_on_front'),
            'page_for_posts' => (int) get_option('page_for_posts'),
        ];
        [$out['sitemaps_enabled'], $out['sitemap_url']] = self::sitemaps();
        $plugin = null;
        $steps = [
            'robots_file' => static function () {
                return self::robotsFile();
            },
            'htaccess_x_robots' => static function () {
                return self::htaccess();
            },
            'seo_plugin' => static function () use (&$plugin) {
                $plugin = self::detectPlugin();
                return $plugin === null ? null : self::pluginFacts($plugin);
            },
            'public_counts' => static function () {
                return self::publicCounts();
            },
            'multilingual' => static function () {
                return self::multilingual();
            },
            'woo' => static function () {
                return self::woo();
            },
            'urls' => static function () use ($urls, $me) {
                return $me->urls($urls);
            },
            'noindex_posts' => static function () use (&$plugin, $me) {
                return $me->noindexPosts($plugin);
            },
            'catalog' => static function () use (&$plugin, $me) {
                return $me->catalog($plugin);
            },
        ];
        foreach ($steps as $key => $fn) {
            if ($me->late()) {
                $me->partial = true;
                $out[$key] = null;
                continue;
            }
            $out[$key] = $fn();
        }
        // a key URL list cut short by the budget is not a list of every asked URL: null, as the contract says
        if (is_array($out['urls']) && count($out['urls']) !== count($urls)) {
            $out['urls'] = null;
            $me->partial = true;
        }
        $out['partial'] = $me->partial;
        $out['ms'] = (int) round((microtime(true) - $start) * 1000);
        return ['seo' => $out];
    }

    private function late(): bool
    {
        return microtime(true) >= $this->deadline;
    }

    /** Milliseconds left of the budget (≥ 1), for MAX_EXECUTION_TIME of a SELECT. */
    private function leftMs(): int
    {
        return max(1, (int) floor(($this->deadline - microtime(true)) * 1000));
    }

    /** @return array{0:?bool,1:?string} */
    private static function sitemaps(): array
    {
        if (!function_exists('wp_sitemaps_get_server') || !function_exists('get_sitemap_url')) {
            return [null, null];
        }
        $server = wp_sitemaps_get_server();
        $enabled = is_object($server) && method_exists($server, 'sitemaps_enabled') ? (bool) $server->sitemaps_enabled() : null;
        $url = get_sitemap_url('index');
        return [$enabled, is_string($url) && $url !== '' ? $url : null];
    }

    /** ABSPATH/robots.txt: a physical file overrides WordPress's virtual one. Hash only, never the content. @return array<string,mixed> */
    private static function robotsFile(): array
    {
        $f = ABSPATH . 'robots.txt';
        if (!is_file($f) || !is_readable($f)) {
            return ['exists' => false];
        }
        $sha = hash_file('sha256', $f);
        return ['exists' => true, 'size' => (int) filesize($f), 'sha256' => is_string($sha) ? $sha : ''];
    }

    /** Root .htaccess: number and hash of the lines that mention X-Robots-Tag (no content). @return array{lines:int,sha256:string}|null */
    private static function htaccess(): ?array
    {
        $f = ABSPATH . '.htaccess';
        if (!is_file($f) || !is_readable($f)) {
            return null;
        }
        $raw = (string) @file_get_contents($f, false, null, 0, self::MAX_HTACCESS);
        $lines = [];
        foreach (preg_split('/\r\n|\r|\n/', $raw) ?: [] as $l) {
            if (stripos($l, 'X-Robots-Tag') !== false) {
                $lines[] = $l;
            }
        }
        return ['lines' => count($lines), 'sha256' => hash('sha256', implode("\n", $lines))];
    }

    /** First active SEO plugin of PLUGINS, else the first installed one. @return array{slug:string,name:string,version:string,active:bool}|null */
    private static function detectPlugin(): ?array
    {
        $active = (array) get_option('active_plugins', []);
        $installed = null;
        foreach (self::PLUGINS as $slug => [$file, $name]) {
            $path = WP_PLUGIN_DIR . '/' . $file;
            if (!is_file($path)) {
                continue;
            }
            $row = ['slug' => $slug, 'name' => $name, 'version' => self::version($path), 'active' => in_array($file, $active, true)];
            if ($row['active']) {
                return $row;
            }
            $installed = $installed ?? $row;
        }
        return $installed;
    }

    private static function version(string $path): string
    {
        $v = '';
        if (function_exists('get_file_data')) {
            $d = get_file_data($path, ['v' => 'Version']);
            $v = trim((string) ($d['v'] ?? ''));
        }
        return preg_match('/\A[0-9A-Za-z][0-9A-Za-z.+_~-]{0,63}\z/', $v) === 1 ? $v : '';
    }

    /** @param array{slug:string,name:string,version:string,active:bool} $p @return array<string,mixed> */
    private static function pluginFacts(array $p): array
    {
        $types = $p['active'] ? self::noindexTypes($p['slug']) : [null, null];
        return $p + ['noindex_types' => $types[0], 'noindex_taxonomies' => $types[1], 'sitemap' => $p['active'] ? self::pluginSitemap($p['slug']) : null];
    }

    /** @return string[] */
    private static function publicTypes(): array
    {
        // attachments included: SEO plugins can noindex them as a type (Yoast does by default)
        $t = array_map('strval', array_keys(get_post_types(['public' => true])));
        sort($t, SORT_STRING);
        return $t;
    }

    /** @return string[] */
    private static function publicTaxonomies(): array
    {
        $t = array_map('strval', array_keys(get_taxonomies(['public' => true])));
        sort($t, SORT_STRING);
        return $t;
    }

    /** [noindex_types, noindex_taxonomies] from the confirmed keys, null when unknown. @return array{0:?array,1:?array} */
    private static function noindexTypes(string $slug): array
    {
        $types = self::publicTypes();
        $taxes = self::publicTaxonomies();
        $pick = static function (array $names, callable $is): array {
            return array_values(array_filter($names, $is));
        };
        switch ($slug) {
            case 'wordpress-seo':
                $o = get_option('wpseo_titles');
                if (!is_array($o)) {
                    return [null, null];
                }
                return [
                    $pick($types, static function ($t) use ($o) { return ($o['noindex-' . $t] ?? false) === true; }),
                    $pick($taxes, static function ($t) use ($o) { return ($o['noindex-tax-' . $t] ?? false) === true; }),
                ];
            case 'seo-by-rank-math':
                $o = get_option('rank-math-options-titles');
                if (!is_array($o)) {
                    return [null, null];
                }
                $global = in_array('noindex', (array) ($o['robots_global'] ?? []), true);
                $rm = static function (string $prefix) use ($o, $global): callable {
                    return static function ($t) use ($o, $global, $prefix): bool {
                        $custom = $o[$prefix . $t . '_custom_robots'] ?? 'off';
                        if ($custom === 'on' || $custom === true) {
                            return in_array('noindex', (array) ($o[$prefix . $t . '_robots'] ?? []), true);
                        }
                        return $global;
                    };
                };
                return [$pick($types, $rm('pt_')), $pick($taxes, $rm('tax_'))];
            case 'wp-seopress':
                $o = get_option('seopress_titles_option_name');
                if (!is_array($o)) {
                    return [null, null];
                }
                $site = ($o['seopress_titles_noindex'] ?? null) === '1';
                $single = (array) ($o['seopress_titles_single_titles'] ?? []);
                $tax = (array) ($o['seopress_titles_tax_titles'] ?? []);
                return [
                    $pick($types, static function ($t) use ($site, $single) { return $site || !empty($single[$t]['noindex']); }),
                    $pick($taxes, static function ($t) use ($site, $tax) { return $site || !empty($tax[$t]['noindex']); }),
                ];
            case 'autodescription':
                $o = get_option('autodescription-site-settings');
                if (!is_array($o)) {
                    return [null, null];
                }
                $pt = (array) ($o['noindex_post_types'] ?? []);
                $tx = (array) ($o['noindex_taxonomies'] ?? []);
                return [
                    $pick($types, static function ($t) use ($pt) { return !empty($pt[$t]); }),
                    $pick($taxes, static function ($t) use ($tx) { return !empty($tx[$t]); }),
                ];
        }
        return [null, null];
    }

    /** "plugin" when the plugin's own sitemap is on (it then turns the core one off), "core" when off, null when unknown. */
    private static function pluginSitemap(string $slug): ?string
    {
        switch ($slug) {
            case 'wordpress-seo':
                $o = get_option('wpseo');
                return is_array($o) && array_key_exists('enable_xml_sitemap', $o) ? (!empty($o['enable_xml_sitemap']) ? 'plugin' : 'core') : null;
            case 'seo-by-rank-math':
                $m = get_option('rank_math_modules');
                return is_array($m) ? (in_array('sitemap', $m, true) ? 'plugin' : 'core') : null;
            case 'wp-seopress':
                $t = get_option('seopress_toggle');
                return is_array($t) ? (($t['toggle-xml-sitemap'] ?? null) === '1' ? 'plugin' : 'core') : null;
            case 'autodescription':
                $o = get_option('autodescription-site-settings');
                return is_array($o) && array_key_exists('sitemaps_output', $o) ? (!empty($o['sitemaps_output']) ? 'plugin' : 'core') : null;
        }
        return null;
    }

    /** Published posts of every public post type (attachments excluded). @return array<string,int> */
    private static function publicCounts(): array
    {
        $out = [];
        foreach (self::publicTypes() as $t) {
            if ($t === 'attachment' || !is_post_type_viewable($t)) {
                continue;
            }
            $c = wp_count_posts($t);
            $out[$t] = (int) ($c->publish ?? 0);
        }
        ksort($out, SORT_STRING);
        return $out;
    }

    /** @return array{plugin:string,languages:string[]}|null */
    private static function multilingual(): ?array
    {
        $norm = static function (array $codes): array {
            $out = [];
            foreach ($codes as $c) {
                $c = strtolower((string) $c);
                if (preg_match('/\A[a-z]{2,3}(-[a-z0-9]{2,8})*\z/', $c) === 1 && !in_array($c, $out, true)) {
                    $out[] = $c;
                }
            }
            return $out;
        };
        if (defined('ICL_SITEPRESS_VERSION')) {
            $l = apply_filters('wpml_active_languages', null, ['skip_missing' => 0]);
            return ['plugin' => 'wpml', 'languages' => $norm(is_array($l) ? array_keys($l) : [])];
        }
        if (function_exists('pll_languages_list')) {
            $l = pll_languages_list(['fields' => 'slug']);
            return ['plugin' => 'polylang', 'languages' => $norm(is_array($l) ? $l : [])];
        }
        if (class_exists('TRP_Translate_Press')) {
            $s = get_option('trp_settings');
            $l = is_array($s) ? (array) ($s['translation-languages'] ?? []) : [];
            // TranslatePress stores WordPress locales (pl_PL): the language subtag, as the other two report
            return ['plugin' => 'translatepress', 'languages' => $norm(array_map(static function ($x) {
                return explode('_', (string) $x)[0];
            }, $l))];
        }
        return null;
    }

    /** @return array{shop:?string,cart:?string,checkout:?string,myaccount:?string}|null */
    private static function woo(): ?array
    {
        if (!function_exists('wc_get_page_id')) {
            return null;
        }
        $out = [];
        foreach (['shop', 'cart', 'checkout', 'myaccount'] as $p) {
            $id = (int) wc_get_page_id($p);
            $url = $id > 0 && get_post_status($id) === 'publish' ? get_permalink($id) : false;
            $out[$p] = is_string($url) && $url !== '' ? $url : null;
        }
        return $out;
    }

    /** @param string[] $urls @return array<int,array<string,mixed>> */
    private function urls(array $urls): array
    {
        $out = [];
        foreach ($urls as $u) {
            if ($this->late()) {
                break;
            }
            $id = (int) url_to_postid($u);
            $post = $id > 0 ? get_post($id) : null;
            $mod = $post !== null && is_string($post->post_modified_gmt) && $post->post_modified_gmt !== '0000-00-00 00:00:00'
                ? str_replace(' ', 'T', $post->post_modified_gmt) . 'Z' : null;
            $out[] = ['url' => $u, 'post_id' => $post !== null ? $id : 0, 'post_type' => $post !== null ? (string) $post->post_type : null, 'modified_gmt' => $mod];
        }
        return $out;
    }

    /** SELECT with a MySQL execution limit (ignored by MariaDB); null on any error. @return mixed */
    private function select(string $sql, bool $col = false)
    {
        global $wpdb;
        $sql = preg_replace('/\ASELECT /', 'SELECT /*+ MAX_EXECUTION_TIME(' . $this->leftMs() . ') */ ', $sql, 1);
        $old = $wpdb->suppress_errors(true);
        $wpdb->last_error = '';
        $r = $col ? $wpdb->get_col($sql) : $wpdb->get_var($sql);
        $err = $wpdb->last_error !== '';
        $wpdb->suppress_errors($old);
        if ($err) {
            $this->partial = true;
            return null;
        }
        return $r;
    }

    /** @param array<string,mixed>|null $plugin @return array{count:int,sample:array<int,array{id:int,url:string}>}|null */
    private function noindexPosts(?array $plugin): ?array
    {
        if ($plugin === null || !$plugin['active'] || !isset(self::NOINDEX_META[$plugin['slug']])) {
            return null;
        }
        global $wpdb;
        [$key, $val, $cmp] = self::NOINDEX_META[$plugin['slug']];
        $where = $wpdb->prepare("FROM {$wpdb->posts} p INNER JOIN {$wpdb->postmeta} m ON m.post_id = p.ID WHERE m.meta_key = %s AND m.meta_value "
            . ($cmp === 'LIKE' ? 'LIKE' : '=') . " %s AND p.post_status = 'publish'", $key, $val);
        $count = $this->select("SELECT COUNT(DISTINCT p.ID) $where");
        if ($count === null || $this->late()) {
            $this->partial = true;
            return null;
        }
        $ids = $this->select("SELECT DISTINCT p.ID $where ORDER BY p.ID LIMIT " . self::MAX_NOINDEX_SAMPLE, true);
        if ($ids === null) {
            return null;
        }
        $sample = [];
        foreach ($ids as $id) {
            $url = get_permalink((int) $id);
            $sample[] = ['id' => (int) $id, 'url' => is_string($url) ? $url : ''];
        }
        return ['count' => (int) $count, 'sample' => $sample];
    }

    /** WooCommerce catalog of published products (counts + ≤ 20 ids each). @param array<string,mixed>|null $plugin @return array<string,mixed>|null */
    private function catalog(?array $plugin): ?array
    {
        if (!function_exists('wc_get_page_id') || !post_type_exists('product')) {
            return null;
        }
        global $wpdb;
        $base = "FROM {$wpdb->posts} p WHERE p.post_type = 'product' AND p.post_status = 'publish'";
        $descKey = $plugin !== null && $plugin['active'] ? (self::DESC_META[$plugin['slug']] ?? null) : null;
        $checks = [
            'no_description' => "$base AND TRIM(p.post_content) = ''",
            'no_short_description' => "$base AND TRIM(p.post_excerpt) = ''",
            'no_meta_description' => $descKey === null ? null : $base . $wpdb->prepare(" AND NOT EXISTS (SELECT 1 FROM {$wpdb->postmeta} d WHERE d.post_id = p.ID"
                . " AND d.meta_key = %s AND TRIM(d.meta_value) <> '')", $descKey),
            // featured image of the product without a non-empty alt text
            'images_no_alt' => "FROM {$wpdb->posts} p INNER JOIN {$wpdb->postmeta} t ON t.post_id = p.ID AND t.meta_key = '_thumbnail_id'"
                . " WHERE p.post_type = 'product' AND p.post_status = 'publish' AND NOT EXISTS (SELECT 1 FROM {$wpdb->postmeta} a"
                . " WHERE a.post_id = CAST(t.meta_value AS UNSIGNED) AND a.meta_key = '_wp_attachment_image_alt' AND TRIM(a.meta_value) <> '')",
            'title_is_sku' => "FROM {$wpdb->posts} p INNER JOIN {$wpdb->postmeta} s ON s.post_id = p.ID AND s.meta_key = '_sku'"
                . " WHERE p.post_type = 'product' AND p.post_status = 'publish' AND s.meta_value <> '' AND TRIM(p.post_title) = TRIM(s.meta_value)",
        ];
        $products = $this->select("SELECT COUNT(*) $base");
        if ($products === null) {
            return null;
        }
        $out = ['products' => (int) $products, 'sample' => []];
        foreach ($checks as $k => $from) {
            if ($from === null) {
                $out[$k] = null;
                $out['sample'][$k] = [];
                continue;
            }
            if ($this->late()) {
                $this->partial = true;
                return null;
            }
            $n = $this->select("SELECT COUNT(DISTINCT p.ID) $from");
            $ids = $n === null ? null : $this->select("SELECT DISTINCT p.ID $from ORDER BY p.ID LIMIT " . self::MAX_CATALOG_SAMPLE, true);
            if ($n === null || $ids === null) {
                return null;
            }
            $out[$k] = (int) $n;
            $out['sample'][$k] = array_map('intval', $ids);
        }
        return $out;
    }
}
