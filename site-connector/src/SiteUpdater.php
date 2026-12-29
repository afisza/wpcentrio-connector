<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;

/**
 * D55 (connector 0.9.0): updates the site itself offers, outside WordPress.org — paid plugins and themes with their own
 * licence and update server. The licence is on the site and the vendor's code, running on the site, turns it into a
 * download; this class gives that code the conditions it has after „Aktualizuj” in wp-admin.
 *
 * The same conditions, for a genuine new `diagnose` with the inventory, when WordPress's list of updates was made outside
 * wp-admin since the last time (listDue): many vendors announce an update only there, so without this a paid plugin's
 * update would come and go in the panel. At most once an hour, with an end for slow vendors; a request that did not come
 * through is not repeated for 12 h, the inventory is then read as it is.
 *
 * Only for a POST with a genuine, countersigned, new `plugin.update` / `theme.update` whose body says source "site"
 * (Pipeline::genuine) or that diagnose: is_admin() is true, the current user is an administrator of the site, admin_init has run and the
 * list of updates was refreshed. Everything the vendor does here happens before the command is stored, so code that ends
 * the request leaves nothing half done and the same command may be sent again. The command route then checks the command
 * from the beginning and Update installs the package.
 */
final class SiteUpdater
{
    /** An offer older than this is asked for again: the vendors' download links are often valid for a short time. */
    private const MAX_OFFER_AGE = 600;
    /** The list for the inventory: at most this often; after a request that did not come through, only this much later. */
    private const LIST_EVERY = 3600;
    private const RETRY_LIST_AFTER = 43200;
    /** The panel waits 45 s for a diagnose: no vendor is asked later than this, and none longer than 10 s. */
    private const LIST_BUDGET = 20;
    /** wp_die() chooses one by the kind of request; a command is JSON, a plugin may ask for another. */
    private const DIE_HANDLERS = ['wp_die_handler', 'wp_die_json_handler', 'wp_die_ajax_handler', 'wp_die_jsonp_handler', 'wp_die_xml_handler', 'wp_die_xmlrpc_handler'];

    private static ?int $startedAt = null;
    private static ?string $component = null;
    private static string $wanted = '';
    private static bool $ready = false;
    /** @var array{version:string,package:mixed}|null */
    private static ?array $offer = null;
    private static bool $noAdministrator = false;
    private static bool $served = false;

    /** Called while the connector loads: from here on is_admin() must already be true for the plugins loaded after it. */
    public static function boot(): void
    {
        add_filter('pre_update_option_active_plugins', [self::class, 'connectorFirst'], PHP_INT_MAX);
        $env = 'HTTP_' . strtoupper(str_replace('-', '_', Config::header('Envelope')));
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !isset($_SERVER[$env]) || defined('WP_ADMIN')) {
            return;
        }
        $body = (string) file_get_contents('php://input');
        $now = time();
        $list = strpos($body, '"inventory"') !== false && self::listDue($now);
        if (!$list && strpos($body, '"source":"' . Bodies::SOURCE_SITE . '"') === false) {
            return;
        }
        $h = static function (string $suffix): ?string {
            $k = 'HTTP_' . strtoupper(str_replace('-', '_', Config::header($suffix)));
            return isset($_SERVER[$k]) && is_string($_SERVER[$k]) ? trim($_SERVER[$k]) : null;
        };
        try {
            WpStore::ensureSchema();
            $type = $_SERVER['CONTENT_TYPE'] ?? ($_SERVER['HTTP_CONTENT_TYPE'] ?? null);
            $cmd = (new Pipeline(new WpStore(), Config::registries(), [], Config::fusePerHour()))
                ->genuine('POST', $h('Envelope'), $h('Sig-A'), $h('Sig-B'), is_string($type) ? $type : null, $body, $now);
            if ($cmd !== null && $cmd->opKind === 'diagnose' && $list) {
                $p = in_array('inventory', Bodies::parseDiagnose($body)['scopes'], true) ? [] : null;
            } elseif ($cmd !== null && in_array($cmd->opKind, ['plugin.update', 'theme.update'], true)) {
                $p = Bodies::parseUpdate($cmd->opKind, $body, Config::packageOrigins());
                $p = $p['source'] === Bodies::SOURCE_SITE ? $p : null;
            } else {
                $p = null;
            }
        } catch (\Throwable $e) {
            return; // the route refuses it with the right answer
        }
        if ($p === null) {
            return;
        }
        self::$startedAt = $now;
        if ($p === []) {
            update_option(Config::key('offers'), ['at' => $now, 'done' => false, 'seen' => 0], false);
        } else {
            self::$component = $p['component'];
            self::$wanted = $p['to_version'];
        }

        define('WP_ADMIN', true);
        foreach (['WP_BLOG_ADMIN' => true, 'WP_NETWORK_ADMIN' => false, 'WP_USER_ADMIN' => false] as $name => $value) {
            if (!defined($name)) {
                define($name, $value);
            }
        }
        $GLOBALS['pagenow'] = 'update-core.php';
        if (function_exists('set_time_limit') && !Fs::disabled('set_time_limit')) {
            @set_time_limit(600);
        }
        add_filter('wp_redirect', '__return_false', PHP_INT_MAX);
        add_action('plugins_loaded', [self::class, 'actAsAdministrator'], PHP_INT_MIN);
        add_action('init', static function (): void {
            remove_action('init', 'wp_cron');   // no second updater started by this request
        }, PHP_INT_MIN);
        add_action('wp_loaded', [self::class, 'prepare'], PHP_INT_MAX);
    }

    /**
     * WordPress's own check (cron) runs outside wp-admin, where some vendors stay silent: after each such check the list is
     * made once more in wp-admin's conditions, as when an administrator opens „Aktualizacje”.
     */
    private static function listDue(int $now): bool
    {
        $o = get_option(Config::key('offers'));
        $o = is_array($o) ? $o : [];
        $at = (int) ($o['at'] ?? 0);
        if ($o !== [] && empty($o['done'])) {
            return $at < $now - self::RETRY_LIST_AFTER;
        }
        $t = get_site_transient('update_plugins');
        $seen = is_object($t) ? (int) ($t->last_checked ?? 0) : 0;
        if ($seen === 0) {
            return $at < $now - 300;
        }
        return $at < $now - self::LIST_EVERY && ($seen !== (int) ($o['seen'] ?? 0) || $seen < $now - self::RETRY_LIST_AFTER);
    }

    /** This request was taken over by boot() (wp-admin conditions without a wp-admin page). */
    public static function active(): bool
    {
        return self::$startedAt !== null;
    }

    /** When the command arrived: the vendor's server may take longer to answer than the command is valid. */
    public static function arrivedAt(): ?int
    {
        return self::$startedAt;
    }

    /** The administrator who connected the site, or the first one. */
    public static function actAsAdministrator(): void
    {
        $may = static function (int $id): bool {
            return $id > 0 && user_can($id, 'manage_options') && user_can($id, 'update_plugins') && user_can($id, 'update_themes');
        };
        $state = WpStore::state();
        $id = (int) ($state['admin_user_id'] ?? 0);
        if (!$may($id)) {
            $id = 0;
            foreach ((array) get_users(['role' => 'administrator', 'orderby' => 'ID', 'order' => 'ASC', 'number' => 20, 'fields' => 'ID']) as $u) {
                if ($may((int) $u)) {
                    $id = (int) $u;
                    break;
                }
            }
        }
        if ($id === 0) {
            self::$noAdministrator = true;
            return;
        }
        add_filter('determine_current_user', static function () use ($id): int {
            return $id;
        }, PHP_INT_MAX);
        wp_set_current_user($id);
    }

    /** What wp-admin does before its „Aktualizuj” page: admin_init, the screen, a fresh list of updates. */
    public static function prepare(): void
    {
        $c = self::$component;
        $level = ob_get_level();
        ob_start();
        if ($c === null) {
            add_filter('http_request_args', static function ($args) {
                return is_array($args) ? ['timeout' => min(10, (float) ($args['timeout'] ?? 5))] + $args : $args;
            }, PHP_INT_MAX);
            add_filter('pre_http_request', static function ($r) {
                return $r === false && time() > (int) self::$startedAt + self::LIST_BUDGET ? new \WP_Error('connector_budget') : $r;
            }, PHP_INT_MAX);
        }
        // a plugin that ends the request here (exit in admin_init) does not end the command: the route still answers it, before
        // WordPress sends what was printed (wp_ob_end_flush_all on the same action)
        add_action('shutdown', static function () use ($level): void {
            $e = error_get_last();
            if (self::$served || ($e !== null && ($e['type'] & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR)) !== 0)) {
                return;
            }
            while (ob_get_level() > $level) {
                ob_end_clean();
            }
            if (!headers_sent()) {
                header_remove('Location');
                self::serve();
            }
        }, PHP_INT_MIN);
        try {
            require_once ABSPATH . 'wp-admin/includes/admin.php';
            // a plugin that sends the person to its welcome page would end the request here: once it did, go on
            if (!self::vendor(static function (): void {
                do_action('admin_init');
            })) {
                self::vendor(static function (): void {
                    do_action('admin_init');
                });
            }
            self::vendor(static function (): void {
                set_current_screen('update-core');
            });
            // WordPress asks for new versions of plugins and themes on this hook
            $ask = static function (): void {
                do_action('load-update-core.php');
            };
            if ($c === null) {
                self::vendor($ask);
                $t = get_site_transient('update_plugins');
                update_option(Config::key('offers'), ['at' => (int) self::$startedAt, 'done' => true, 'seen' => is_object($t) ? (int) ($t->last_checked ?? 0) : 0], false);
                return;   // finally serves it
            }
            $stored = self::read($c, $checked);
            self::$offer = $stored;
            if (!self::usable($stored) || $checked < time() - self::MAX_OFFER_AGE) {
                self::vendor($ask);
                $fresh = self::read($c, $checked);
                // the vendor's server did not answer now: what it offered before still counts
                self::$offer = self::usable($fresh) || !self::usable($stored) ? ($fresh ?? $stored) : $stored;
            }
            self::$ready = true;
        } catch (\Throwable $e) {
            error_log('site connector: preparing ' . ($c === null ? 'the list of updates' : 'an update of ' . $c) . ' failed: ' . get_class($e));
        } finally {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }
            self::serve();
        }
    }

    private static function serve(): void
    {
        self::$served = true;
        // WordPress 7.2 and later serves no REST route once WP_ADMIN is defined (rest_api_loaded), so the command route is
        // served here, by the same REST server and with every check of the route.
        if (!defined('REST_REQUEST')) {
            define('REST_REQUEST', true);
        }
        rest_get_server()->serve_request('/' . Config::ns() . '/command');
        exit;
    }

    /**
     * The site's offer for this component, or a refusal that says why there is none.
     *
     * @return mixed package of the offer exactly as the vendor put it there (a URL, or a mark its own download filter reads)
     */
    public static function package(string $component, string $version)
    {
        if (!self::$ready || self::$component !== $component) {
            throw new Refuse('E_ENV', self::$noAdministrator ? 'vendor_no_administrator' : 'vendor_not_prepared', true);
        }
        if (self::$offer === null) {
            throw new Refuse('E_DRIFT', 'vendor_no_offer', true);
        }
        if (self::$offer['version'] !== $version) {
            throw new Refuse('E_DRIFT', 'vendor_other_version ' . self::$offer['version'], true);
        }
        if (empty(self::$offer['package'])) {
            throw new Refuse('E_ENV', 'vendor_no_package', true);
        }
        return self::$offer['package'];
    }

    /**
     * Where the update of a component comes from (inventory). "site": the vendor's own update server; `package` false: the
     * vendor announces a version but gives nothing to download, usually because the licence is not active on this site.
     *
     * @param mixed $offer entry of update_plugins / update_themes
     * @return array{version:string,source:string,package:bool}|null
     */
    public static function describe($offer): ?array
    {
        $o = is_object($offer) ? get_object_vars($offer) : (is_array($offer) ? $offer : []);
        if (empty($o['new_version']) || !is_scalar($o['new_version'])) {
            return null;
        }
        $package = $o['package'] ?? '';
        $origin = is_string($package) && $package !== '' ? Bodies::packageOrigin($package, Config::packageOrigins()) : null;
        return [
            'version' => (string) $o['new_version'],
            'source' => $origin !== null ? Bodies::SOURCES[$origin] : Bodies::SOURCE_SITE,
            'package' => !empty($package),
        ];
    }

    /**
     * active_plugins with the connector first. WordPress loads plugins in this order, and a plugin that asks is_admin()
     * while it loads must get the answer boot() gives.
     *
     * @param mixed $list @return mixed
     */
    public static function connectorFirst($list)
    {
        $own = plugin_basename(Config::pluginFile());
        if (!is_array($list) || !in_array($own, $list, true) || reset($list) === $own) {
            return $list;
        }
        return array_merge([$own], array_values(array_diff($list, [$own])));
    }

    /** Called on the command route; writes once after the update to this version (later changes pass connectorFirst). */
    public static function moveFirst(): void
    {
        $list = Component::activePlugins();
        $sorted = self::connectorFirst($list);
        if ($sorted !== $list) {
            update_option('active_plugins', $sorted);
        }
    }

    /** @return array{version:string,package:mixed}|null */
    private static function read(string $component, ?int &$checked): ?array
    {
        [$type, $ref] = explode(':', $component, 2);
        $t = get_site_transient($type === 'plugin' ? 'update_plugins' : 'update_themes');
        $checked = is_object($t) ? (int) ($t->last_checked ?? 0) : 0;
        $o = is_object($t) && isset($t->response) && is_array($t->response) ? ($t->response[$ref] ?? null) : null;
        $o = is_object($o) ? get_object_vars($o) : $o;
        if (!is_array($o) || empty($o['new_version']) || !is_scalar($o['new_version'])) {
            return null;
        }
        return ['version' => (string) $o['new_version'], 'package' => $o['package'] ?? ''];
    }

    /** @param array{version:string,package:mixed}|null $o */
    private static function usable(?array $o): bool
    {
        return $o !== null && $o['version'] === self::$wanted && !empty($o['package']);
    }

    /**
     * Run vendors' code of an admin page. A redirect or wp_die() there would end the request, so they are turned into an
     * exception; an exception or error of a plugin ends only this step. True when the step ran to its end.
     */
    private static function vendor(callable $step): bool
    {
        $stop = static function (): void {
            throw new \RuntimeException('admin page left');
        };
        $die = static function () use ($stop): callable {
            return $stop;
        };
        $depth = count((array) ($GLOBALS['wp_current_filter'] ?? []));
        remove_filter('wp_redirect', '__return_false', PHP_INT_MAX);
        add_filter('wp_redirect', $stop, PHP_INT_MAX);
        foreach (self::DIE_HANDLERS as $h) {
            add_filter($h, $die, PHP_INT_MAX);
        }
        try {
            $step();
            return true;
        } catch (\Throwable $e) {
            error_log('site connector: a plugin stopped an admin step before an update: ' . get_class($e) . ' in ' . basename($e->getFile()) . ':' . $e->getLine());
            $GLOBALS['wp_current_filter'] = array_slice((array) $GLOBALS['wp_current_filter'], 0, $depth);
            return false;
        } finally {
            remove_filter('wp_redirect', $stop, PHP_INT_MAX);
            foreach (self::DIE_HANDLERS as $h) {
                remove_filter($h, $die, PHP_INT_MAX);
            }
            add_filter('wp_redirect', '__return_false', PHP_INT_MAX);
        }
    }
}
