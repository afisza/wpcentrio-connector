<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * REST routes. A route that must not exist is simply not registered, so
 * WordPress answers 404 rest_no_route exactly as for any unknown route (CR-01).
 *  - {slug}/v1/command      only while paired (and the crypto backend works)
 *  - {slug}/v1/pair/offer   while a connection key waits (D56). Without one (paired, or the key expired) only for the
 *                           request that asks for it, and then only a valid offer of the platform for this host is told
 *                           why; everybody else gets the 404 (Pairing::receiveOffer)
 *  - {slug}/v1/pair/status  only after an offer with the right code proof (allowed)
 *  - {slug}/v1/pair/finish  only after that offer (allowed)
 * Every route is POST only and answers with Cache-Control: no-store.
 */
final class Rest
{
    public static function register(): void
    {
        if (!Plugin::cryptoReady()) {
            return;
        }
        $ns = Config::ns();
        if (WpStore::state() !== null) {
            register_rest_route($ns, '/command', [
                'methods' => 'POST',
                'callback' => [self::class, 'command'],
                'permission_callback' => '__return_true',
            ]);
        }
        $s = WpStore::state() === null ? Pairing::session() : null;
        if ($s !== null || self::asksFor($ns . '/pair/offer')) {
            register_rest_route($ns, '/pair/offer', [
                'methods' => 'POST', 'callback' => [self::class, 'offer'], 'permission_callback' => '__return_true',
            ]);
        }
        if ($s !== null && $s['state'] === 'allowed') {
            register_rest_route($ns, '/pair/status', [
                'methods' => 'POST', 'callback' => [self::class, 'status'], 'permission_callback' => '__return_true',
            ]);
            register_rest_route($ns, '/pair/finish', [
                'methods' => 'POST', 'callback' => [self::class, 'finish'], 'permission_callback' => '__return_true',
            ]);
        }
    }

    /** Whether this very request is a POST to $route (pretty or ?rest_route= form). */
    private static function asksFor(string $route): bool
    {
        $uri = isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
        return ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && strpos(rawurldecode($uri), '/' . $route) !== false;
    }

    /** @return \WP_REST_Response|\WP_Error */
    public static function command(\WP_REST_Request $req)
    {
        WpStore::ensureSchema();
        SiteUpdater::moveFirst();
        $pipeline = new Pipeline(new WpStore(), Config::registries(), self::executors(), Config::fusePerHour());
        $r = $pipeline->handle(
            strtoupper($req->get_method()),
            self::header($req, 'Envelope'),
            self::header($req, 'Sig-A'),
            self::header($req, 'Sig-B'),
            $req->get_header('content_type'),
            (string) $req->get_body(),
            SiteUpdater::arrivedAt() ?? time(),
            self::header($req, 'Grant'),
            self::header($req, 'Grant-Sig'),
            self::header($req, 'Rescue')
        );
        if ($r->body === null) {
            return self::noRoute();
        }
        return self::respond($r->status, $r->body);
    }

    /** op_kind => executor of this build (slices 1–6, 10). @return array<string,Executor> */
    public static function executors(): array
    {
        return [
            'diagnose' => new Diagnose(),
            'snapshot.create' => new SnapshotCreate(),
            'plugin.update' => new Update('plugin.update'),
            'theme.update' => new Update('theme.update'),
            'core.update' => new CoreUpdateRun(),
            'update.rollback' => new Rollback(),
            'backup.run' => new BackupRun(),
            'job.tick' => new JobTick(),
            'restore.full' => new RestoreFull(),
            'file.quarantine' => new FileQuarantine(),
            'file.restore' => new FileRestore(),
            // slice 5 (connector 0.6.0)
            'db.cleanup' => new DbCleanup(),
            'db.cleanup_undo' => new DbCleanupUndo(),
            'db.optimize' => new DbOptimize(),
            'cron.spawn' => new CronSpawn(),
            // slice 6 (connector 0.7.0)
            'option.set' => new OptionSet(),
            // slice 10 (connector 0.8.0)
            'site.login' => new SiteLogin(),
            // slice 11 (connector 0.8.2)
            'plugin.delete' => new ComponentDelete('plugin.delete'),
            'theme.delete' => new ComponentDelete('theme.delete'),
            'plugin.install' => new ComponentInstall('plugin.install'),
            'theme.install' => new ComponentInstall('theme.install'),
            // slice 12 (connector 0.8.5, D38)
            'core.auto_update_set' => new CoreMajorSet(),
            // slice 15 (connector 0.10.0, D75)
            'comment.moderate' => new SiteWork('comment.moderate'),
            'user.manage' => new SiteWork('user.manage'),
            'plugin.activate' => new SiteWork('plugin.activate'),
            'plugin.deactivate' => new SiteWork('plugin.deactivate'),
            'config.set' => new SiteWork('config.set'),
            'db.repair' => new SiteWork('db.repair'),
            // connector 0.11.0 (D85)
            'translation.update' => new SiteWork('translation.update'),
        ];
    }

    /** @return \WP_REST_Response|\WP_Error */
    public static function offer(\WP_REST_Request $req)
    {
        return self::pairing($req, [Pairing::class, 'receiveOffer']);
    }

    /** @return \WP_REST_Response|\WP_Error */
    public static function status(\WP_REST_Request $req)
    {
        return self::pairing($req, [Pairing::class, 'status']);
    }

    /** @return \WP_REST_Response|\WP_Error */
    public static function finish(\WP_REST_Request $req)
    {
        return self::pairing($req, [Pairing::class, 'finish']);
    }

    /** @return \WP_REST_Response|\WP_Error */
    private static function pairing(\WP_REST_Request $req, callable $handler)
    {
        $body = (string) $req->get_body();
        $in = strlen($body) <= 32768 ? json_decode($body, true) : null;
        if (!is_array($in)) {
            return self::respond(400, ['error' => 'bad_request']);
        }
        [$status, $out] = call_user_func($handler, $in);
        if ($status === 404) {
            return self::noRoute();
        }
        return self::respond($status, $out);
    }

    private static function header(\WP_REST_Request $req, string $suffix): ?string
    {
        $v = $req->get_header(Config::header($suffix));
        return is_string($v) ? trim($v) : null;
    }

    /** @param array<string,mixed>|\stdClass $body */
    private static function respond(int $status, $body): \WP_REST_Response
    {
        $r = new \WP_REST_Response($body, $status);
        $r->header('Cache-Control', 'no-store');
        return $r;
    }

    /** Same answer as WordPress gives for a route that does not exist. */
    private static function noRoute(): \WP_Error
    {
        return new \WP_Error('rest_no_route', __('No route was found matching the URL and request method.'), ['status' => 404]);
    }
}
