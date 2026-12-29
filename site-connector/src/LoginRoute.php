<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;

/**
 * Receive route of the panel login ticket (SLICE-10 §4.3): POST {home}/?{slug}=login, application/x-www-form-urlencoded,
 * exactly the fields op_id and v. The handler is added (init, priority 1) only when the site is paired, the crypto backend
 * works, it is not paused, not in safe mode, not a Multisite and the switch is on; in every other state — and for GET,
 * HEAD, other fields, a v in the query string, a wrong Origin, a closed route — the parameter is ignored and WordPress
 * answers as without the connector (CR-01). Cheap checks first, no asymmetric crypto.
 *
 *  1. POST, body ≤ 512 B, exactly op_id (lower-case UUID) and v (43 base64url characters), nothing else in the query
 *  2. Origin equal to the build's panel_origin; Sec-Fetch-Mode / Sec-Fetch-Dest, when sent: navigate / document
 *  3. route not closed for this client (LoginLimit: 100 failures of one client, or 1000 of all clients, in 60 min close it
 *     for 15 min — for that client, or for everybody)
 *  4. ticket exists, pending, not past exp (connector clock)
 *  5. hash_equals(h, sha256(raw v)); a wrong v counts, the third burns the ticket
 *  6. atomic pending → used (one of many parallel requests wins)
 *  7. re-check of the switch and the account (§4.2 steps 1, 3, 4, 5, 6)
 *  8. session of 12 h (LoginSessions::open), wp_login only with "require site 2FA"
 *  9. 303 to admin_url(target), Cache-Control: no-store, Referrer-Policy: no-referrer
 * Steps 4–7 end in one identical 403 page (no oracle); the reason only goes to the local log.
 */
final class LoginRoute
{
    public const MAX_BODY = 512;

    /** Called at plugin load: adds the handler only when the route may exist. */
    public static function boot(): void
    {
        $slug = Config::slug();
        if (!isset($_GET[$slug]) || $_GET[$slug] !== 'login') {
            return;
        }
        if (!LoginPolicy::siteOpen()) {
            return;
        }
        add_action('init', [self::class, 'handle'], 1);
    }

    public static function handle(): void
    {
        // 1. method, query, size, content type, exactly two well-formed fields
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || count($_GET) !== 1) {
            return;
        }
        $ct = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''))[0]));
        if ($ct !== 'application/x-www-form-urlencoded' || (int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > self::MAX_BODY) {
            return;
        }
        $raw = (string) file_get_contents('php://input', false, null, 0, self::MAX_BODY + 1);
        if ($raw === '' || strlen($raw) > self::MAX_BODY) {
            return;
        }
        $fields = self::fields($raw);
        if ($fields === null) {
            return;
        }
        [$opId, $v] = $fields;
        $h = Bodies::loginVerifierHash($v);
        if ($h === null) {
            return;
        }
        // 2. Origin of the panel (login CSRF), navigation of a document
        $origin = Config::panelOrigin();
        $sent = isset($_SERVER['HTTP_ORIGIN']) ? (string) $_SERVER['HTTP_ORIGIN'] : null;
        if ($origin === '' || $sent === null || !hash_equals($origin, $sent)) {
            return;
        }
        if ((isset($_SERVER['HTTP_SEC_FETCH_MODE']) && $_SERVER['HTTP_SEC_FETCH_MODE'] !== 'navigate')
            || (isset($_SERVER['HTTP_SEC_FETCH_DEST']) && $_SERVER['HTTP_SEC_FETCH_DEST'] !== 'document')) {
            return;
        }
        WpStore::ensureSchema();
        $now = LoginStore::now();
        // 3. route closed after too many failures (of this client, or site-wide)
        $client = LoginLimit::clientKey((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
        if (LoginStore::lockedFor($now, $client) !== null) {
            return;
        }
        // 4. ticket
        $t = LoginStore::find($opId);
        if ($t === null) {
            self::refuse($now, $client, null, 'unknown_op');
        }
        if ($t['state'] !== 'pending') {
            self::refuse($now, $client, $t, 'state_' . $t['state']);
        }
        if ($now > (int) $t['exp_at']) {
            LoginStore::expire($opId, $now);
            self::refuse($now, $client, $t, 'expired');
        }
        // 5. verifier
        if (!hash_equals((string) $t['h'], $h)) {
            LoginStore::wrongVerifier($opId);
            self::refuse($now, $client, $t, 'bad_verifier');
        }
        // 6. atomic use
        $ip = self::ip();
        if (!LoginStore::consume($opId, $now, $ip, hash('sha256', (string) ($_SERVER['HTTP_USER_AGENT'] ?? '')))) {
            self::refuse($now, $client, $t, 'race');
        }
        // 7. re-check: the switch, the account (it may have been disabled, removed, renamed or raised meanwhile)
        $detail = !LoginStore::settings()['enabled'] ? 'login_off' : LoginPolicy::accountRefusal((int) $t['user_id'], (string) $t['login']);
        if ($detail !== null) {
            LoginStore::refuseUsed($opId, 'recheck_' . $detail);
            self::refuse($now, $client, $t, 'recheck_' . $detail);
        }
        // 8. session
        $user = get_userdata((int) $t['user_id']);
        if (!($user instanceof \WP_User) || !LoginSessions::open($user, $t, $now)) {
            LoginStore::refuseUsed($opId, 'no_session');
            self::refuse($now, $client, $t, 'no_session');
        }
        // 9. redirect (no secret in the address)
        $path = Bodies::SITE_LOGIN_TARGETS[(string) $t['target']] ?? '';
        nocache_headers();
        header('Cache-Control: no-store', true);
        header('Referrer-Policy: no-referrer', true);
        header('Location: ' . admin_url($path), true, 303);
        exit;
    }

    /**
     * Exactly two fields op_id and v, each once, urlencoded, nothing else.
     * @return array{0:string,1:string}|null
     */
    public static function fields(string $raw): ?array
    {
        $parts = explode('&', $raw);
        if (count($parts) !== 2) {
            return null;
        }
        $got = [];
        foreach ($parts as $p) {
            $kv = explode('=', $p, 2);
            if (count($kv) !== 2) {
                return null;
            }
            $k = urldecode($kv[0]);
            if (($k !== 'op_id' && $k !== 'v') || isset($got[$k])) {
                return null;
            }
            $got[$k] = urldecode($kv[1]);
        }
        if (!isset($got['op_id'], $got['v'])
            || preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/', $got['op_id']) !== 1
            || preg_match('/\A[A-Za-z0-9_-]{43}\z/', $got['v']) !== 1) {
            return null;
        }
        return [$got['op_id'], $got['v']];
    }

    private static function ip(): string
    {
        $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
        return filter_var($ip, FILTER_VALIDATE_IP) !== false ? substr($ip, 0, 45) : '';
    }

    /**
     * Steps 4–7: one 403 page for every reason (the reason only in the local log), counted for the site limit.
     * @param array<string,mixed>|null $t
     */
    private static function refuse(int $now, string $client, ?array $t, string $why): void
    {
        LoginStore::recordFailure($now, $client);
        if ($t !== null) {
            global $wpdb;
            $tbl = LoginStore::table();
            // keep the first reason of a used/refused ticket; record the latest one of a pending/expired/burned one
            $wpdb->query($wpdb->prepare("UPDATE {$tbl} SET refuse_reason = %s WHERE op_id = %s AND state IN ('pending','expired','burned')",
                substr($why, 0, 32), (string) $t['op_id']));
        }
        Plugin::textdomain();
        $pl = strpos((string) get_locale(), 'pl') === 0;
        status_header(403);
        nocache_headers();
        header('Content-Type: text/html; charset=utf-8', true);
        header('Cache-Control: no-store', true);
        header('Referrer-Policy: no-referrer', true);
        header('X-Content-Type-Options: nosniff', true);
        header('X-Frame-Options: DENY', true);
        $title = __('Login link not valid', 'site-connector');
        $msg = __('The login link has expired or was already used. Go back to the panel and click "WP Admin" again.', 'site-connector');
        echo '<!DOCTYPE html><html lang="' . ($pl ? 'pl' : 'en') . '"><head><meta charset="utf-8"><meta name="robots" content="noindex">'
            . '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html($title) . '</title></head>'
            . '<body style="font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;max-width:36em;margin:4em auto;padding:0 1em;color:#1d2327">'
            . '<h1 style="font-size:1.4em">' . esc_html($title) . '</h1><p>' . esc_html($msg) . '</p></body></html>';
        exit;
    }
}
