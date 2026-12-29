<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Slice 10: WordPress sessions opened from the panel (SLICE-10 §4.3 step 8, §4.5, §5.2).
 *
 * Opening: wp_set_auth_cookie($uid, false, is_ssl()) with three hooks scoped to that one call — auth_cookie_expiration
 * = 3600 (session cookie, no "remember me"), attach_session_information adds {"panel_login":{op_id, actor, actor_label,
 * exp}}, set_logged_in_cookie hands over the session token, of which only sha256(token) is stored with the ticket. That
 * hash is exactly the "verifier" under which WordPress keys the session (WP_Session_Tokens::hash_token(),
 * wp-includes/class-wp-session-tokens.php: `hash( 'sha256', $token )`).
 *
 * Ending one session by that hash (WordPress 7.1.5 source): WP_Session_Tokens has no public method that takes a
 * verifier — destroy($token) needs the token, get_session()/update_session() are protected — so the connector does what
 * the default manager WP_User_Meta_Session_Tokens::update_session($verifier, null) does, through the public meta API:
 * read user meta `session_tokens` (array keyed by verifier), unset the key, update_user_meta / delete_user_meta when
 * empty (class-wp-user-meta-session-tokens.php, get_sessions() / update_session() / update_sessions()). This is done
 * only when the filter `session_token_manager` still names WP_User_Meta_Session_Tokens; with another manager (object
 * cache, custom tables) the connector ends all sessions of that account (WP_Session_Tokens::destroy_all(), public). On
 * top of that, every request carrying a panel session cookie is checked here (determine_current_user, priority 99): a
 * session that the connector ended, that is past its 12 h on the connector clock, or that belongs to a site no longer
 * open for panel login (unpaired, paused, safe mode, switch off) is not accepted and its cookie is cleared.
 *
 * Ending: all panel sessions on pause / safe mode (update of the state option), unpair, uninstall, deactivation, switch
 * off; those of one account when its panel login is disabled or its role changes; one session with "End" in wp-admin.
 *
 * No lasting credentials from a panel session (review M1): while the request runs in a panel session, Application
 * Passwords are unavailable (wp_is_application_passwords_available_for_user → false: profile page, authorize-application,
 * REST), and no password or e-mail change and no new account is accepted (wp-admin: user_profile_update_errors,
 * personal_options_update, the e-mail confirmation link; REST: /wp/v2/users with password or email, and every
 * application-passwords route). These would outlive the 12 h and every stop switch.
 *
 * "Require this site's 2FA" (review L3): wp_login is fired after the session is opened; a 2FA plugin such as Two Factor
 * then ends that session and, after its code, calls wp_set_auth_cookie() again with its own lifetime. For that, a marker
 * (user meta {key}_panel_2fa, 5 min, set only while wp_login runs and removed when no plugin took over) makes the next
 * session of that account a panel session too: same end time, panel_login data, its sha256 replaces the ticket's, the
 * earlier one is removed. If the panel session ended meanwhile, the new session is refused at its first request.
 */
final class LoginSessions
{
    private const MANAGER = 'WP_User_Meta_Session_Tokens';

    public static function boot(): void
    {
        add_filter('determine_current_user', [self::class, 'enforce'], 99);
        add_action('set_user_role', [self::class, 'roleSet'], 10, 3);
        add_action('add_user_role', [self::class, 'roleChanged'], 10, 1);
        add_action('remove_user_role', [self::class, 'roleChanged'], 10, 1);
        add_action('profile_update', [self::class, 'profileUpdated'], 10, 2);
        add_action('deleted_user', [self::class, 'userDeleted'], 10, 1);
        add_action('update_option_' . Config::key('state'), [self::class, 'stateChanged'], 10, 2);
        add_action('admin_bar_menu', [self::class, 'adminBar'], 100);
        add_action('admin_notices', [self::class, 'notice']);
        // M1: no lasting credentials from a panel session
        add_filter('wp_is_application_passwords_available_for_user', [self::class, 'appPasswords'], PHP_INT_MAX, 2);
        add_filter('rest_request_before_callbacks', [self::class, 'restGuard'], 10, 3);
        add_action('personal_options_update', [self::class, 'ownEmailGuard'], 1, 1);
        add_action('user_profile_update_errors', [self::class, 'profileGuard'], 1, 3);
        add_action('load-profile.php', [self::class, 'newEmailGuard'], 1, 0);
        // L3: the session a 2FA plugin opens after its code, for a panel login with "require this site's 2FA"
        add_filter('auth_cookie_expiration', [self::class, 'markerExpiration'], PHP_INT_MAX - 1, 3);
        add_filter('attach_session_information', [self::class, 'markerSession'], PHP_INT_MAX - 1, 2);
        add_action('set_logged_in_cookie', [self::class, 'markerToken'], PHP_INT_MAX - 1, 6);
    }

    public const MARKER_SECONDS = 300;

    private static ?bool $panelRequest = null;
    private static bool $emailBlocked = false;

    public static function markerKey(): string
    {
        return Config::key('panel_2fa');
    }

    /**
     * The current request carries the cookie of a session opened from the panel (open or already ended: either way it
     * must not mint credentials). Reads the cookie only, never the current user (safe inside determine_current_user).
     */
    public static function requestIsPanel(): bool
    {
        if (self::$panelRequest !== null) {
            return self::$panelRequest;
        }
        $r = false;
        if ((int) get_option(Config::key('login_live'), 0) === 1 && LoginStore::tableExists()) {
            $token = self::cookieToken();
            $r = $token !== null && LoginStore::bySession(hash('sha256', $token)) !== null;
        }
        return self::$panelRequest = $r;
    }

    private static function refusalText(): string
    {
        Plugin::textdomain();
        return __('Not possible in a session opened from the panel: log in with your own password to change passwords, e-mail addresses, application passwords or to add accounts.', 'site-connector');
    }

    /** @param mixed $available */
    public static function appPasswords($available, $user)
    {
        return self::requestIsPanel() ? false : $available;
    }

    /**
     * REST: in a panel session, no application-password route and no users write with a password or an e-mail.
     * @param mixed $response
     * @param mixed $handler
     * @return mixed
     */
    public static function restGuard($response, $handler, $request)
    {
        if (!($request instanceof \WP_REST_Request) || in_array($request->get_method(), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return $response;
        }
        $route = (string) $request->get_route();
        if (preg_match('#\A/wp/v2/users(/|\z)#', $route) !== 1 || !self::requestIsPanel()) {
            return $response;
        }
        $params = $request->get_params();
        if (strpos($route, '/application-passwords') !== false || array_key_exists('password', $params) || array_key_exists('email', $params)) {
            return new \WP_Error('rest_panel_session', self::refusalText(), ['status' => 403]);
        }
        return $response;
    }

    /** Own profile: an e-mail change would go through a confirmation link; it is stopped before WordPress sends it. */
    public static function ownEmailGuard($userId): void
    {
        if (!self::requestIsPanel() || !isset($_POST['email'])) {
            return;
        }
        $u = get_userdata((int) $userId);
        $want = sanitize_email((string) wp_unslash($_POST['email']));
        if ($u instanceof \WP_User && strcasecmp($want, (string) $u->user_email) !== 0) {
            $_POST['email'] = wp_slash((string) $u->user_email);
            self::$emailBlocked = true;
        }
    }

    /** wp-admin user forms (own profile, other users, new user): no password, no e-mail change, no new account. */
    public static function profileGuard($errors, $update, $user): void
    {
        if (!($errors instanceof \WP_Error) || !self::requestIsPanel()) {
            return;
        }
        $blocked = self::$emailBlocked || !$update || !empty($user->user_pass);
        if (!$blocked && isset($user->ID, $user->user_email)) {
            $old = get_userdata((int) $user->ID);
            $blocked = $old instanceof \WP_User && strcasecmp((string) $old->user_email, (string) $user->user_email) !== 0;
        }
        if ($blocked) {
            $errors->add('panel_session', self::refusalText());
        }
    }

    /** The confirmation link of an e-mail change (profile.php?newuseremail=…) is not accepted in a panel session. */
    public static function newEmailGuard(): void
    {
        if (isset($_GET['newuseremail']) && self::requestIsPanel()) {
            wp_die(esc_html(self::refusalText()), '', ['response' => 403]);
        }
    }

    /** @return array{op_id:string,actor:string,actor_label:string,exp:int,until:int}|null a valid 2FA marker of the account */
    private static function marker(int $userId): ?array
    {
        if ($userId < 1) {
            return null;
        }
        $m = get_user_meta($userId, self::markerKey(), true);
        $now = LoginStore::now();
        if (!is_array($m) || !isset($m['op_id'], $m['exp'], $m['until']) || (int) $m['until'] <= $now || (int) $m['exp'] <= $now) {
            return null;
        }
        return ['op_id' => (string) $m['op_id'], 'actor' => (string) ($m['actor'] ?? ''), 'actor_label' => (string) ($m['actor_label'] ?? ''),
            'exp' => (int) $m['exp'], 'until' => (int) $m['until']];
    }

    /** @param mixed $length */
    public static function markerExpiration($length, $userId = 0, $remember = false)
    {
        $m = self::marker((int) $userId);
        return $m === null ? $length : max(60, $m['exp'] - LoginStore::now());
    }

    /** @param mixed $session */
    public static function markerSession($session, $userId)
    {
        $m = self::marker((int) $userId);
        if ($m === null) {
            return $session;
        }
        $session = is_array($session) ? $session : [];
        $session['panel_login'] = ['op_id' => $m['op_id'], 'actor' => $m['actor'], 'actor_label' => $m['actor_label'], 'exp' => $m['exp']];
        return $session;
    }

    public static function markerToken($cookie, $expire, $expiration, $userId, $scheme, $token = ''): void
    {
        $uid = (int) $userId;
        $m = self::marker($uid);
        if ($m === null || !is_string($token) || $token === '') {
            return;
        }
        delete_user_meta($uid, self::markerKey());
        $row = LoginStore::find($m['op_id']);
        if ($row === null || (int) $row['user_id'] !== $uid) {
            return;
        }
        $old = strtolower((string) ($row['session_hex'] ?? ''));
        $new = hash('sha256', $token);
        if ($old !== '' && $old !== $new) {
            self::destroy($uid, $old);
        }
        LoginStore::setSession($m['op_id'], $new, $m['exp']);
    }

    /**
     * Opens the session of a used ticket. Returns false when WordPress did not hand over a token.
     * @param array<string,mixed> $t ticket row
     */
    public static function open(\WP_User $user, array $t, int $now): bool
    {
        $uid = (int) $user->ID;
        $exp = $now + LoginStore::SESSION_SECONDS;
        $token = null;
        $tokenExp = null;
        $fExp = static function () {
            return LoginStore::SESSION_SECONDS;
        };
        $fInfo = static function ($session, $userId) use ($uid, $t, $exp) {
            if ((int) $userId === $uid) {
                $session = is_array($session) ? $session : [];
                $session['panel_login'] = ['op_id' => (string) $t['op_id'], 'actor' => (string) $t['actor'],
                    'actor_label' => (string) $t['actor_label'], 'exp' => $exp];
            }
            return $session;
        };
        $fTok = static function ($cookie, $expire, $expiration, $userId, $scheme, $tok) use ($uid, &$token, &$tokenExp): void {
            if ((int) $userId === $uid && is_string($tok) && $tok !== '') {
                $token = $tok;
                $tokenExp = (int) $expiration;
            }
        };
        add_filter('auth_cookie_expiration', $fExp, PHP_INT_MAX, 0);
        add_filter('attach_session_information', $fInfo, PHP_INT_MAX, 2);
        add_action('set_logged_in_cookie', $fTok, PHP_INT_MAX, 6);
        try {
            wp_set_auth_cookie($uid, false, is_ssl());
        } finally {
            remove_filter('auth_cookie_expiration', $fExp, PHP_INT_MAX);
            remove_filter('attach_session_information', $fInfo, PHP_INT_MAX);
            remove_action('set_logged_in_cookie', $fTok, PHP_INT_MAX);
        }
        if ($token === null) {
            return false;
        }
        // with the dev clock offset, the end of the session on the connector clock
        LoginStore::setSession((string) $t['op_id'], hash('sha256', $token), $exp);
        $s = WpStore::state();
        $org = (string) ($s['org_name'] ?? '');
        do_action(Config::key('panel_login'), $uid, ['op_id' => (string) $t['op_id'], 'actor' => (string) $t['actor'],
            'actor_label' => (string) $t['actor_label'], 'exp' => $exp, 'org' => $org]);
        if (!LoginStore::actorSeenOn($uid, (string) $t['actor'], (string) $t['op_id'])) {
            self::mailFirstLogin($user, (string) $t['actor_label'], $org);
        }
        if (LoginStore::settings()['require_site_2fa']) {
            // the site's own 2FA (e.g. Two Factor on wp_login) takes over: it may end this session, ask for its code and
            // end the request; the session it opens after the code is a panel session too (marker, see the class docs)
            update_user_meta($uid, self::markerKey(), ['op_id' => (string) $t['op_id'], 'actor' => (string) $t['actor'],
                'actor_label' => (string) $t['actor_label'], 'exp' => $exp, 'until' => LoginStore::now() + self::MARKER_SECONDS]);
            do_action('wp_login', $user->user_login, $user);
            delete_user_meta($uid, self::markerKey());
        }
        return true;
    }

    private static function mailFirstLogin(\WP_User $user, string $actorLabel, string $org): void
    {
        $to = (string) $user->user_email;
        if ($to === '' || !is_email($to)) {
            return;
        }
        Plugin::textdomain();
        /* translators: 1: site name */
        $subject = sprintf(__('[%1$s] Login from the panel to your account', 'site-connector'), wp_specialchars_decode((string) get_option('blogname'), ENT_QUOTES));
        /* translators: 1: person in the panel, 2: organization, 3: WordPress login, 4: connector name */
        $body = sprintf(__("%1\$s from %2\$s logged in to your account %3\$s through the panel.\n\nIf you do not expect this, turn off panel login in Settings → %4\$s → Panel login.", 'site-connector'),
            $actorLabel, $org, (string) $user->user_login, Config::name());
        wp_mail($to, $subject, $body);
    }

    // ------------------------------------------------------------------ ending

    public static function endAll(string $reason): void
    {
        if (!LoginStore::tableExists()) {
            return;
        }
        self::endRows(LoginStore::openSessions(), $reason);
        update_option(Config::key('login_live'), 0, true);
    }

    public static function endForUser(int $userId, string $reason): void
    {
        if (LoginStore::tableExists()) {
            self::endRows(LoginStore::openSessions($userId), $reason);
        }
    }

    public static function endOne(string $opId, string $reason = 'ended'): void
    {
        if (LoginStore::tableExists()) {
            self::endRows(LoginStore::openSessions(null, $opId), $reason);
        }
    }

    /** @param array<int,array<string,mixed>> $rows */
    private static function endRows(array $rows, string $reason): void
    {
        $now = time();
        foreach ($rows as $r) {
            if (!empty($r['session_hex'])) {
                self::destroy((int) $r['user_id'], (string) $r['session_hex']);
            }
            LoginStore::markEnded((string) $r['op_id'], $now, $reason);
        }
    }

    /** Removes the WordPress session whose verifier (sha256 hex of the token) is $verifier. */
    public static function destroy(int $userId, string $verifier): void
    {
        if ($userId < 1 || preg_match('/\A[0-9a-f]{64}\z/', $verifier) !== 1) {
            return;
        }
        if (apply_filters('session_token_manager', self::MANAGER) !== self::MANAGER) {
            \WP_Session_Tokens::get_instance($userId)->destroy_all();
            return;
        }
        $sessions = get_user_meta($userId, 'session_tokens', true);
        if (!is_array($sessions) || !array_key_exists($verifier, $sessions)) {
            return;
        }
        unset($sessions[$verifier]);
        if ($sessions === []) {
            delete_user_meta($userId, 'session_tokens');
        } else {
            update_user_meta($userId, 'session_tokens', $sessions);
        }
    }

    // ------------------------------------------------------------------ hooks

    /** determine_current_user: a panel session that was ended, is past 12 h or whose site is closed is not accepted. */
    public static function enforce($userId)
    {
        if (!is_int($userId) || $userId < 1 || (int) get_option(Config::key('login_live'), 0) !== 1) {
            return $userId;
        }
        $token = self::cookieToken();
        if ($token === null) {
            return $userId;
        }
        $row = LoginStore::bySession(hash('sha256', $token));
        if ($row === null || (int) $row['user_id'] !== $userId) {
            return $userId;
        }
        $now = LoginStore::now();
        $reason = null;
        if ($row['ended_at'] !== null) {
            $reason = (string) ($row['ended_reason'] ?? 'ended');
        } elseif ($row['session_exp'] !== null && $now >= (int) $row['session_exp']) {
            $reason = 'expired';
        } elseif (!LoginPolicy::siteOpen()) {
            $reason = 'site_closed';
        }
        if ($reason === null) {
            return $userId;
        }
        if ($reason === 'site_closed') {
            self::endAll($reason);
        } else {
            self::endOne((string) $row['op_id'], $reason);
            \WP_Session_Tokens::get_instance($userId)->destroy($token);
        }
        if (!headers_sent()) {
            wp_clear_auth_cookie();
        }
        return false;
    }

    /** Session token of the request's auth cookies (logged_in, auth or secure_auth), or null. */
    private static function cookieToken(): ?string
    {
        foreach (['logged_in', is_ssl() ? 'secure_auth' : 'auth'] as $scheme) {
            $c = wp_parse_auth_cookie('', $scheme);
            if (is_array($c) && isset($c['token']) && is_string($c['token']) && $c['token'] !== '') {
                return $c['token'];
            }
        }
        return null;
    }

    public static function roleSet($userId, $role, $oldRoles): void
    {
        if (array_values((array) $oldRoles) !== [(string) $role]) {
            self::endForUser((int) $userId, 'role_changed');
        }
    }

    public static function roleChanged($userId): void
    {
        self::endForUser((int) $userId, 'role_changed');
    }

    public static function profileUpdated($userId, $old): void
    {
        $u = get_userdata((int) $userId);
        if ($old instanceof \WP_User && $u instanceof \WP_User) {
            $a = array_values((array) $old->roles);
            $b = array_values((array) $u->roles);
            sort($a);
            sort($b);
            if ($a !== $b) {
                self::endForUser((int) $userId, 'role_changed');
            }
        }
    }

    public static function userDeleted($userId): void
    {
        self::endForUser((int) $userId, 'user_deleted');
    }

    /** Any write of the state option that pauses, enters safe mode or unpairs ends every panel session. */
    public static function stateChanged($old, $new): void
    {
        if (!is_array($new) || empty($new['paired'])) {
            self::endAll('unpaired');
        } elseif (!empty($new['paused'])) {
            self::endAll('paused');
        } elseif (!empty($new['safe_mode'])) {
            self::endAll('safe_mode');
        }
    }

    // ------------------------------------------------------------------ visible notice (§5.2)

    /** @return array<string,mixed>|null the open panel session of the current request */
    public static function current(): ?array
    {
        if (!is_user_logged_in() || (int) get_option(Config::key('login_live'), 0) !== 1) {
            return null;
        }
        $token = wp_get_session_token();
        if ($token === '') {
            return null;
        }
        $row = LoginStore::bySession(hash('sha256', $token));
        return $row !== null && $row['ended_at'] === null ? $row + ['token' => $token] : null;
    }

    public static function adminBar(\WP_Admin_Bar $bar): void
    {
        $row = self::current();
        if ($row === null) {
            return;
        }
        $s = WpStore::state();
        $until = wp_date((string) get_option('time_format', 'H:i'), (int) $row['session_exp']);
        /* translators: 1: organization, 2: person in the panel, 3: time the session ends */
        $title = sprintf(__('Logged in from the panel %1$s by %2$s — session until %3$s', 'site-connector'),
            (string) ($s['org_name'] ?? ''), (string) $row['actor_label'], (string) $until);
        $bar->add_node([
            'id' => Config::key('panel_login'),
            'parent' => 'top-secondary',
            'title' => '<span class="ab-icon dashicons dashicons-shield" aria-hidden="true" style="margin-top:2px"></span><span class="ab-label">'
                . esc_html($title) . '</span>',
            'href' => false,
            'meta' => ['title' => $title],
        ]);
        $bar->add_node([
            'id' => Config::key('panel_login') . '_logout',
            'parent' => Config::key('panel_login'),
            'title' => esc_html__('Log out', 'site-connector'),
            'href' => wp_logout_url(),
        ]);
    }

    /** One-time notice on the first wp-admin page of a panel session (flag kept in the session through the public API). */
    public static function notice(): void
    {
        $row = self::current();
        if ($row === null) {
            return;
        }
        $m = \WP_Session_Tokens::get_instance(get_current_user_id());
        $session = $m->get((string) $row['token']);
        if (!is_array($session) || !empty($session['panel_login']['notice_shown'])) {
            return;
        }
        $session['panel_login'] = (isset($session['panel_login']) && is_array($session['panel_login']) ? $session['panel_login'] : []) + ['notice_shown' => true];
        $session['panel_login']['notice_shown'] = true;
        $m->update((string) $row['token'], $session);
        $s = WpStore::state();
        /* translators: 1: person in the panel, 2: organization, 3: time the session ends */
        $msg = sprintf(__('You were logged in from the panel by %1$s (%2$s). This session ends at %3$s.', 'site-connector'),
            (string) $row['actor_label'], (string) ($s['org_name'] ?? ''), wp_date((string) get_option('time_format', 'H:i'), (int) $row['session_exp']));
        echo '<div class="notice notice-info is-dismissible"><p>' . esc_html($msg) . '</p></div>';
    }
}
