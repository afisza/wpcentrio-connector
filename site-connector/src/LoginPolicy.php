<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;

/**
 * Slice 10: the rules of the panel login that the command (SiteLogin), the receive route (LoginRoute), the sessions
 * (LoginSessions), wp-admin (LoginAdmin) and diagnose share. The connector never creates a WordPress account, never
 * changes a role, a password or another plugin's settings; it only reads them.
 */
final class LoginPolicy
{
    /** Capabilities that make an account "code capable" (spec §4.2 step 5). */
    public const CODE_CAPS = ['install_plugins', 'edit_plugins', 'edit_themes', 'update_core', 'unfiltered_html', 'edit_users', 'promote_users'];
    /** Active plugin directory → two_factor.plugin (detection by slug only; their options are never read). */
    public const TWO_FACTOR = [
        'two-factor' => 'two-factor',
        'wordfence-login-security' => 'wordfence-ls',
        'wordfence' => 'wordfence-ls',
        'wp-2fa' => 'wp-2fa',
        'two-factor-authentication' => 'other',
        'google-authenticator' => 'other',
        'miniorange-2-factor-authentication' => 'other',
        'wp-google-authenticator' => 'other',
        'two-factor-login-telegram' => 'other',
        'loginizer' => 'other',
    ];

    public static function metaKey(): string
    {
        return Config::key('panel_login');
    }

    /** org_id of the current pairing ('' when unpaired). Consent and the switch are bound to it (review M2). */
    public static function orgId(): string
    {
        $s = WpStore::state();
        $org = $s !== null ? (string) ($s['org_id'] ?? '') : '';
        return preg_match('/\A[0-9a-f-]{36}\z/', $org) === 1 ? $org : '';
    }

    /**
     * The site state in which panel login may exist at all: paired, crypto ready, not paused, not in safe mode, not a
     * Multisite, the switch on (no asymmetric crypto here: the receive route must stay cheap).
     */
    public static function siteOpen(): bool
    {
        if (Config::panelOrigin() === '' || !Plugin::cryptoReady() || is_multisite()) {
            return false; // no panel origin: a build without panel login (tools/build-connector.php --without-login)
        }
        $s = WpStore::state();
        if ($s === null || !empty($s['paused']) || !empty($s['safe_mode'])) {
            return false;
        }
        $f = WpStore::files($s)->readState();
        if ($f !== null && (!empty($f['paused']) || !empty($f['safe_mode']) || !empty($f['unpaired']))) {
            return false;
        }
        return LoginStore::settings()['enabled'];
    }

    /** home is https://, or (dev build only) a loopback http address of the local test sites. */
    public static function httpsOk(): bool
    {
        $home = WpStore::rawOption('home');
        $scheme = strtolower((string) parse_url($home, PHP_URL_SCHEME));
        if ($scheme === 'https') {
            return true;
        }
        if ($scheme === 'http' && Config::profile() === 'dev') {
            $host = strtolower((string) parse_url($home, PHP_URL_HOST));
            return in_array($host, ['127.0.0.1', 'localhost'], true);
        }
        return false;
    }

    public static function isHttps(): bool
    {
        return strtolower((string) parse_url(WpStore::rawOption('home'), PHP_URL_SCHEME)) === 'https';
    }

    public static function codeCapable(\WP_User $u): bool
    {
        foreach (self::CODE_CAPS as $cap) {
            if (user_can($u, $cap)) {
                return true;
            }
        }
        return false;
    }

    /** @return array{enabled_at:int,code_ack:bool}|null null also when the consent belongs to another pairing (org_id) */
    public static function accountMeta(int $userId): ?array
    {
        $m = get_user_meta($userId, self::metaKey(), true);
        if (!is_array($m) || !isset($m['enabled_at'])) {
            return null;
        }
        // consent given while paired with another organization (or before an unpair) does not count
        $org = self::orgId();
        if ($org === '' || !isset($m['org_id']) || !is_string($m['org_id']) || !hash_equals($org, $m['org_id'])) {
            return null;
        }
        return ['enabled_at' => (int) $m['enabled_at'], 'code_ack' => ($m['code_ack'] ?? false) === true];
    }

    /**
     * Enable panel login on an account: only the logged-in owner of the account, for itself, after its password.
     * @return string ok | not_owner | password | ack | site_off
     */
    public static function enableOwnAccount(\WP_User $user, string $password, bool $ack): string
    {
        if (get_current_user_id() !== (int) $user->ID || (int) $user->ID < 1) {
            return 'not_owner';
        }
        if (!self::siteOpen()) {
            return 'site_off';
        }
        if ($password === '' || !wp_check_password($password, $user->user_pass, $user->ID)) {
            return 'password';
        }
        $code = self::codeCapable($user);
        if ($code && !$ack) {
            return 'ack';
        }
        update_user_meta((int) $user->ID, self::metaKey(), ['enabled_at' => time(), 'code_ack' => $code && $ack, 'org_id' => self::orgId()]);
        return 'ok';
    }

    /** Unpair: the switch off and every account's consent removed (both belong to the pairing's organization). */
    public static function forgetConsent(): void
    {
        $o = get_option(Config::key('login'));
        $o = is_array($o) ? $o : [];
        LoginStore::saveSettings(['enabled' => false, 'org_id' => '', 'enabled_by' => 0, 'enabled_at' => 0,
            'require_site_2fa' => ($o['require_site_2fa'] ?? false) === true]);
        delete_metadata('user', 0, self::metaKey(), '', true);
    }

    /** Disable panel login on an account (the owner, or an administrator for any account); ends its panel sessions. */
    public static function disableAccount(int $userId, string $reason): void
    {
        delete_user_meta($userId, self::metaKey());
        LoginSessions::endForUser($userId, $reason);
    }

    /**
     * Account checks of spec §4.2 steps 3–6 (also re-checked at the receive, §4.3 step 7).
     * @return string|null refusal detail (login_account | login_account_off | login_code_ack) or null
     */
    public static function accountRefusal(int $userId, string $login): ?string
    {
        $u = get_userdata($userId);
        if (!($u instanceof \WP_User) || !hash_equals((string) $u->user_login, $login) || strlen((string) $u->user_login) !== strlen($login)) {
            return 'login_account';
        }
        $meta = self::accountMeta($userId);
        if ($meta === null) {
            return 'login_account_off';
        }
        if (self::codeCapable($u) && !$meta['code_ack']) {
            return 'login_code_ack';
        }
        // blocked by what the connector can read without changing it: no role, marked as spam
        if (array_values(array_filter((array) $u->roles)) === [] || !empty($u->spam) || (int) ($u->user_status ?? 0) === 1) {
            return 'login_account';
        }
        return null;
    }

    /** two_factor.plugin from the active plugins' directory names, or null. */
    public static function twoFactorPlugin(): ?string
    {
        $found = null;
        foreach ((array) get_option('active_plugins', []) as $file) {
            $dir = strtolower(explode('/', (string) $file)[0]);
            if (isset(self::TWO_FACTOR[$dir])) {
                $p = self::TWO_FACTOR[$dir];
                if ($found === null || $found === 'other') {
                    $found = $p;
                }
            }
        }
        return $found;
    }

    /** Role name for display / diagnose: the first role, [a-z0-9_-] only. */
    public static function role(\WP_User $u): string
    {
        $r = array_values(array_filter((array) $u->roles));
        $role = isset($r[0]) ? strtolower((string) $r[0]) : '';
        return preg_match('/\A[a-z0-9_-]{1,64}\z/', $role) === 1 ? $role : '';
    }

    /** Text for an answer: UTF-8, no control characters, at most $max bytes on a character boundary. */
    public static function text(string $s, int $max): string
    {
        $s = (string) preg_replace('/[\x00-\x1f\x7f]/', '', function_exists('wp_check_invalid_utf8') ? wp_check_invalid_utf8($s, true) : $s);
        if (strlen($s) <= $max) {
            return $s;
        }
        $s = substr($s, 0, $max);
        while ($s !== '' && preg_match('//u', $s) !== 1) {
            $s = substr($s, 0, -1);
        }
        return $s;
    }

    /** diagnose scope login (R0, reads only; SLICE-10-INTERFACES §1.2). @return array<string,mixed> */
    public static function diagnose(): array
    {
        $now = LoginStore::now();
        $s = LoginStore::settings();
        $users = get_users(['meta_key' => self::metaKey(), 'orderby' => 'ID', 'order' => 'ASC', 'number' => Bodies::LOGIN_MAX_ACCOUNTS,
            'fields' => 'all', 'count_total' => false]);
        $accounts = [];
        $haveTable = LoginStore::tableExists();
        foreach ($users as $u) {
            if (!($u instanceof \WP_User)) {
                continue;
            }
            $meta = self::accountMeta((int) $u->ID);
            $login = (string) $u->user_login;
            if ($meta === null || $login === '' || strlen($login) > 60 || preg_match('/[\x00-\x1f\x7f]/', $login) === 1) {
                continue;
            }
            $last = $haveTable ? LoginStore::lastLogin((int) $u->ID) : null;
            $accounts[] = [
                'code_ack' => $meta['code_ack'],
                'code_capable' => self::codeCapable($u),
                'display_name' => self::text((string) $u->display_name, 250),
                'enabled_at' => LoginStore::iso($meta['enabled_at']),
                'last_login_at' => $last === null ? null : LoginStore::iso($last),
                'login' => $login,
                'role' => self::role($u),
                'user_id' => (int) $u->ID,
            ];
        }
        $locked = LoginStore::lockedUntil($now);
        return ['login' => [
            'accounts' => $accounts,
            'enabled' => $s['enabled'],
            'https' => self::isHttps(),
            'locked_until' => $locked === null ? null : LoginStore::iso($locked),
            'logins_24h' => $haveTable ? LoginStore::loginsSince($now - 86400) : 0,
            'sessions_active' => $haveTable ? LoginStore::activeSessions($now) : 0,
            'two_factor' => ['plugin' => self::twoFactorPlugin(), 'require_site_2fa' => $s['require_site_2fa']],
        ]];
    }
}
