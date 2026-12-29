<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Slice 10 wp-admin: block "Panel login" on the connector page (paired sites, manage_options) and the "my account"
 * switch on the user's own profile page (any role). Spec §5.1:
 *  - site switch: on = administrator + password again; off = one click, ends every panel session;
 *  - my account: only the logged-in owner of the account, for itself, with its password; a code-capable account needs a
 *    second tick; an administrator can only DISABLE others (never enable an account for someone else);
 *  - lists: enabled accounts, active panel sessions (End), recent logins (200 entries / 90 days), 24 h counter;
 *  - 2FA: the detected plugin and "require site 2FA also for panel logins";
 *  - what the connector never does: create accounts, change roles or passwords.
 * Every label is escaped (esc_html / esc_attr), every form has a nonce.
 */
final class LoginAdmin
{
    private const ACTIONS = ['login_enable', 'login_disable', 'login_2fa', 'login_account_on', 'login_account_off', 'login_account_disable', 'login_session_end'];

    public static function init(): void
    {
        add_action('show_user_profile', [self::class, 'profile']);
        add_action('user_profile_update_errors', [self::class, 'profileSave'], 10, 3);
    }

    /** Handles the block's actions of the connector page (Admin::handle, after its nonce and capability check). @return array{0:string,1:string}|null notice */
    public static function handle(string $action, \WP_User $user): ?array
    {
        if (!in_array($action, self::ACTIONS, true)) {
            return null;
        }
        if (Config::panelOrigin() === '') {
            return ['error', __('Panel login is not available in this version of the connector.', 'site-connector')];
        }
        $pw = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
        switch ($action) {
            case 'login_enable':
                if ($pw === '' || !wp_check_password($pw, $user->user_pass, $user->ID)) {
                    return ['error', __('Wrong password.', 'site-connector')];
                }
                $s = LoginStore::settings();
                $s['enabled'] = true;
                $s['org_id'] = LoginPolicy::orgId();
                $s['enabled_by'] = (int) $user->ID;
                $s['enabled_at'] = time();
                LoginStore::saveSettings($s);
                return ['success', __('Panel login is allowed on this site. Each account still has to enable it for itself.', 'site-connector')];
            case 'login_disable':
                $s = LoginStore::settings();
                $s['enabled'] = false;
                LoginStore::saveSettings($s);
                LoginSessions::endAll('site_off');
                return ['success', __('Panel login is turned off. All sessions opened from the panel were ended.', 'site-connector')];
            case 'login_2fa':
                $want = !empty($_POST['require_site_2fa']);
                $s = LoginStore::settings();
                if (!$want && $s['require_site_2fa'] && ($pw === '' || !wp_check_password($pw, $user->user_pass, $user->ID))) {
                    return ['error', __('Wrong password.', 'site-connector')];
                }
                $s['require_site_2fa'] = $want;
                LoginStore::saveSettings($s);
                return ['success', __('Saved.', 'site-connector')];
            case 'login_account_on':
                return self::enableMessage(LoginPolicy::enableOwnAccount($user, $pw, !empty($_POST['code_ack'])));
            case 'login_account_off':
                LoginPolicy::disableAccount((int) $user->ID, 'account_off');
                return ['success', __('Panel login is turned off for your account.', 'site-connector')];
            case 'login_account_disable':
                $uid = isset($_POST['user_id']) ? (int) $_POST['user_id'] : 0;
                if ($uid > 0) {
                    LoginPolicy::disableAccount($uid, 'account_off');
                }
                return ['success', __('Panel login is turned off for that account.', 'site-connector')];
            case 'login_session_end':
                $op = isset($_POST['op_id']) ? (string) wp_unslash($_POST['op_id']) : '';
                if (preg_match('/\A[0-9a-f-]{36}\z/', $op) === 1) {
                    LoginSessions::endOne($op, 'ended_by_admin');
                }
                return ['success', __('The session was ended.', 'site-connector')];
        }
        return null;
    }

    /** @return array{0:string,1:string} */
    private static function enableMessage(string $r): array
    {
        switch ($r) {
            case 'ok':
                return ['success', __('Panel login is enabled for your account.', 'site-connector')];
            case 'password':
                return ['error', __('Wrong password.', 'site-connector')];
            case 'ack':
                return ['error', __('This account can install and edit code. Tick the confirmation first.', 'site-connector')];
            case 'site_off':
                return ['error', __('Panel login is off on this site.', 'site-connector')];
            default:
                return ['error', __('Only the owner of an account can enable panel login for it.', 'site-connector')];
        }
    }

    /** @param array<string,mixed> $state paired state */
    public static function render(array $state, callable $formOpen, callable $passwordField): void
    {
        $now = LoginStore::now();
        $s = LoginStore::settings();
        $org = (string) ($state['org_name'] ?? '');
        echo '<h2 id="connector-panel-login">' . esc_html__('Panel login', 'site-connector') . '</h2>';
        if (Config::panelOrigin() === '') {
            echo '<p>' . esc_html__('Panel login is not available in this version of the connector.', 'site-connector') . '</p>';
            return;
        }
        echo '<p>' . esc_html__('The connector never creates WordPress accounts and never changes roles or passwords. A person from the panel can only log in to an account whose owner enabled it here, after signing in to the panel.', 'site-connector') . '</p>';
        if (!LoginPolicy::httpsOk()) {
            echo '<div class="notice notice-warning inline"><p>' . esc_html__('This site does not use HTTPS: panel login is not possible.', 'site-connector') . '</p></div>';
        } elseif (!LoginPolicy::isHttps()) {
            echo '<p class="description">' . esc_html__('Login without HTTPS (developer mode).', 'site-connector') . '</p>';
        }
        $locked = LoginStore::lockedUntil($now);
        if ($locked !== null) {
            /* translators: %s: time */
            echo '<div class="notice notice-warning inline"><p>' . esc_html(sprintf(__('Too many failed panel logins: closed until %s.', 'site-connector'), wp_date('H:i', $locked))) . '</p></div>';
        }

        // site switch
        if ($s['enabled']) {
            /* translators: %s: organization */
            echo '<p><strong>' . esc_html(sprintf(__('Logging in to wp-admin from the panel %s is allowed.', 'site-connector'), $org)) . '</strong></p>';
            $formOpen('login_disable');
            submit_button(__('Turn off panel login', 'site-connector'), 'secondary', 'submit', false);
            echo '</form>';
        } else {
            $formOpen('login_enable');
            /* translators: %s: organization */
            echo '<p>' . esc_html(sprintf(__('Allow logging in to wp-admin from the panel %s', 'site-connector'), $org)) . '</p>';
            echo '<p><label for="connector-login-password">' . esc_html__('Confirm with your WordPress password', 'site-connector') . '</label><br>';
            $passwordField('connector-login-password');
            echo '</p>';
            submit_button(__('Allow panel login', 'site-connector'), 'primary', 'submit', false);
            echo '</form>';
        }

        // 2FA (§6)
        $tf = LoginPolicy::twoFactorPlugin();
        echo '<h3>' . esc_html__('Two-factor authentication', 'site-connector') . '</h3>';
        if ($tf !== null) {
            /* translators: %s: organization */
            echo '<p>' . esc_html(sprintf(__('A two-factor plugin is active. Panel login replaces this site\'s 2FA with the sign-in to the panel %s.', 'site-connector'), $org)) . '</p>';
        } else {
            echo '<p>' . esc_html__('No two-factor plugin detected. A panel login relies on the sign-in to the panel.', 'site-connector') . '</p>';
        }
        $formOpen('login_2fa');
        echo '<p><label><input type="checkbox" name="require_site_2fa" value="1"' . ($s['require_site_2fa'] ? ' checked' : '') . '> '
            . esc_html__('Require this site\'s 2FA also for panel logins', 'site-connector') . '</label></p>';
        if ($s['require_site_2fa']) {
            echo '<p><label for="connector-2fa-password">' . esc_html__('Password (needed to stop requiring 2FA)', 'site-connector') . '</label><br>';
            $passwordField('connector-2fa-password');
            echo '</p>';
        }
        submit_button(__('Save', 'site-connector'), 'secondary', 'submit', false);
        echo '</form>';

        // my account
        $me = wp_get_current_user();
        echo '<h3>' . esc_html__('My account', 'site-connector') . '</h3>';
        self::ownAccount($me, $s['enabled'], $formOpen, $passwordField);

        if (!LoginStore::tableExists()) {
            return;
        }
        /* translators: %d: number */
        echo '<p>' . esc_html(sprintf(__('Panel logins (24 h): %d', 'site-connector'), LoginStore::loginsSince($now - 86400))) . '</p>';

        // enabled accounts
        echo '<h3>' . esc_html__('Accounts with panel login enabled', 'site-connector') . '</h3>';
        $users = get_users(['meta_key' => LoginPolicy::metaKey(), 'orderby' => 'ID', 'number' => 200]);
        if ($users === []) {
            echo '<p>' . esc_html__('None.', 'site-connector') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Login', 'site-connector') . '</th><th>' . esc_html__('Role', 'site-connector')
                . '</th><th>' . esc_html__('Can change code', 'site-connector') . '</th><th>' . esc_html__('Enabled', 'site-connector') . '</th><th>'
                . esc_html__('Last login', 'site-connector') . '</th><th></th></tr></thead><tbody>';
            foreach ($users as $u) {
                $meta = LoginPolicy::accountMeta((int) $u->ID);
                if ($meta === null) {
                    continue;
                }
                $last = LoginStore::lastLogin((int) $u->ID);
                echo '<tr><td>' . esc_html((string) $u->user_login) . '</td><td>' . esc_html(LoginPolicy::role($u)) . '</td><td>'
                    . esc_html(LoginPolicy::codeCapable($u) ? __('yes', 'site-connector') : __('no', 'site-connector')) . '</td><td>'
                    . esc_html(wp_date('Y-m-d H:i', $meta['enabled_at'])) . '</td><td>' . esc_html($last === null ? '—' : wp_date('Y-m-d H:i', $last)) . '</td><td>';
                $formOpen('login_account_disable');
                echo '<input type="hidden" name="user_id" value="' . esc_attr((string) (int) $u->ID) . '">';
                submit_button(__('Disable', 'site-connector'), 'link-delete small', 'submit', false);
                echo '</form></td></tr>';
            }
            echo '</tbody></table>';
        }

        // active sessions
        echo '<h3>' . esc_html__('Active sessions from the panel', 'site-connector') . '</h3>';
        $open = array_values(array_filter(LoginStore::openSessions(), static function (array $r) use ($now): bool {
            return (int) $r['session_exp'] > $now;
        }));
        if ($open === []) {
            echo '<p>' . esc_html__('None.', 'site-connector') . '</p>';
        } else {
            echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Account', 'site-connector') . '</th><th>' . esc_html__('Person in the panel', 'site-connector')
                . '</th><th>' . esc_html__('From', 'site-connector') . '</th><th>' . esc_html__('Until', 'site-connector') . '</th><th>IP</th><th></th></tr></thead><tbody>';
            foreach ($open as $r) {
                echo '<tr><td>' . esc_html((string) $r['login']) . '</td><td>' . esc_html((string) $r['actor_label']) . '</td><td>'
                    . esc_html(wp_date('Y-m-d H:i', (int) $r['used_at'])) . '</td><td>' . esc_html(wp_date('H:i', (int) $r['session_exp'])) . '</td><td>'
                    . esc_html((string) $r['ip']) . '</td><td>';
                $formOpen('login_session_end');
                echo '<input type="hidden" name="op_id" value="' . esc_attr((string) $r['op_id']) . '">';
                submit_button(__('End', 'site-connector'), 'link-delete small', 'submit', false);
                echo '</form></td></tr>';
            }
            echo '</tbody></table>';
        }

        // recent logins (local log)
        echo '<h3>' . esc_html__('Recent logins', 'site-connector') . '</h3>';
        $rows = LoginStore::recent(200);
        if ($rows === []) {
            echo '<p>' . esc_html__('None.', 'site-connector') . '</p>';
            return;
        }
        echo '<table class="widefat striped"><thead><tr><th>' . esc_html__('Time', 'site-connector') . '</th><th>' . esc_html__('Account', 'site-connector') . '</th><th>'
            . esc_html__('Person in the panel', 'site-connector') . '</th><th>IP</th><th>' . esc_html__('Result', 'site-connector') . '</th></tr></thead><tbody>';
        foreach ($rows as $r) {
            if (!empty($r['has_session'])) {
                $result = __('logged in', 'site-connector');
                if ($r['ended_at'] !== null) {
                    /* translators: %s: reason code */
                    $result .= ' · ' . sprintf(__('ended: %s', 'site-connector'), (string) $r['ended_reason']);
                }
            } elseif ($r['state'] === 'pending') {
                $result = __('waiting for the browser', 'site-connector');
            } else {
                /* translators: %s: reason code */
                $result = sprintf(__('refused: %s', 'site-connector'), (string) ($r['refuse_reason'] ?? $r['state']));
            }
            echo '<tr><td>' . esc_html(wp_date('Y-m-d H:i:s', (int) ($r['used_at'] ?? $r['created_at']))) . '</td><td>' . esc_html((string) $r['login']) . '</td><td>'
                . esc_html((string) $r['actor_label']) . '</td><td>' . esc_html((string) ($r['ip'] ?? '')) . '</td><td>' . esc_html($result) . '</td></tr>';
        }
        echo '</tbody></table>';
    }

    private static function ownAccount(\WP_User $me, bool $siteOn, callable $formOpen, callable $passwordField): void
    {
        $meta = LoginPolicy::accountMeta((int) $me->ID);
        $code = LoginPolicy::codeCapable($me);
        if ($meta !== null) {
            /* translators: 1: login, 2: role */
            echo '<p>' . esc_html(sprintf(__('Panel login is enabled for your account (%1$s, %2$s).', 'site-connector'), (string) $me->user_login, LoginPolicy::role($me))) . '</p>';
            $formOpen('login_account_off');
            submit_button(__('Turn off for my account', 'site-connector'), 'secondary', 'submit', false);
            echo '</form>';
            return;
        }
        if (!$siteOn) {
            echo '<p>' . esc_html__('Turn on panel login for the site first.', 'site-connector') . '</p>';
            return;
        }
        $formOpen('login_account_on');
        /* translators: 1: login, 2: role */
        echo '<p>' . esc_html(sprintf(__('Allow logging in from the panel to my account (%1$s, %2$s)', 'site-connector'), (string) $me->user_login, LoginPolicy::role($me))) . '</p>';
        if ($code) {
            echo '<p><label><input type="checkbox" name="code_ack" value="1" required> ' . esc_html__('I understand that this account can install and edit code (plugins, themes). Panel login gives the same power.', 'site-connector') . '</label></p>';
        }
        echo '<p><label for="connector-account-password">' . esc_html__('Confirm with your WordPress password', 'site-connector') . '</label><br>';
        $passwordField('connector-account-password');
        echo '</p>';
        submit_button(__('Allow for my account', 'site-connector'), 'primary', 'submit', false);
        echo '</form>';
    }

    // ------------------------------------------------------------------ own profile page (every role)

    public static function profile(\WP_User $user): void
    {
        if (!defined('IS_PROFILE_PAGE') || !IS_PROFILE_PAGE || (int) $user->ID !== get_current_user_id() || WpStore::state() === null) {
            return;
        }
        $meta = LoginPolicy::accountMeta((int) $user->ID);
        $siteOn = LoginPolicy::siteOpen();
        if ($meta === null && !$siteOn) {
            return;
        }
        $k = Config::key('profile_login');
        wp_nonce_field($k, $k . '_nonce');
        echo '<h2 id="connector-panel-login">' . esc_html__('Panel login', 'site-connector') . '</h2><table class="form-table" role="presentation"><tbody><tr><th scope="row">'
            . esc_html__('My account', 'site-connector') . '</th><td>';
        echo '<p class="description">' . esc_html__('The connector never creates WordPress accounts and never changes roles or passwords.', 'site-connector') . '</p>';
        if ($meta !== null) {
            echo '<p><label><input type="checkbox" name="' . esc_attr($k) . '_off" value="1"> ' . esc_html__('Turn off panel login for my account', 'site-connector') . '</label></p>';
        } else {
            /* translators: 1: login, 2: role */
            echo '<p><label><input type="checkbox" name="' . esc_attr($k) . '_on" value="1"> ' . esc_html(sprintf(__('Allow logging in from the panel to my account (%1$s, %2$s)', 'site-connector'), (string) $user->user_login, LoginPolicy::role($user))) . '</label></p>';
            if (LoginPolicy::codeCapable($user)) {
                echo '<p><label><input type="checkbox" name="' . esc_attr($k) . '_ack" value="1"> ' . esc_html__('I understand that this account can install and edit code (plugins, themes). Panel login gives the same power.', 'site-connector') . '</label></p>';
            }
            echo '<p><label>' . esc_html__('Confirm with your WordPress password', 'site-connector') . '<br><input type="password" name="' . esc_attr($k) . '_password" autocomplete="current-password" class="regular-text"></label></p>';
        }
        echo '</td></tr></tbody></table>';
    }

    /** user_profile_update_errors: only for the user's own profile; the switch needs the password of that account. */
    public static function profileSave($errors, $update, $user): void
    {
        $k = Config::key('profile_login');
        if (!$update || !isset($_POST[$k . '_nonce']) || !is_object($user) || !isset($user->ID)
            || !defined('IS_PROFILE_PAGE') || !IS_PROFILE_PAGE || (int) $user->ID !== get_current_user_id()) {
            return;
        }
        if (!wp_verify_nonce((string) wp_unslash($_POST[$k . '_nonce']), $k)) {
            return;
        }
        $me = get_userdata(get_current_user_id());
        if (!($me instanceof \WP_User)) {
            return;
        }
        if (!empty($_POST[$k . '_off'])) {
            LoginPolicy::disableAccount((int) $me->ID, 'account_off');
            return;
        }
        if (empty($_POST[$k . '_on'])) {
            return;
        }
        $r = LoginPolicy::enableOwnAccount($me, isset($_POST[$k . '_password']) ? (string) wp_unslash($_POST[$k . '_password']) : '', !empty($_POST[$k . '_ack']));
        if ($r !== 'ok' && $errors instanceof \WP_Error) {
            $errors->add($k, self::enableMessage($r)[1]);
        }
    }
}
