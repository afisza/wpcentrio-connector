<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Settings → {connector_name}. Capability manage_options, nonce on every form, the WordPress password asked again only for
 * leaving rewind safe mode and for the panel-login switches. D56: the page of an unpaired site shows the connection key at
 * once, with one button that copies it; the panel does the rest. The key is shown only here, never in a URL.
 */
final class Admin
{
    private static string $hook = '';
    /** The request that disconnected the site does not make the next key by itself. */
    private static bool $unpairedNow = false;
    /** @var array<int,array{0:string,1:string}> [type, message] */
    private static array $notices = [];

    public static function init(): void
    {
        add_action('admin_menu', [self::class, 'menu']);
        add_action('wp_ajax_' . Config::key('pairing_state'), [self::class, 'ajaxState']);
        add_action('admin_init', [self::class, 'maybeUpgrade']);
        add_action('admin_notices', [self::class, 'keyNotice']);
        add_filter('plugin_action_links_' . plugin_basename(Config::pluginFile()), [self::class, 'rowLinks']);
        LoginAdmin::init();
    }

    public static function maybeUpgrade(): void
    {
        WpStore::ensureSchema();
    }

    public static function menu(): void
    {
        self::$hook = (string) add_options_page(Config::name(), Config::name(), 'manage_options', Config::slug(), [self::class, 'render']);
        add_action('load-' . self::$hook, [self::class, 'handle']);
    }

    private static function url(): string
    {
        return admin_url('options-general.php?page=' . rawurlencode(Config::slug()));
    }

    /** Plugins screen (also right after the activation) of a site that is not connected yet: where the connection key is. */
    public static function keyNotice(): void
    {
        $screen = function_exists('get_current_screen') ? get_current_screen() : null;
        if ($screen === null || $screen->id !== 'plugins' || !Plugin::cryptoReady() || WpStore::state() !== null || is_multisite()
            || !current_user_can('manage_options')) {
            return;
        }
        printf('<div class="notice notice-info is-dismissible" id="connector-key-notice"><p>%s <a class="button button-primary" href="%s">%s</a></p></div>',
            /* translators: %s: plugin name */
            esc_html(sprintf(__('%s: one step left. Copy the connection key and paste it in the panel.', 'site-connector'), Config::name())),
            esc_url(self::url()), esc_html__('Show the connection key', 'site-connector'));
    }

    /**
     * @param array<int|string,string> $links
     * @return array<int|string,string>
     */
    public static function rowLinks($links): array
    {
        $links = is_array($links) ? $links : [];
        if (current_user_can('manage_options')) {
            array_unshift($links, '<a href="' . esc_url(self::url()) . '">'
                . (WpStore::state() === null ? esc_html__('Connection key', 'site-connector') : esc_html__('Settings')) . '</a>');
        }
        return $links;
    }

    /** Process a form post before any output. */
    public static function handle(): void
    {
        if (!current_user_can('manage_options') || ($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            return;
        }
        check_admin_referer(Config::key('admin'));
        $action = isset($_POST['connector_action']) ? sanitize_key((string) wp_unslash($_POST['connector_action'])) : '';
        $user = wp_get_current_user();

        switch ($action) {
            case 'new_key':
                if (WpStore::state() === null) {
                    Pairing::cancel();   // the page below shows the next one
                    self::$notices[] = ['success', __('This is a new key. The one before it no longer works.', 'site-connector')];
                }
                return;
            case 'unpair':
                if (empty($_POST['confirm'])) {
                    self::$notices[] = ['error', __('Tick the confirmation first.', 'site-connector')];
                    return;
                }
                Pairing::unpair();
                self::$unpairedNow = true;
                self::$notices[] = ['success', __('Disconnected. Keys, state and stored receipts were removed.', 'site-connector')];
                return;
            case 'resolve':
                $pw = isset($_POST['password']) ? (string) wp_unslash($_POST['password']) : '';
                if ($pw === '' || !wp_check_password($pw, $user->user_pass, $user->ID)) {
                    self::$notices[] = ['error', __('Wrong password.', 'site-connector')];
                    return;
                }
                self::$notices[] = Pairing::resolveRewound()
                    ? ['success', __('Safe mode ended. The higher operation counter was kept.', 'site-connector')]
                    : ['error', __('Safe mode could not be ended.', 'site-connector')];
                return;
            default:
                // slice 10: block "Panel login" (paired sites only)
                if (WpStore::state() !== null) {
                    WpStore::ensureSchema();
                    $n = LoginAdmin::handle($action, $user);
                    if ($n !== null) {
                        self::$notices[] = $n;
                    }
                }
                return;
        }
    }

    /** @param array<string,mixed> $r */
    private static function keyError(array $r): string
    {
        switch ($r['error'] ?? '') {
            case 'multisite':
                return __('Multisite is not supported yet. This site cannot be connected.', 'site-connector');
            case 'already_paired':
                return __('This site is already connected.', 'site-connector');
            case 'slow_crypto':
                /* translators: %d: milliseconds */
                return sprintf(__('Signature checks on this server are too slow (%d ms, limit 200 ms). Ask the host to enable the PHP sodium extension.', 'site-connector'), (int) ($r['ms'] ?? 0));
            case 'home':
                return __('The site address in Settings → General (Site Address) is not a valid address, so there is no key to show.', 'site-connector');
            default:
                return __('The connector could not store its keys on this server.', 'site-connector');
        }
    }

    public static function ajaxState(): void
    {
        if (!current_user_can('manage_options') || !check_ajax_referer(Config::key('poll'), '_ajax_nonce', false)) {
            wp_send_json_error(null, 403);
        }
        // waiting: the key on the page still works; paired / none (expired, replaced): the page loads again
        wp_send_json_success(['state' => WpStore::state() !== null ? 'paired' : (Pairing::session() !== null ? 'waiting' : 'none')]);
    }

    public static function render(): void
    {
        if (!current_user_can('manage_options')) {
            return;
        }
        $name = Config::name();
        echo '<div class="wrap" id="connector-admin"><h1>' . esc_html($name) . '</h1>';
        foreach (self::$notices as [$type, $msg]) {
            printf('<div class="notice notice-%s"><p>%s</p></div>', esc_attr($type), esc_html($msg));
        }
        $state = WpStore::state();
        if ($state !== null) {
            self::renderPaired($state);
        } elseif (self::$unpairedNow) {
            echo '<p><a class="button" href="' . esc_url(self::url()) . '">' . esc_html__('Connect again: show a new key', 'site-connector') . '</a></p>';
        } else {
            self::renderKey();
        }
        echo '</div>';
    }

    private static function formOpen(string $action): void
    {
        echo '<form method="post" action="' . esc_url(self::url()) . '">';
        wp_nonce_field(Config::key('admin'));
        echo '<input type="hidden" name="connector_action" value="' . esc_attr($action) . '">';
    }

    /** The connection key of an unpaired site (D56): one key, one button, one sentence, one warning. */
    private static function renderKey(): void
    {
        $r = Pairing::connectionKey(wp_get_current_user());
        if (!$r['ok']) {
            echo '<div class="notice notice-error inline" id="connector-key-error"><p>' . esc_html(self::keyError($r)) . '</p></div>';
            return;
        }
        $until = (int) $r['expires_at'];
        echo '<h2><label for="connector-key">' . esc_html__('Connection key', 'site-connector') . '</label></h2>';
        echo '<p>' . esc_html__('Copy this key and paste it in the panel under “Add a site”. The panel connects this site at once.', 'site-connector') . '</p>';
        echo '<p style="display:flex;flex-wrap:wrap;gap:8px;max-width:60em">'
            . '<input type="text" id="connector-key" class="code" readonly spellcheck="false" autocomplete="off" style="flex:1 1 30em;font-size:14px" value="' . esc_attr((string) $r['key']) . '">'
            . '<button type="button" class="button button-primary hide-if-no-js" id="connector-key-copy" data-done="' . esc_attr__('Copied', 'site-connector') . '">'
            . esc_html__('Copy the key', 'site-connector') . '</button></p>';
        echo '<p><strong>' . esc_html__('Do not send this key to anyone: whoever pastes it into their own panel gets control of this site.', 'site-connector') . '</strong></p>';
        echo '<p class="description">'
            /* translators: %s: date and time */
            . esc_html(sprintf(__('The key works once, until %s. This page notices by itself when the site is connected.', 'site-connector'),
                (string) wp_date(get_option('date_format') . ' ' . get_option('time_format'), $until))) . '</p>';
        echo '<details><summary>' . esc_html__('What the panel can do on this site', 'site-connector') . '</summary><p>' . esc_html(self::permissions()) . '</p></details>';
        echo '<div style="margin-top:1em">';
        self::formOpen('new_key');
        submit_button(__('Make a new key', 'site-connector'), 'button-link', 'submit', false);
        echo '</form></div>';
        $js = '(function(){var i=document.getElementById("connector-key"),b=document.getElementById("connector-key-copy");if(!i||!b){return;}'
            . 'var l=b.textContent;function ok(){b.textContent=b.getAttribute("data-done");setTimeout(function(){b.textContent=l;},3000);}'
            . 'function old(){i.focus();i.select();try{if(document.execCommand("copy")){ok();}}catch(e){}}'
            . 'i.addEventListener("focus",function(){i.select();});'
            . 'b.addEventListener("click",function(){if(navigator.clipboard&&window.isSecureContext){navigator.clipboard.writeText(i.value).then(ok,old);}else{old();}});})();';
        echo '<script>' . $js . '</script>';
        self::poll();
    }

    /**
     * Password field with a show/hide button in the style of wp-login.php (WordPress core strings and dashicons).
     * Without JavaScript the button stays hidden (hide-if-no-js) and the field works as usual.
     */
    private static function passwordField(string $id): void
    {
        echo '<span class="connector-pwd" style="display:inline-flex;gap:4px;align-items:center">';
        echo '<input type="password" id="' . esc_attr($id) . '" name="password" autocomplete="current-password" class="regular-text" required>';
        echo '<button type="button" class="button button-secondary hide-if-no-js connector-pwd-toggle" data-target="' . esc_attr($id) . '"'
            . ' data-show="' . esc_attr__('Show password') . '" data-hide="' . esc_attr__('Hide password') . '"'
            . ' aria-label="' . esc_attr__('Show password') . '" aria-pressed="false">'
            . '<span class="dashicons dashicons-visibility" aria-hidden="true" style="margin-top:4px"></span></button>';
        echo '</span>';
        if (!self::$pwdScript) {
            self::$pwdScript = true;
            echo '<script>document.addEventListener("click",function(e){var b=e.target.closest&&e.target.closest(".connector-pwd-toggle");if(!b){return;}'
                . 'var i=document.getElementById(b.getAttribute("data-target"));if(!i){return;}var s=i.type==="password";i.type=s?"text":"password";'
                . 'b.setAttribute("aria-pressed",s?"true":"false");b.setAttribute("aria-label",b.getAttribute(s?"data-hide":"data-show"));'
                . 'var d=b.querySelector(".dashicons");if(d){d.className="dashicons "+(s?"dashicons-hidden":"dashicons-visibility");}i.focus();});</script>';
        }
    }

    /** @var bool */
    private static $pwdScript = false;

    /** Small poll while the key waits (paused in a hidden tab): the page loads again when the site is connected or the key is gone. */
    private static function poll(): void
    {
        $url = admin_url('admin-ajax.php');
        $data = ['action' => Config::key('pairing_state'), '_ajax_nonce' => wp_create_nonce(Config::key('poll'))];
        $js = '(function(){var u=' . wp_json_encode($url) . ',d=' . wp_json_encode($data) . ',h=' . wp_json_encode(self::url()) . ';'
            . 'function t(){if(document.hidden){setTimeout(t,2000);return;}var f=new FormData();for(var k in d){f.append(k,d[k]);}'
            . 'fetch(u,{method:"POST",body:f,credentials:"same-origin"}).then(function(r){return r.json();}).then(function(j){'
            . 'if(j&&j.success&&j.data.state!=="waiting"){location.href=h;}else{setTimeout(t,3000);}})'
            . '.catch(function(){setTimeout(t,10000);});}setTimeout(t,3000);})();';
        echo '<script>' . $js . '</script>';
    }

    /** @param array<string,mixed> $s */
    private static function renderPaired(array $s): void
    {
        $files = WpStore::files($s);
        $fileState = $files->readState();
        $mode = $files->mode();
        $labels = [
            StateFiles::OUTSIDE => __('outside the web root', 'site-connector'),
            StateFiles::IN_CONTENT => __('in wp-content (protected directory)', 'site-connector'),
            StateFiles::NONE => __('none: no rewind protection on this host', 'site-connector'),
        ];
        echo '<h2>' . esc_html__('Connected', 'site-connector') . '</h2>';
        if (!empty($s['safe_mode']) || ($fileState !== null && !empty($fileState['safe_mode']))) {
            $reason = (string) (!empty($s['safe_mode']) ? $s['safe_mode'] : $fileState['safe_mode']);
            /* translators: %s: reason code */
            echo '<div class="notice notice-warning inline"><p>' . esc_html(sprintf(__('Safe mode: %s. Only read commands are accepted.', 'site-connector'), $reason)) . '</p></div>';
            if ($reason === 'rewound') {
                echo '<p>' . esc_html__('The database looks restored from an older copy. Commands are refused until you confirm with your password.', 'site-connector') . '</p>';
                self::formOpen('resolve');
                echo '<p>';
                self::passwordField('connector-password-resolve');
                echo '</p>';
                submit_button(__('Allow and leave safe mode', 'site-connector'), 'primary', 'submit', false);
                echo '</form>';
            }
        }
        echo '<table class="form-table" role="presentation"><tbody>';
        self::row(__('Organization', 'site-connector'), (string) ($s['org_name'] ?? ''));
        self::row(__('Approver', 'site-connector'), (string) ($s['approver_email'] ?? ''));
        self::row(__('Site ID', 'site-connector'), (string) $s['site_id'], true);
        self::row(__('Host', 'site-connector'), (string) $s['host'], true);
        self::row(__('Paired at', 'site-connector'), gmdate('Y-m-d H:i', (int) $s['paired_at']) . ' UTC');
        self::row(__('Operation counter', 'site-connector'), (string) (int) $s['counter']);
        self::row(__('State file', 'site-connector'), $labels[$mode] ?? $mode);
        self::row(__('Signature library', 'site-connector'), Plugin::cryptoBackend() === 'ext' ? 'ext-sodium' : 'sodium_compat (WordPress)');
        self::row(__('Permissions', 'site-connector'), self::permissions());
        echo '</tbody></table>';
        self::coreMajorNote();
        LoginAdmin::render($s, static function (string $action): void {
            self::formOpen($action);
        }, static function (string $id): void {
            self::passwordField($id);
        });
        echo '<h2>' . esc_html__('Disconnect from the panel', 'site-connector') . '</h2>';
        self::formOpen('unpair');
        echo '<p><label><input type="checkbox" name="confirm" value="1" required> ' . esc_html__('I understand that the panel will lose access to this site.', 'site-connector') . '</label></p>';
        submit_button(__('Disconnect', 'site-connector'), 'delete', 'submit', false);
        echo '</form>';
    }

    /**
     * D48 (connector 0.8.6): while the panel installs major WordPress releases (SLICE-12, D38), WordPress hides its own switch
     * for them on Dashboard → Updates (the connector's allow_major_auto_core_updates filter), so the site's administrator reads
     * here who installs them and where to give them back (in the panel). D49: after a hand-back for lack of contact the line
     * says that instead. One read-only line: no form, no new capability; every value escaped.
     */
    private static function coreMajorNote(): void
    {
        CoreMajor::handBackIfSilent(time());   // what the next background update check would do anyway
        $stored = CoreMajor::stored();
        $back = $stored === null ? CoreMajor::handedBack() : null;
        $utc = static function (string $iso): string {
            $t = strtotime($iso);
            return $t === false ? '' : gmdate('Y-m-d H:i', $t) . ' UTC';
        };
        if ($stored !== null) {
            /* translators: %s: date and time (UTC) the panel took the major releases over */
            $line = sprintf(__('Major WordPress releases are installed by the panel (since %s).', 'site-connector'), $utc($stored['set_at'])) . ' '
                . __('So WordPress hides its own switch for them on Dashboard → Updates. To let WordPress install them itself again, choose “Hand back to WordPress” for this site in the panel.', 'site-connector');
        } elseif ($back !== null) {
            /* translators: 1: date and time (UTC) of the hand-back, 2: date and time (UTC) of the panel's last command */
            $line = sprintf(__('Major WordPress releases are installed by WordPress itself again (since %1$s): no command came from the panel for 30 days (the last one: %2$s). The panel can take them over again.', 'site-connector'),
                $utc($back['at']), $utc($back['last_contact_at']));
        } else {
            return;
        }
        echo '<p id="connector-core-major">' . esc_html($line) . '</p>';
    }

    /**
     * What the panel may do on this site (key page and paired page). Until connector 0.8.7 this row said „Read
     * only: inventory and environment (diagnose)” — true in slice 1 only: since slice 2 the connector also runs changes,
     * allow-listed commands that B signed too (the approver's signature) or an update.rollback on B's grant. Escaped by row().
     */
    private static function permissions(): string
    {
        return __('Signed, allow-listed commands only. The panel can read (inventory, environment, scans); every change also needs the approver\'s signature: updates and their rollback, backups and restores, plugin and theme actions, database clean-ups, file quarantine, the search-engine visibility and major-release settings, and panel login to wp-admin when this site enables it.', 'site-connector');
    }

    private static function row(string $label, string $value, bool $mono = false): void
    {
        $v = $mono ? '<code>' . esc_html($value) . '</code>' : esc_html($value);
        echo '<tr><th scope="row">' . esc_html($label) . '</th><td>' . $v . '</td></tr>';
    }
}
