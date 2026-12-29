<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\SiteAction;

/**
 * SLICE-15 (D75, connector 0.10.0): comment.moderate, user.manage, plugin.activate, plugin.deactivate, config.set, db.repair and
 * translation.update (D85, connector 0.11.0; Translations) (A+B, synchronous). Only WordPress's own functions, so its hooks and other plugins see the change as if a person made it in
 * wp-admin. What is refused for good: the connector itself, the last administrator, an account whose name is not the one the
 * person saw, WooCommerce order notes, and wp-config.php on a site that forbids file changes. Multisite → E_MULTISITE.
 */
final class SiteWork implements Executor
{
    /** Comments that are not comments: WooCommerce keeps order notes and its logs in the same table. */
    public const NOT_COMMENTS = ['order_note', 'webhook_delivery', 'action_log'];
    private const PORTION = 100;
    /** An emptied folder stops here and says how much is left; the panel asks again. */
    private const SECONDS = 15;

    private string $kind;

    public function __construct(string $kind)
    {
        $this->kind = $kind;
    }

    public function parse(string $body): ?array
    {
        try {
            return SiteAction::parse($this->kind, $body);
        } catch (ProtocolException $e) {
            return null;
        }
    }

    public function environmentOk(): bool
    {
        return function_exists('get_comments') && is_file(ABSPATH . 'wp-admin/includes/plugin.php') && is_file(ABSPATH . 'wp-admin/includes/user.php');
    }

    public function run(array $params, CommandContext $ctx)
    {
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        switch ($this->kind) {
            case SiteAction::COMMENTS:
                $r = in_array($params['action'], SiteAction::COMMENT_EMPTY, true) ? $this->emptyComments((string) $params['action']) : $this->comments($params);
                break;
            case SiteAction::USERS:
                $r = $this->user($params);
                break;
            case SiteAction::CONFIG:
                $r = ConfigFile::change((string) $params['name'], $params['value'] ?? null);
                break;
            case SiteAction::REPAIR:
                $r = $this->repair($params['tables']);
                break;
            case SiteAction::TRANSLATIONS:
                $r = Translations::update();
                break;
            default:
                $r = $this->plugin((string) $params['component'], $this->kind === SiteAction::ACTIVATE);
        }
        SiteAction::checkResult($this->kind, $r);
        return $r;
    }

    // ------------------------------------------------------------------ comments

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function comments(array $p): array
    {
        $done = 0;
        foreach ($p['ids'] as $id) {
            $c = get_comment($id);
            if (!$c instanceof \WP_Comment || in_array($c->comment_type, self::NOT_COMMENTS, true)) {
                continue;   // gone meanwhile: the person already has what they wanted
            }
            $status = wp_get_comment_status($c);
            switch ($p['action']) {
                case 'approve':
                case 'hold':
                    // out of the spam folder first, so that its own undo data goes and the plugins that learn from it hear about it
                    if ($status === 'spam') {
                        wp_unspam_comment($id);
                    } elseif ($status === 'trash') {
                        wp_untrash_comment($id);
                    }
                    wp_set_comment_status($id, $p['action']);
                    $ok = wp_get_comment_status($id) === ($p['action'] === 'approve' ? 'approved' : 'unapproved');
                    break;
                case 'spam':
                    $ok = $status === 'spam' || wp_spam_comment($id);
                    break;
                case 'trash':
                    $ok = $status === 'trash' || wp_trash_comment($id);
                    break;
                case 'restore':
                    $ok = $status === 'spam' ? wp_unspam_comment($id) : ($status === 'trash' ? wp_untrash_comment($id) : true);
                    break;
                default:
                    // for good only from the spam folder or the trash
                    $ok = in_array($status, ['spam', 'trash'], true) && wp_delete_comment($id, true);
            }
            $done += $ok ? 1 : 0;
        }
        return ['action' => (string) $p['action'], 'done' => $done, 'left' => 0];
    }

    /** @return array<string,mixed> */
    private function emptyComments(string $action): array
    {
        $status = $action === 'empty_spam' ? 'spam' : 'trash';
        $until = microtime(true) + self::SECONDS;
        $done = 0;
        $failed = [];
        do {
            $ids = get_comments(['status' => $status, 'type__not_in' => self::NOT_COMMENTS, 'fields' => 'ids', 'number' => self::PORTION, 'orderby' => 'comment_ID',
                'order' => 'ASC', 'comment__not_in' => $failed, 'update_comment_meta_cache' => false]);
            foreach ($ids as $id) {
                if (wp_delete_comment((int) $id, true)) {
                    $done++;
                } else {
                    $failed[] = (int) $id;
                }
                if (microtime(true) > $until) {
                    break 2;
                }
            }
        } while ($ids !== [] && count($failed) < 500);
        return ['action' => $action, 'done' => $done, 'left' => ManageRead::countComments($status)];
    }

    // ------------------------------------------------------------------ accounts

    /** @param array<string,mixed> $p @return array<string,mixed> */
    private function user(array $p): array
    {
        require_once ABSPATH . 'wp-admin/includes/user.php';
        $done = ['action' => (string) $p['action'], 'done' => 1, 'left' => 0];
        if (isset($p['role']) && !isset(wp_roles()->roles[$p['role']])) {
            throw new Refuse('E_DRIFT', 'role_missing', true);
        }
        if ($p['action'] === 'create') {
            if (username_exists($p['login']) || email_exists($p['email'])) {
                throw new Refuse('E_CONFLICT', 'account_exists', true);
            }
            $id = wp_insert_user(['user_login' => $p['login'], 'user_email' => $p['email'], 'role' => $p['role'], 'user_pass' => wp_generate_password(32, true, true)]);
            if (is_wp_error($id)) {
                throw new Refuse('E_ENV', 'account_refused', true);
            }
            // WordPress's own letters: a link to set the password for the person, a notice for the site's administrator
            wp_new_user_notification((int) $id, null, 'both');
            return $done;
        }
        $u = get_user_by('id', $p['user_id']);
        if (!$u instanceof \WP_User) {
            throw new Refuse('E_DRIFT', 'account_missing', true);
        }
        if ($u->user_login !== $p['login']) {
            throw new Refuse('E_CONFLICT', 'account_differs', true);
        }
        if ($p['action'] === 'logout') {
            $s = \WP_Session_Tokens::get_instance($u->ID);
            $n = count($s->get_all());
            $s->destroy_all();
            return ['done' => $n] + $done;
        }
        $admin = in_array('administrator', (array) $u->roles, true);
        $last = $admin && count(get_users(['role' => 'administrator', 'fields' => 'ID', 'number' => 2])) < 2;
        if ($last && ($p['action'] === 'delete' || $p['role'] !== 'administrator')) {
            throw new Refuse('E_POLICY', 'last_administrator', true);
        }
        if ($p['action'] === 'role') {
            $u->set_role($p['role']);
            if (array_values((array) get_userdata($u->ID)->roles) !== [$p['role']]) {
                throw new Refuse('E_ENV', 'role_not_stored', true);
            }
            return $done;
        }
        if ($p['reassign'] !== null && !get_user_by('id', $p['reassign']) instanceof \WP_User) {
            throw new Refuse('E_DRIFT', 'reassign_missing', true);
        }
        if ($p['reassign'] === null && self::hasContent((int) $u->ID)) {
            // without a new owner WordPress would delete the account's posts too
            throw new Refuse('E_POLICY', 'has_content', true);
        }
        if (!wp_delete_user($u->ID, $p['reassign'])) {
            throw new Refuse('E_ENV', 'account_not_deleted', true);
        }
        return $done;
    }

    /** Anything the account wrote or uploaded, of every type and state (count_user_posts() sees published posts of one type only). */
    private static function hasContent(int $id): bool
    {
        global $wpdb;
        $n = $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_author = %d AND post_type <> 'revision' AND post_status <> 'auto-draft'", $id));
        return $n === null || (int) $n > 0;
    }

    // ------------------------------------------------------------------ plugins

    /** @return array<string,mixed> */
    private function plugin(string $component, bool $on): array
    {
        require_once ABSPATH . 'wp-admin/includes/plugin.php';
        $c = Component::fromId($component);   // the connector itself is refused here
        if (!$c->installed()) {
            throw new Refuse('E_DRIFT', 'not_installed', true);
        }
        $out = ['action' => $on ? 'activate' : 'deactivate', 'done' => 1, 'left' => 0];
        if ($c->active() === $on) {
            return ['done' => 0] + $out;
        }
        if (!$on) {
            deactivate_plugins($c->ref);
            if (is_plugin_active($c->ref)) {
                throw new Refuse('E_ENV', 'not_deactivated', true);
            }
            CachePurge::all();
            return $out;
        }
        $before = HomeCheck::status();
        ob_start();
        try {
            $r = activate_plugin($c->ref);
        } catch (\Throwable $e) {
            $r = new \WP_Error('fatal', '');
        } finally {
            ob_end_clean();
        }
        if (is_wp_error($r) && $r->get_error_code() !== 'unexpected_output') {
            if (is_plugin_active($c->ref)) {
                deactivate_plugins($c->ref, true);
            }
            throw new Refuse('E_ENV', 'activation_failed', true);
        }
        if (HomeCheck::broke($before)) {
            deactivate_plugins($c->ref, true);
            throw new Refuse('E_ENV', 'site_broke_undone', true);
        }
        if (!is_plugin_active($c->ref)) {
            throw new Refuse('E_ENV', 'activation_failed', true);
        }
        CachePurge::all();
        return $out;
    }

    // ------------------------------------------------------------------ tables

    /** @param string[] $tables @return array<string,mixed> */
    private function repair(array $tables): array
    {
        global $wpdb;
        $known = ManageRead::tables();
        $done = 0;
        $failed = [];
        foreach ($tables as $t) {
            if (!isset($known[$t])) {
                throw new Refuse('E_DRIFT', 'table_missing', true);
            }
            if (!in_array(strtolower($known[$t]), ManageRead::REPAIRABLE, true)) {
                throw new Refuse('E_POLICY', 'engine_not_repairable', true);
            }
        }
        foreach ($tables as $t) {
            // the name is one of the site's own tables (above) and has only letters, digits, _ $ - (the protocol)
            $rows = $wpdb->get_results("REPAIR TABLE `{$t}`", ARRAY_A);
            $last = is_array($rows) && $rows !== [] ? end($rows) : [];
            if (strtolower((string) ($last['Msg_type'] ?? '')) === 'status' && strtoupper((string) ($last['Msg_text'] ?? '')) === 'OK') {
                $done++;
            } else {
                $failed[] = $t;
            }
        }
        return ['action' => 'repair', 'done' => $done, 'failed' => $failed, 'left' => 0];
    }
}
