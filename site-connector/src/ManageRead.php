<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\SiteAction;

/**
 * SLICE-15 (D75): the reading `diagnose` scope "manage" (R0): one page of comments, one page of accounts, or the settings the
 * panel can change. No e-mail address and no IP address of anybody leaves the site (SiteAction::checkReading).
 */
final class ManageRead
{
    public const REPAIRABLE = ['myisam', 'aria', 'archive', 'csv'];
    /** Roles a shop or a forum gives to its visitors; they are only counted. */
    private const VISITORS = ['subscriber', 'customer'];

    /** @param array<string,mixed> $v @return array<string,mixed> */
    public static function run(array $v): array
    {
        if (function_exists('is_multisite') && is_multisite()) {
            throw new Refuse('E_MULTISITE', 'multisite');
        }
        $out = $v['view'] === 'comments' ? self::comments((string) $v['status'], (int) $v['page']) : ($v['view'] === 'users' ? self::users((int) $v['page']) : self::settings());
        SiteAction::checkReading((string) $v['view'], $out);
        return $out;
    }

    public static function countComments(string $status): int
    {
        return (int) get_comments(['status' => $status === 'approved' ? 'approve' : $status, 'type__not_in' => SiteWork::NOT_COMMENTS, 'count' => true]);
    }

    /** @return array<string,mixed> */
    private static function comments(string $status, int $page): array
    {
        $counts = [];
        foreach (SiteAction::COMMENT_STATUSES as $s) {
            $counts[$s] = self::countComments($s);
        }
        $items = [];
        foreach (get_comments(['status' => $status === 'approved' ? 'approve' : $status, 'type__not_in' => SiteWork::NOT_COMMENTS, 'number' => SiteAction::PAGE,
            'offset' => ($page - 1) * SiteAction::PAGE, 'orderby' => 'comment_date_gmt', 'order' => 'DESC']) as $c) {
            $content = (string) $c->comment_content;
            $items[] = [
                'at' => self::iso((string) $c->comment_date_gmt),
                'author' => self::text((string) $c->comment_author, 200),
                'id' => (int) $c->comment_ID,
                'links' => (int) preg_match_all('~https?://~i', $content),
                'post' => self::text((string) get_the_title((int) $c->comment_post_ID), 300),
                'reply' => (int) $c->comment_parent > 0,
                'text' => self::text(self::hidden($content), 1200),
                'type' => self::text((string) $c->comment_type, 20),
            ];
        }
        return ['counts' => $counts, 'items' => $items, 'page' => $page, 'status' => $status, 'total' => $counts[$status], 'view' => 'comments'];
    }

    /** E-mail addresses inside the text of a comment stay on the site too. */
    private static function hidden(string $s): string
    {
        return (string) preg_replace('/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i', '[e-mail]', $s);
    }

    /** @return array<string,mixed> */
    private static function users(int $page): array
    {
        $q = new \WP_User_Query(['role__not_in' => self::VISITORS, 'number' => SiteAction::PAGE, 'offset' => ($page - 1) * SiteAction::PAGE, 'orderby' => 'ID', 'order' => 'ASC']);
        $all = (int) (new \WP_User_Query(['number' => 1, 'fields' => 'ID']))->get_total();
        $items = [];
        foreach ($q->get_results() as $u) {
            $roles = array_values(array_map('strval', (array) $u->roles));
            $items[] = [
                'admin' => in_array('administrator', $roles, true),
                'id' => (int) $u->ID,
                'login' => self::text((string) $u->user_login, 60),
                'name' => self::text(self::hidden((string) $u->display_name), 250),
                'registered_at' => self::iso((string) $u->user_registered),
                'roles' => array_slice($roles, 0, 20),
                'sessions' => count(\WP_Session_Tokens::get_instance($u->ID)->get_all()),
            ];
        }
        $roles = [];
        foreach (array_slice(wp_roles()->get_names(), 0, 100, true) as $slug => $name) {
            if (preg_match('/\A[a-z0-9_-]{1,60}\z/', (string) $slug) === 1) {
                $roles[] = ['name' => self::text(translate_user_role((string) $name), 100), 'slug' => (string) $slug];
            }
        }
        $total = (int) $q->get_total();
        return ['items' => $items, 'others' => max(0, $all - $total), 'page' => $page, 'roles' => $roles, 'total' => $total, 'view' => 'users'];
    }

    /** @return array<string,mixed> */
    private static function settings(): array
    {
        $tables = self::tables();
        $damaged = [];
        $checked = 0;
        global $wpdb;
        $until = microtime(true) + 10;
        foreach ($tables as $t => $engine) {
            // InnoDB repairs itself; a check of its tables would read them whole
            if (!in_array(strtolower($engine), self::REPAIRABLE, true) || microtime(true) > $until || preg_match('/\A[A-Za-z0-9_$-]{1,64}\z/', $t) !== 1) {
                continue;
            }
            $rows = $wpdb->get_results("CHECK TABLE `{$t}` QUICK", ARRAY_A);
            $checked++;
            $last = is_array($rows) && $rows !== [] ? end($rows) : [];
            $text = (string) ($last['Msg_text'] ?? '');
            if ($rows !== null && $rows !== [] && strtoupper($text) !== 'OK' && stripos($text, 'already up to date') === false && count($damaged) < SiteAction::MAX_TABLES) {
                $damaged[] = ['message' => self::text($text, 300), 'name' => $t, 'repairable' => true];
            }
        }
        return [
            'config' => [
                'admin_memory' => self::text(defined('WP_MAX_MEMORY_LIMIT') ? (string) WP_MAX_MEMORY_LIMIT : '', 20),
                'debug' => defined('WP_DEBUG') && (bool) WP_DEBUG,
                'debug_display' => defined('WP_DEBUG_DISPLAY') && (bool) WP_DEBUG_DISPLAY,
                'debug_log' => defined('WP_DEBUG_LOG') && (bool) WP_DEBUG_LOG,
                'editable' => ConfigFile::editable(),
                'keys_ok' => ConfigFile::keysOk(),
                'memory' => self::text(defined('WP_MEMORY_LIMIT') ? (string) WP_MEMORY_LIMIT : '', 20),
                'php_memory' => self::text((string) get_cfg_var('memory_limit'), 20),
            ],
            'tables' => ['checked' => $checked, 'damaged' => $damaged, 'total' => count($tables)],
            'view' => 'settings',
        ];
    }

    /** @return array<string,string> the site's own tables => engine ('' when the table cannot be opened) */
    public static function tables(): array
    {
        global $wpdb;
        $out = [];
        foreach ((array) $wpdb->get_results($wpdb->prepare('SHOW TABLE STATUS LIKE %s', $wpdb->esc_like($wpdb->prefix) . '%'), ARRAY_A) as $r) {
            if (is_array($r) && isset($r['Name'])) {
                $out[(string) $r['Name']] = (string) ($r['Engine'] ?? '');
            }
        }
        return $out;
    }

    private static function iso(string $mysql): string
    {
        $t = strtotime($mysql . ' UTC');
        return gmdate('Y-m-d\TH:i:s\Z', $t === false || $t < 0 ? 0 : $t);
    }

    /** Plain text, valid UTF-8, at most $max bytes, cut between characters. */
    private static function text(string $s, int $max): string
    {
        $s = wp_check_invalid_utf8(html_entity_decode(wp_strip_all_tags($s), ENT_QUOTES | ENT_HTML5, 'UTF-8'), true);
        $s = trim((string) preg_replace('/[\x00-\x08\x0b-\x1f\x7f]+/', ' ', $s));
        return function_exists('mb_strcut') ? mb_strcut($s, 0, $max, 'UTF-8') : (strlen($s) <= $max ? $s : (string) preg_replace('/[\xc0-\xff][\x80-\xbf]*\z/', '', substr($s, 0, $max)));
    }
}
