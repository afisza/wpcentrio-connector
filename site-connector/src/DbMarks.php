<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Database marks of a snapshot (SECURITY_ARCHITECTURE §9.7, SLICE-2 §2): maximum ids of posts,
 * users, comments, WooCommerce orders, and a hash of SHOW CREATE TABLE of every table of this
 * site's prefix (AUTO_INCREMENT counters removed, so inserted rows do not count as a change).
 * Rows are not copied: the rollback restores files only and reports what stayed changed.
 */
final class DbMarks
{
    /** @return array<string,mixed> */
    public static function take(): array
    {
        global $wpdb;
        $max = static function (string $table, string $col) use ($wpdb): ?int {
            $v = $wpdb->get_var("SELECT MAX(`{$col}`) FROM `{$table}`");
            return $v === null ? null : (int) $v;
        };
        $tables = self::tables();
        $orders = $wpdb->prefix . 'wc_orders';
        return [
            'posts_max_id' => $max($wpdb->posts, 'ID') ?? 0,
            'users_max_id' => $max($wpdb->users, 'ID') ?? 0,
            'comments_max_id' => $max($wpdb->comments, 'comment_ID') ?? 0,
            'orders_max_id' => isset($tables[$orders]) ? ($max($orders, 'id') ?? 0) : null,
            'tables' => $tables === [] ? new \stdClass() : $tables,
        ];
    }

    /** @return array<string,string> table => sha256 hex of its definition */
    public static function tables(): array
    {
        global $wpdb;
        $like = $wpdb->esc_like($wpdb->prefix) . '%';
        $names = $wpdb->get_col($wpdb->prepare('SHOW TABLES LIKE %s', $like));
        $out = [];
        foreach ((array) $names as $t) {
            $t = (string) $t;
            if (preg_match('/\A[A-Za-z0-9_$]{1,64}\z/', $t) !== 1) {
                continue;
            }
            $row = $wpdb->get_row("SHOW CREATE TABLE `{$t}`", ARRAY_N);
            if (!is_array($row) || !isset($row[1])) {
                continue;
            }
            $out[$t] = hash('sha256', (string) preg_replace('/\sAUTO_INCREMENT=\d+/', '', (string) $row[1]));
        }
        ksort($out, SORT_STRING);
        return $out;
    }

    /**
     * Tables whose definition changed, and tables that are new, compared with $marks.
     * @param array<string,mixed> $marks
     * @return array{tables_changed:string[],new_tables:string[]}
     */
    public static function diff(array $marks): array
    {
        $before = isset($marks['tables']) && is_array($marks['tables']) ? $marks['tables'] : [];
        $changed = [];
        $new = [];
        foreach (self::tables() as $t => $h) {
            if (!isset($before[$t])) {
                $new[] = $t;
            } elseif (!hash_equals((string) $before[$t], $h)) {
                $changed[] = $t;
            }
        }
        return ['tables_changed' => $changed, 'new_tables' => $new];
    }
}
