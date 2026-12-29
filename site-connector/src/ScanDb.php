<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Database part of the security scan (SLICE-4 §4.2 db_scan). Raw queries through the site's own mysqli connection; values
 * are read as strings and matched with ScanRuleSet, never unserialized, included or evaluated.
 *
 * Steps (one batch per unit, cursor in the job's cur['db']):
 *  options   by option_id, 200 rows: names (option_name rules), values ≤ 1 MiB of autoloaded options and of options a name
 *            rule hit (content rules + option_value rules), cron hooks taken from the serialized `cron` value by regex;
 *  users     accounts with admin power by capability (any prefix), login/e-mail rules, s:1:"1", foreign prefix, no e-mail,
 *            bursts, outlier ID, hidden accounts (SQL vs get_users()/count_users() in this request, hiding filters active),
 *            post_author without a user row;
 *  posts     post_content of published/draft/private/future/pending posts in ID ranges of 2000 with a LIKE prefilter;
 *            spam words counted per author;
 *  elementor _elementor_data by meta_id ranges, same prefilter;
 *  snippets  Code Snippets rows with active = 1 and published WPCode snippets (listed, content rules decide);
 *  schema    information_schema TRIGGERS / ROUTINES of the site's schema, table names.
 * DB evidence: ref, length and SHA-256 of the value, line; excerpts only from non-secret values; e-mail → domain only.
 */
final class ScanDb
{
    public const STEPS = ['options', 'users', 'posts', 'elementor', 'snippets', 'schema'];
    public const VALUE_MAX = 1048576;
    public const RANGE = 2000;
    private const SECRET_NAME = '/pass|secret|token|key|salt|auth|licen[cs]e|api|credential|private|nonce|session|hash/i';
    private const PREFILTER = ['<script', '<iframe', 'position:absolute', 'position:fixed', 'position: absolute', 'data-wp-preserve', 'so-news-block',
        'dofollow', 'classicpartnerships', 'specialadves', 'casino', 'kasyn', 'vavada', 'mostbet', '1xbet', 'betfury', 'viagra', 'cialis', 'porn',
        'slot gacor', 'pin-up'];

    /**
     * One unit of the current step. @param array<string,mixed> $cur (modified) @param array<string,string[]> $dropins
     * @return array{findings:array<int,array<string,mixed>>,pcre:int,result?:array<string,mixed>}
     */
    public static function step(JobDb $db, ScanEngine $eng, array &$cur, array $dropins, string $contentRel): array
    {
        global $wpdb;
        $out = ['findings' => [], 'pcre' => 0];
        $name = self::STEPS[(int) $cur['step']];
        $first = !isset($cur['started_' . $name]);
        $cur['started_' . $name] = 1;
        if ((int) $cur['step'] === 0 && $first && array_key_exists('db.php', $dropins) && $dropins['db.php'] === []) {
            $cur['result']['uncertain'] = 'db.php';
            $out['findings'][] = ScanEngine::dbFinding($eng->rules(), 'struct.db_dropin_unknown', 'file:' . $contentRel . '/db.php', null, null, null, null, null);
        }
        switch ($name) {
            case 'options':
                $more = self::options($db, $eng, $cur, $out, (string) $wpdb->options);
                break;
            case 'users':
                self::users($db, $eng, $cur, $out);
                $more = false;
                break;
            case 'posts':
                $more = self::posts($db, $eng, $cur, $out);
                break;
            case 'elementor':
                $more = self::elementor($db, $eng, $cur, $out);
                break;
            case 'snippets':
                self::snippets($db, $eng, $out);
                $more = false;
                break;
            default:
                self::schema($db, $eng, $out);
                $more = false;
        }
        if (!$more) {
            $cur['step'] = (int) $cur['step'] + 1;
            $cur['last'] = 0;
            unset($cur['max']);
        }
        $out['result'] = (array) ($cur['result'] ?? []) + ['uncertain' => null, 'admins_sql' => 0, 'admins_wp' => 0];
        return $out;
    }

    /** @param array<string,mixed> $cur @param array<string,mixed> $out */
    private static function options(JobDb $db, ScanEngine $eng, array &$cur, array &$out, string $table): bool
    {
        $rules = $eng->rules();
        $rows = $db->rows('SELECT option_id, option_name, autoload, LENGTH(option_value) AS len, IF(LENGTH(option_value) <= ' . self::VALUE_MAX
            . ', option_value, NULL) AS v FROM ' . JobDb::ident($table) . ' WHERE option_id > ' . (int) $cur['last'] . ' ORDER BY option_id LIMIT 200');
        foreach ($rows as $r) {
            $cur['last'] = (int) $r['option_id'];
            $name = (string) $r['option_name'];
            $v = $r['v'] === null ? null : (string) $r['v'];
            $ref = 'option:' . $name;
            $sha = $v === null ? null : hash('sha256', $v);
            $secret = preg_match(self::SECRET_NAME, $name) === 1;
            $nameHits = $rules->match('option_name', $name, $out['pcre']);
            if ($nameHits !== [] && in_array('kb.sc.hex_option', array_column($nameHits, 'id'), true)
                && $db->value('SELECT 1 FROM ' . JobDb::ident($table) . ' WHERE option_name = ' . $db->q('edd_sl_' . $name) . ' LIMIT 1') !== null) {
                $nameHits = array_values(array_filter($nameHits, static function (array $h): bool {
                    return $h['id'] !== 'kb.sc.hex_option'; // EDD licence cache (KB allow list)
                }));
            }
            foreach ($nameHits as $h) {
                $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], $ref, $sha, (int) $r['len'], null, null, ['autoload' => ScanEngine::ascii((string) $r['autoload'], 16)]);
            }
            if ($name === 'cron' && $v !== null) {
                foreach (self::cronHooks($v) as $hook) {
                    foreach ($rules->match('cron', $hook, $out['pcre']) as $h) {
                        $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'cron:' . $hook, hash('sha256', $hook), strlen($hook), null, null, null);
                    }
                }
                continue;
            }
            $autoload = in_array(strtolower((string) $r['autoload']), ['yes', 'on', 'auto', 'auto-on'], true);
            if ($v !== null && $v !== '' && ($autoload || $nameHits !== [])) {
                foreach ($eng->value($ref, $v, 'option_value', true, $secret, $out['pcre']) as $f) {
                    $out['findings'][] = $f;
                }
            }
        }
        return count($rows) === 200;
    }

    /** Hook names of the serialized `cron` option (regex on the string, never unserialize). @return string[] */
    public static function cronHooks(string $v): array
    {
        $hooks = [];
        if (preg_match_all('/s:\d+:"([^"]{1,200})";a:\d+:\{s:32:"[0-9a-f]{32}";/', $v, $m) > 0) {
            foreach ($m[1] as $h) {
                $hooks[$h] = true;
            }
        }
        return array_keys($hooks);
    }

    /** @param array<string,mixed> $cur @param array<string,mixed> $out */
    private static function users(JobDb $db, ScanEngine $eng, array &$cur, array &$out): void
    {
        global $wpdb;
        $rules = $eng->rules();
        $um = JobDb::ident((string) $wpdb->usermeta);
        $ut = JobDb::ident((string) $wpdb->users);
        $base = preg_quote((string) $wpdb->base_prefix, '/');
        $own = (string) $wpdb->get_blog_prefix() . 'capabilities';
        $caps = $db->rows("SELECT umeta_id, user_id, meta_key, meta_value FROM {$um} WHERE meta_key LIKE '%capabilities' AND (meta_value LIKE '%administrator%'"
            . " OR meta_value LIKE '%manage\\_options%' OR meta_value LIKE '%install\\_plugins%') ORDER BY umeta_id LIMIT 2000");
        $ids = [];
        foreach ($caps as $c) {
            $ids[(int) $c['user_id']] = true;
        }
        $users = [];
        if ($ids !== []) {
            foreach ($db->rows("SELECT ID, user_login, user_email, user_registered FROM {$ut} WHERE ID IN (" . implode(',', array_keys($ids)) . ')') as $u) {
                $users[(int) $u['ID']] = $u;
            }
        }
        $login = static function (int $id) use ($users): string {
            return isset($users[$id]) ? ScanEngine::refField((string) $users[$id]['user_login']) : '';
        };
        $sqlAdmins = [];
        foreach ($caps as $c) {
            $uid = (int) $c['user_id'];
            $key = (string) $c['meta_key'];
            $val = (string) $c['meta_value'];
            $ref = 'usermeta:' . (int) $c['umeta_id'];
            $sha = hash('sha256', $val);
            if (preg_match('/"administrator";(?!b:1;)/', $val) === 1) {
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_bool_string', $ref, $sha, strlen($val), null, null, ['login' => $login($uid), 'user' => $uid]);
            }
            if (preg_match('/\A' . $base . '(?:\d+_)?capabilities\z/', $key) !== 1) {
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_foreign_prefix', $ref, $sha, strlen($val), null, null,
                    ['login' => $login($uid), 'user' => $uid, 'meta_key' => ScanEngine::refField($key)]);
            }
            if ($key === $own && strpos($val, '"administrator"') !== false && isset($users[$uid])) {
                $sqlAdmins[$uid] = true;
            }
        }
        foreach ($users as $uid => $u) {
            $l = (string) $u['user_login'];
            $email = (string) $u['user_email'];
            $domain = strpos($email, '@') !== false ? substr($email, (int) strrpos($email, '@') + 1) : '';
            $detail = ['login' => ScanEngine::refField($l)];
            foreach ($rules->match('admin_login', $l, $out['pcre']) as $h) {
                $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'user:' . $uid, null, null, null, null, $detail);
            }
            if ($domain !== '') {
                foreach ($rules->match('admin_email', '@' . $domain, $out['pcre']) as $h) {
                    $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'user:' . $uid, null, null, null, null, $detail + ['domain' => ScanEngine::refField($domain)]);
                }
            } else {
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_no_email', 'user:' . $uid, null, null, null, null, $detail);
            }
            if ($uid >= 1000) {
                $below = (int) $db->value("SELECT MAX(ID) FROM {$ut} WHERE ID < {$uid}");
                if ($uid > 10 * max($below, 1)) {
                    $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_outlier_id', 'user:' . $uid, null, null, null, null, $detail + ['previous_id' => $below]);
                }
            }
        }
        // ≥ 3 accounts registered in one minute, one of them with admin power
        if ($users !== []) {
            $minutes = [];
            foreach ($users as $u) {
                $minutes[substr((string) $u['user_registered'], 0, 16)] = true;
            }
            foreach (array_keys($minutes) as $m) {
                $n = (int) $db->value("SELECT COUNT(*) FROM {$ut} WHERE user_registered LIKE " . $db->q($m . '%'));
                if ($n >= 3) {
                    foreach ($users as $uid => $u) {
                        if (substr((string) $u['user_registered'], 0, 16) === $m) {
                            $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_burst', 'user:' . $uid, null, null, null, null,
                                ['login' => $login($uid), 'minute' => ScanEngine::ascii($m, 16), 'accounts' => $n]);
                        }
                    }
                }
            }
        }
        // hidden accounts: what SQL sees vs what WordPress shows in this request (hiding filters are active here)
        $wpIds = [];
        if (function_exists('get_users')) {
            foreach ((array) get_users(['role' => 'administrator', 'fields' => 'ID', 'number' => -1]) as $id) {
                $wpIds[(int) $id] = true;
            }
        }
        $counted = null;
        if (function_exists('count_users')) {
            $cu = count_users();
            $counted = (int) ($cu['avail_roles']['administrator'] ?? 0);
        }
        foreach (array_keys($sqlAdmins) as $uid) {
            if (!isset($wpIds[$uid])) {
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.admin_hidden', 'user:' . $uid, null, null, null, null,
                    ['login' => $login($uid), 'admins_sql' => count($sqlAdmins), 'admins_wp' => count($wpIds), 'admins_counted' => $counted]);
            }
        }
        $cur['result'] = ['uncertain' => $cur['result']['uncertain'] ?? null, 'admins_sql' => count($sqlAdmins), 'admins_wp' => count($wpIds)];
        // posts by an author without a user row
        $pt = JobDb::ident((string) $wpdb->posts);
        foreach ($db->rows("SELECT p.post_author AS a, COUNT(*) AS n FROM {$pt} p LEFT JOIN {$ut} u ON u.ID = p.post_author WHERE p.post_author > 0 AND u.ID IS NULL"
            . " AND p.post_type NOT IN ('revision') GROUP BY p.post_author ORDER BY n DESC LIMIT 50") as $r) {
            $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.orphan_author', 'user:' . (int) $r['a'], null, null, null, null, ['posts' => (int) $r['n']]);
        }
    }

    private static function prefilter(JobDb $db, string $col): string
    {
        return '(' . implode(' OR ', array_map(static function (string $w) use ($db, $col): string {
            return $col . ' LIKE ' . $db->q('%' . $w . '%');
        }, self::PREFILTER)) . ')';
    }

    /** @param array<string,mixed> $cur @param array<string,mixed> $out */
    private static function posts(JobDb $db, ScanEngine $eng, array &$cur, array &$out): bool
    {
        global $wpdb;
        $rules = $eng->rules();
        $pt = JobDb::ident((string) $wpdb->posts);
        if (!isset($cur['max'])) {
            $cur['max'] = (int) $db->value("SELECT MAX(ID) FROM {$pt}");
            $cur['spam'] = [];
        }
        $from = (int) $cur['last'];
        $to = $from + self::RANGE;
        $rows = $db->rows("SELECT ID, post_author, post_content FROM {$pt} WHERE ID > {$from} AND ID <= {$to}"
            . " AND post_type NOT IN ('revision','attachment','nav_menu_item','wpcode','customize_changeset','oembed_cache','wp_navigation')"
            . " AND post_status IN ('publish','draft','private','future','pending') AND " . self::prefilter($db, 'post_content') . ' ORDER BY ID');
        foreach ($rows as $r) {
            $c = (string) $r['post_content'];
            foreach ($rules->match('post_content', $c, $out['pcre']) as $h) {
                if ($h['id'] === 'kb.haz.spam_words') {
                    $a = (string) (int) $r['post_author'];
                    $cur['spam'][$a] = (int) ($cur['spam'][$a] ?? 0) + 1;
                    continue;
                }
                $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'post:' . (int) $r['ID'], hash('sha256', $c), strlen($c),
                    substr_count($c, "\n", 0, $h['off']) + 1, ScanEngine::excerpt($c, $h['off'], $h['len']), null);
            }
        }
        $cur['last'] = $to;
        if ($to < (int) $cur['max']) {
            return true;
        }
        foreach ((array) $cur['spam'] as $author => $n) {
            if ($n >= 3) {
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.spam_author', 'user:' . (int) $author, null, null, null, null,
                    ['posts' => (int) $n, 'rule' => 'kb.haz.spam_words']);
            }
        }
        unset($cur['spam']);
        return false;
    }

    /** @param array<string,mixed> $cur @param array<string,mixed> $out */
    private static function elementor(JobDb $db, ScanEngine $eng, array &$cur, array &$out): bool
    {
        global $wpdb;
        $rules = $eng->rules();
        $pm = JobDb::ident((string) $wpdb->postmeta);
        if (!isset($cur['max'])) {
            $cur['max'] = (int) $db->value("SELECT MAX(meta_id) FROM {$pm} WHERE meta_key = '_elementor_data'");
        }
        $from = (int) $cur['last'];
        $to = $from + 5 * self::RANGE;
        $rows = $db->rows("SELECT meta_id, meta_value FROM {$pm} WHERE meta_key = '_elementor_data' AND meta_id > {$from} AND meta_id <= {$to} AND "
            . self::prefilter($db, 'meta_value') . ' ORDER BY meta_id');
        foreach ($rows as $r) {
            $c = (string) $r['meta_value'];
            if (strlen($c) > self::VALUE_MAX) {
                $c = substr($c, 0, self::VALUE_MAX);
            }
            foreach ($rules->match('post_content', $c, $out['pcre']) as $h) {
                if ($h['id'] === 'kb.haz.spam_words') {
                    continue;
                }
                $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'postmeta:' . (int) $r['meta_id'], hash('sha256', $c), strlen($c),
                    substr_count($c, "\n", 0, $h['off']) + 1, ScanEngine::excerpt($c, $h['off'], $h['len']), null);
            }
        }
        $cur['last'] = $to;
        return $to < (int) $cur['max'];
    }

    /** @param array<string,mixed> $out */
    private static function snippets(JobDb $db, ScanEngine $eng, array &$out): void
    {
        global $wpdb;
        $rules = $eng->rules();
        foreach (array_unique([(string) $wpdb->prefix . 'snippets', (string) $wpdb->base_prefix . 'ms_snippets']) as $t) {
            if ($db->value('SHOW TABLES LIKE ' . $db->q(addcslashes($t, '_%\\'))) === null) {
                continue;
            }
            $cols = array_column($db->rows('SHOW COLUMNS FROM ' . JobDb::ident($t)), 'Field');
            if (!in_array('code', $cols, true) || !in_array('active', $cols, true)) {
                continue;
            }
            $scope = in_array('scope', $cols, true) ? ', scope' : '';
            foreach ($db->rows('SELECT id, name, code, active' . $scope . ' FROM ' . JobDb::ident($t) . ' WHERE active = 1 ORDER BY id LIMIT 500') as $r) {
                $ref = 'snippet:' . $t . ':' . (int) $r['id'];
                $code = (string) $r['code'];
                $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.snippet_active', $ref, hash('sha256', $code), strlen($code), null, null,
                    ['name' => ScanEngine::refField(substr((string) $r['name'], 0, 120)), 'scope' => ScanEngine::ascii((string) ($r['scope'] ?? ''), 40)]);
                foreach ($eng->value($ref, $code, 'snippet', true, false, $out['pcre']) as $f) {
                    $out['findings'][] = $f;
                }
            }
        }
        $pt = JobDb::ident((string) $wpdb->posts);
        $pm = JobDb::ident((string) $wpdb->postmeta);
        foreach ($db->rows("SELECT p.ID, p.post_title, p.post_content, (SELECT meta_value FROM {$pm} m WHERE m.post_id = p.ID AND m.meta_key = '_wpcode_code_type' LIMIT 1) AS t"
            . " FROM {$pt} p WHERE p.post_type = 'wpcode' AND p.post_status = 'publish' ORDER BY p.ID LIMIT 500") as $r) {
            $ref = 'wpcode:' . (int) $r['ID'];
            $code = (string) $r['post_content'];
            $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.snippet_active', $ref, hash('sha256', $code), strlen($code), null, null,
                ['name' => ScanEngine::refField(substr((string) $r['post_title'], 0, 120)), 'code_type' => ScanEngine::ascii((string) ($r['t'] ?? ''), 20)]);
            foreach ($eng->value($ref, $code, 'snippet', true, false, $out['pcre']) as $f) {
                $out['findings'][] = $f;
            }
        }
    }

    /** @param array<string,mixed> $out */
    private static function schema(JobDb $db, ScanEngine $eng, array &$out): void
    {
        $rules = $eng->rules();
        $prefix = $db->wpPrefix();
        foreach ($db->rows('SELECT TRIGGER_NAME AS n, EVENT_OBJECT_TABLE AS t, EVENT_MANIPULATION AS e, ACTION_TIMING AS w, ACTION_STATEMENT AS s'
            . ' FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() LIMIT 200') as $r) {
            $table = (string) $r['t'];
            if (strncmp($table, $prefix, strlen($prefix)) !== 0) {
                continue; // a table of another application sharing the database
            }
            $ref = 'trigger:' . (string) $r['n'];
            $stmt = (string) $r['s'];
            $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.sql_trigger', $ref, hash('sha256', $stmt), strlen($stmt), null, null,
                ['table' => ScanEngine::refField($table), 'event' => ScanEngine::ascii((string) $r['e'], 10), 'timing' => ScanEngine::ascii((string) $r['w'], 10)]);
            foreach ($eng->value($ref, $stmt, 'trigger', false, false, $out['pcre']) as $f) {
                $out['findings'][] = $f;
            }
        }
        foreach ($db->rows('SELECT ROUTINE_NAME AS n, ROUTINE_TYPE AS t FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE() LIMIT 50') as $r) {
            $out['findings'][] = ScanEngine::dbFinding($rules, 'struct.sql_routine', 'routine:' . (string) $r['n'], null, null, null, null,
                ['type' => ScanEngine::ascii((string) $r['t'], 20)]);
        }
        foreach ($db->rows('SHOW TABLES') as $r) {
            $t = (string) array_values($r)[0];
            foreach ($rules->match('table', $t, $out['pcre']) as $h) {
                $out['findings'][] = ScanEngine::dbFinding($rules, $h['id'], 'table:' . $t, null, null, null, null, null);
            }
        }
    }
}
