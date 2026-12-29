<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\DbOwners;

/**
 * Database health audit (SLICE-5 §2, SLICE-5-INTERFACES §3.1), started by `diagnose` scope db_health, driven by job.tick
 * and WP-Cron like the scan (JobStore kind "db_health", jobs.prefix = audit_id). Reads only.
 *
 * Phases (one unit = one query on at most DbRules::WINDOW primary-key values, or one small statistics query):
 *   tables      information_schema: the site's tables (exact prefix, see DbSite), other tables, optimize offers, advice
 *   categories  the cleanup categories in windows (exact counts, bytes, max_id, extras)
 *   orphans     orphaned meta in windows; count-only orphans (term_relationships, usermeta)
 *   autoload    options in windows: autoload total and top 20, options of plugins not installed, autoload orphans;
 *               then the info counts (pending comments, id-0 meta, revisions, Action Scheduler) and the result
 * Every unit saves the cursor; a unit cut off by kill -9 is simply done again (nothing is written but the cursor).
 */
final class DbHealthJob extends Job
{
    public const KIND = 'db_health';
    public const MAX_TABLES = 2000;
    public const TOP_AUTOLOAD = 20;
    public const MAX_ORPHAN_NAMES = 500;
    public const CATEGORIES = ['expired_transients', 'auto_drafts', 'revisions', 'spam_comments', 'as_completed', 'as_orphan_logs', 'trash_posts',
        'trash_comments', 'as_failed'];
    public const ORPHANS = ['orphan_postmeta', 'orphan_commentmeta', 'orphan_termmeta', '#orphan_term_relationships', '#orphan_usermeta'];
    /** Core indexes WordPress creates (wp-admin/includes/schema.php), table => index names. */
    public const CORE_INDEXES = [
        'posts' => ['PRIMARY', 'post_name', 'type_status_date', 'post_parent', 'post_author'], 'postmeta' => ['PRIMARY', 'post_id', 'meta_key'],
        'options' => ['PRIMARY', 'option_name', 'autoload'], 'comments' => ['PRIMARY', 'comment_post_ID', 'comment_approved_date_gmt', 'comment_date_gmt',
            'comment_parent', 'comment_author_email'], 'commentmeta' => ['PRIMARY', 'comment_id', 'meta_key'], 'usermeta' => ['PRIMARY', 'user_id', 'meta_key'],
        'users' => ['PRIMARY', 'user_login_key', 'user_nicename', 'user_email'], 'termmeta' => ['PRIMARY', 'term_id', 'meta_key'],
        'terms' => ['PRIMARY', 'slug', 'name'], 'term_taxonomy' => ['PRIMARY', 'term_id_taxonomy', 'taxonomy'],
        'term_relationships' => ['PRIMARY', 'term_taxonomy_id'],
    ];

    private DbSite $site;
    private DbRules $rules;
    private ?DbOwners $owners = null;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
        $this->cpuPct = (int) $this->params['db']['cpu_limit_pct'];
        $this->site = new DbSite($db);
        $this->rules = new DbRules($db, $this->site);
    }

    /**
     * New audit job (called by Diagnose inside the command; the caller made sure no job runs).
     * @param array<string,mixed> $db the body's "db" object
     * @param array<string,string> $cmd m_hash, body_hash (for the job's own receipt)
     * @return array<string,mixed>
     */
    public static function create(JobDb $db, string $opId, array $dbParams, int $now, array $cmd): array
    {
        $job = [
            'op_id' => $opId, 'kind' => self::KIND, 'phase' => 'tables', 'prefix' => (string) $dbParams['audit_id'], 'set_no' => 0, 'prev_set_no' => null,
            'started_at' => $now,
            'params' => ['db' => ['audit_id' => $dbParams['audit_id'], 'cpu_limit_pct' => $dbParams['cpu_limit_pct'], 'keep_revisions' => $dbParams['keep_revisions'],
                'owners_digest' => $dbParams['owners_digest'], 'owners_version' => $dbParams['owners']['version']], 'owners' => $dbParams['owners']],
            'cur' => ['cmd' => $cmd, 'i' => 0, 'lo' => 0, 'max' => null, 'units' => 0, 'cats' => (object) [], 'info' => (object) [], 'part' => null,
                'opt' => ['count' => 0, 'bytes' => 0, 'top' => [], 'orphan_opts' => (object) [], 'names' => [], 'names_n' => 0, 'names_b' => 0, 'names_max' => 0]],
        ];
        $db->tx(static function () use ($db, $job): void {
            JobStore::insert($db, $job);
        });
        $job['state'] = 'running';
        return $job;
    }

    protected function resume(): void
    {
        // read only: a unit cut off is done again
    }

    private function owners(): DbOwners
    {
        if ($this->owners === null) {
            $this->owners = DbOwners::fromArray((array) $this->params['owners']);
        }
        return $this->owners;
    }

    protected function unit(): bool
    {
        switch ($this->job['phase']) {
            case 'tables':
                $this->cur['part'] = $this->tablesPart();
                $this->cur['i'] = 0;
                $this->next('categories');
                return true;
            case 'categories':
                return $this->windowUnit(self::CATEGORIES, 'orphans');
            case 'orphans':
                return $this->windowUnit(self::ORPHANS, 'autoload');
            case 'autoload':
                return $this->optionsUnit();
            default:
                return false;
        }
    }

    private function next(string $phase): void
    {
        $this->cur['i'] = 0;
        $this->cur['lo'] = 0;
        $this->cur['max'] = null;
        $this->cur['units'] = 0;
        $this->save($phase);
    }

    /** One window of the current category of a phase. @param string[] $list */
    private function windowUnit(array $list, string $nextPhase): bool
    {
        $i = (int) $this->cur['i'];
        if ($i >= count($list)) {
            $this->next($nextPhase);
            return true;
        }
        $cat = $list[$i];
        $cats = (array) $this->cur['cats'];
        $info = (array) $this->cur['info'];
        if ($cat[0] !== '#' && !$this->rules->available($cat)) {
            $cats[$cat] = self::emptyCategory($cat);
            $this->cur['cats'] = $cats;
            $this->cur['i'] = $i + 1;
            $this->cur['lo'] = 0;
            $this->cur['max'] = null;
            $this->save((string) $this->job['phase']);
            return true;
        }
        if ($this->cur['max'] === null) {
            $this->cur['max'] = $cat[0] === '#' ? $this->infoMax($cat) : $this->rules->windowMax($cat);
        }
        $lo = (int) $this->cur['lo'];
        $hi = $lo + DbRules::WINDOW;
        if ($cat[0] === '#') {
            $info[substr($cat, 1)] = (int) ($info[substr($cat, 1)] ?? 0) + $this->infoWindow($cat, $lo, $hi);
        } else {
            $w = $this->rules->countWindow($cat, $lo, $hi, ['keep' => (int) $this->params['db']['keep_revisions']]);
            $cats[$cat] = self::add($cats[$cat] ?? self::emptyCategory($cat), $w);
        }
        $this->cur['cats'] = $cats === [] ? (object) [] : $cats;
        $this->cur['info'] = $info === [] ? (object) [] : $info;
        $this->cur['units'] = (int) $this->cur['units'] + 1;
        if ($hi >= (int) $this->cur['max']) {
            if ($cat[0] === '#' && !isset($info[substr($cat, 1)])) {
                $info[substr($cat, 1)] = 0;
                $this->cur['info'] = $info;
            }
            $this->cur['i'] = $i + 1;
            $this->cur['lo'] = 0;
            $this->cur['max'] = null;
        } else {
            $this->cur['lo'] = $hi;
        }
        $this->save((string) $this->job['phase']);
        return true;
    }

    /** @return array<string,mixed> */
    public static function emptyCategory(string $cat): array
    {
        $c = ['count' => 0, 'bytes' => 0, 'max_id' => 0];
        switch ($cat) {
            case 'expired_transients':
                $c['rows'] = 0;
                break;
            case 'revisions':
                $c['posts'] = 0;
                break;
            case 'trash_posts':
                $c['by_type'] = (object) [];
                break;
            case 'as_completed':
            case 'as_failed':
                $c['logs'] = 0;
                $c['max_log_id'] = 0;
                break;
        }
        return $c;
    }

    /** @param array<string,mixed> $a @param array<string,mixed> $w @return array<string,mixed> */
    private static function add(array $a, array $w): array
    {
        foreach ($w as $k => $v) {
            if ($k === 'max_id' || $k === 'max_log_id') {
                $a[$k] = max((int) ($a[$k] ?? 0), (int) $v);
            } elseif ($k === 'by_type') {
                $bt = (array) ($a['by_type'] ?? []);
                foreach ((array) $v as $t => $n) {
                    $bt[$t] = (int) ($bt[$t] ?? 0) + (int) $n;
                }
                ksort($bt);
                $a['by_type'] = $bt === [] ? (object) [] : $bt;
            } else {
                $a[$k] = (int) ($a[$k] ?? 0) + (int) $v;
            }
        }
        return $a;
    }

    private function infoMax(string $cat): int
    {
        return $cat === '#orphan_term_relationships'
            ? (int) $this->db->value('SELECT COALESCE(MAX(object_id), 0) FROM ' . JobDb::ident($this->site->t('term_relationships')))
            : $this->site->maxId($this->site->t('usermeta'), 'umeta_id');
    }

    private function infoWindow(string $cat, int $lo, int $hi): int
    {
        $t = function (string $b): string {
            return JobDb::ident($this->site->t($b));
        };
        if ($cat === '#orphan_term_relationships') {
            return (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('term_relationships') . ' r LEFT JOIN ' . $t('term_taxonomy')
                . ' x ON x.term_taxonomy_id = r.term_taxonomy_id LEFT JOIN ' . $t('posts') . ' p ON p.ID = r.object_id WHERE r.object_id > ' . $lo
                . ' AND r.object_id <= ' . $hi . " AND (x.term_taxonomy_id IS NULL OR (x.taxonomy <> 'link_category' AND p.ID IS NULL))");
        }
        return (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('usermeta') . ' m LEFT JOIN ' . $t('users') . ' u ON u.ID = m.user_id WHERE m.umeta_id > '
            . $lo . ' AND m.umeta_id <= ' . $hi . ' AND u.ID IS NULL');
    }

    /** One window of the options table (autoload, options of plugins not installed); the last one finishes the audit. */
    private function optionsUnit(): bool
    {
        $table = $this->site->t('options');
        if ($this->cur['max'] === null) {
            $this->cur['max'] = $this->site->maxId($table, 'option_id');
        }
        $lo = (int) $this->cur['lo'];
        $hi = $lo + DbRules::WINDOW;
        $values = DbSite::autoloadValues();
        $installed = (array) $this->cur['part']['installed'];
        $o = (array) $this->cur['opt'];
        $orph = (array) $o['orphan_opts'];
        $r = $this->db->stream('SELECT option_id, option_name, autoload, LENGTH(option_value) AS len FROM ' . JobDb::ident($table) . ' WHERE option_id > ' . $lo
            . ' AND option_id <= ' . $hi);
        try {
            while (($row = $r->fetch_assoc()) !== null) {
                $name = (string) $row['option_name'];
                $len = (int) $row['len'];
                $auto = in_array((string) $row['autoload'], $values, true);
                $owner = $this->owners()->optionOwner($name, $this->site->prefix());
                $ownerSlug = $owner !== null ? (string) $owner['slug'] : null;
                $ownerInst = $owner !== null ? DbOwners::installed($owner, $installed) : null;
                if ($auto) {
                    $o['count']++;
                    $o['bytes'] += $len;
                    $o['top'][] = ['name' => DbSite::text($name), 'bytes' => $len, 'owner' => $ownerSlug, 'owner_installed' => $ownerInst];
                    if (count($o['top']) > 2 * self::TOP_AUTOLOAD) {
                        $o['top'] = self::top($o['top']);
                    }
                }
                if ($owner !== null && !$ownerInst) {
                    $e = (array) ($orph[$ownerSlug] ?? ['options' => 0, 'options_bytes' => 0]);
                    $e['options']++;
                    $e['options_bytes'] += $len + strlen($name);
                    $orph[$ownerSlug] = $e;
                    if ($auto) {
                        $o['names_n']++;
                        $o['names_b'] += $len;
                        if (count($o['names']) < self::MAX_ORPHAN_NAMES) {
                            $o['names'][] = $name;
                            $o['names_max'] = max((int) $o['names_max'], (int) $row['option_id']);
                        }
                    }
                }
            }
        } finally {
            $r->free();
        }
        $o['top'] = self::top($o['top']);
        $o['orphan_opts'] = $orph === [] ? (object) [] : $orph;
        $this->cur['opt'] = $o;
        $this->cur['units'] = (int) $this->cur['units'] + 1;
        if ($hi < (int) $this->cur['max']) {
            $this->cur['lo'] = $hi;
            $this->save('autoload');
            return true;
        }
        $this->cur['info'] = $this->infoCounts();
        $this->save('done');
        $this->done();
        return false;
    }

    /** @param array<int,array<string,mixed>> $list @return array<int,array<string,mixed>> */
    private static function top(array $list): array
    {
        usort($list, static function (array $a, array $b): int {
            return [$b['bytes'], $a['name']] <=> [$a['bytes'], $b['name']];
        });
        return array_slice($list, 0, self::TOP_AUTOLOAD);
    }

    /* ---------------------------------------------------------------- tables part */

    /** @return array<string,mixed> */
    private function tablesPart(): array
    {
        $tables = $this->site->tables();
        $installed = DbSite::installedSlugs();
        $fpt = $this->site->filePerTable();
        $local = DbSite::hostLocal();
        $pa = $this->pa;
        $disk = DbSite::diskFree($pa->dir());
        $own = $this->site->prefix() . Config::key('');
        $rows = [];
        $optimize = [];
        $orph = [];
        $advice = ['myisam' => [], 'non_utf8mb4' => [], 'big_tables' => [], 'missing_core_indexes' => []];
        $siteBytes = 0;
        $siteFree = 0;
        foreach ($tables['site'] as $t) {
            $bare = substr($t['name'], strlen($this->site->prefix()));
            $core = DbOwners::isCoreTable($bare);
            $owner = $core ? null : $this->owners()->tableOwner($bare);
            $slug = $owner !== null ? (string) $owner['slug'] : null;
            $inst = $owner !== null ? DbOwners::installed($owner, $installed) : null;
            if ($slug === null && strncmp($t['name'], $own . '_', strlen($own) + 1) === 0) {
                $slug = Config::slug();
                $inst = true;
            }
            $size = $t['data'] + $t['index'];
            $siteBytes += $size;
            $siteFree += $t['free'];
            if (count($rows) < self::MAX_TABLES) {
                $rows[] = ['name' => $t['name'], 'engine' => DbSite::ascii($t['engine'], 32), 'collation' => DbSite::ascii($t['collation'], 64),
                    'rows_est' => $t['rows_est'], 'data' => $t['data'], 'index' => $t['index'], 'free' => $t['free'], 'fulltext' => $t['fulltext'],
                    'update_time' => $t['update_time'], 'core' => $core, 'owner' => $slug, 'owner_installed' => $inst];
            }
            if ($owner !== null && !$inst) {
                $e = $orph[$slug] ?? ['name' => (string) $owner['name'], 'tables' => [], 'tables_bytes' => 0];
                $e['tables'][] = $t['name'];
                $e['tables_bytes'] += $size;
                $orph[$slug] = $e;
            }
            if (strcasecmp($t['engine'], 'MyISAM') === 0) {
                $advice['myisam'][] = $t['name'];
            }
            if ($t['collation'] !== '' && stripos($t['collation'], 'utf8mb4') !== 0) {
                $advice['non_utf8mb4'][] = $t['name'];
            }
            if ($size > DbSite::GB) {
                $advice['big_tables'][] = $t['name'];
            }
            if ($t['free'] > 0) {
                $o = DbOptimizeJob::offer($t, $fpt, $local, $disk);
                $optimize[] = ['table' => $t['name'], 'engine' => DbSite::ascii($t['engine'], 32), 'data' => $t['data'], 'index' => $t['index'],
                    'free' => $t['free'], 'fulltext' => $t['fulltext'], 'offered' => $o['offered'], 'reason' => $o['reason']];
            }
        }
        usort($optimize, static function (array $a, array $b): int {
            return [$b['free'], $a['table']] <=> [$a['free'], $b['table']];
        });
        $advice['missing_core_indexes'] = $this->missingIndexes();
        $otherBytes = 0;
        foreach ($tables['other'] as $t) {
            $otherBytes += $t['data'] + $t['index'];
        }
        global $wpdb;
        [$server, $version] = $this->site->server();
        return [
            'installed' => $installed,
            'tables' => $rows,
            'other_tables' => ['count' => count($tables['other']), 'bytes' => $otherBytes],
            'orphan_tables' => $orph === [] ? (object) [] : $orph,
            'advice' => $advice,
            'optimize' => array_slice($optimize, 0, 100),
            'db' => ['server' => $server, 'version' => $version, 'prefix' => $this->site->prefix(), 'file_per_table' => $fpt, 'host_local' => $local,
                'charset' => DbSite::ascii((string) ($wpdb->charset ?? ''), 32), 'collate' => DbSite::ascii((string) ($wpdb->collate ?? ''), 64),
                'site_bytes' => $siteBytes, 'site_free' => $siteFree],
            'wp' => ['version' => DbSite::ascii(self::wpVersion(), 32), 'autoload_values' => DbSite::autoloadValues(),
                'post_revisions' => defined('WP_POST_REVISIONS') ? DbSite::ascii(var_export(WP_POST_REVISIONS, true), 16) : 'true',
                'empty_trash_days' => defined('EMPTY_TRASH_DAYS') ? (int) EMPTY_TRASH_DAYS : 30,
                'ext_object_cache' => function_exists('wp_using_ext_object_cache') && (bool) wp_using_ext_object_cache()],
            'disk' => ['free_bytes' => $disk],
        ];
    }

    /** @return array<int,array{table:string,index:string}> */
    private function missingIndexes(): array
    {
        $have = [];
        $names = array_map(function (string $b): string {
            return $this->db->q($this->site->t($b));
        }, array_keys(self::CORE_INDEXES));
        foreach ($this->db->rows('SELECT DISTINCT TABLE_NAME AS t, INDEX_NAME AS i FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN ('
            . implode(',', $names) . ')') as $r) {
            $have[(string) $r['t']][(string) $r['i']] = true;
        }
        $out = [];
        foreach (self::CORE_INDEXES as $bare => $idx) {
            $t = $this->site->t($bare);
            if (!isset($have[$t])) {
                continue; // table missing altogether (not ours to judge)
            }
            foreach ($idx as $i) {
                if (!isset($have[$t][$i])) {
                    $out[] = ['table' => $t, 'index' => $i];
                }
            }
        }
        return $out;
    }

    public static function wpVersion(): string
    {
        if (function_exists('wp_get_wp_version')) {
            return (string) wp_get_wp_version();
        }
        $wp_version = '';
        include ABSPATH . WPINC . '/version.php';
        return (string) $wp_version;
    }

    /* ---------------------------------------------------------------- info counts and result */

    /** @return array<string,mixed> */
    private function infoCounts(): array
    {
        $info = (array) $this->cur['info'];
        $t = function (string $b): string {
            return JobDb::ident($this->site->t($b));
        };
        $out = [
            'pending_comments' => (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('comments') . " WHERE comment_approved = '0'"),
            'orphan_term_relationships' => (int) ($info['orphan_term_relationships'] ?? 0),
            'orphan_usermeta' => (int) ($info['orphan_usermeta'] ?? 0),
            'meta_id0' => [
                'postmeta' => (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('postmeta') . ' WHERE post_id = 0'),
                'commentmeta' => (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('commentmeta') . ' WHERE comment_id = 0'),
                'termmeta' => $this->site->exists($this->site->t('termmeta')) ? (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('termmeta') . ' WHERE term_id = 0') : 0,
            ],
            'revisions_posts' => (int) $this->db->value('SELECT COUNT(*) FROM ' . $t('posts') . " WHERE post_type = 'revision'"),
            'as' => $this->site->hasActionScheduler() ? self::actionScheduler($this->db, $this->site) : null,
        ];
        return $out;
    }

    /** Action Scheduler counts (also used by diagnose environment). @return array<string,mixed> */
    public static function actionScheduler(JobDb $db, DbSite $site): array
    {
        $a = JobDb::ident($site->t('actionscheduler_actions'));
        $by = [];
        foreach ($db->rows("SELECT status, COUNT(*) AS n FROM {$a} GROUP BY status") as $r) {
            $by[(string) $r['status']] = (int) $r['n'];
        }
        $version = null;
        if (class_exists('ActionScheduler_Versions', false) && method_exists('ActionScheduler_Versions', 'instance')) {
            $v = \ActionScheduler_Versions::instance()->latest_version();
            $version = is_string($v) ? DbSite::ascii($v, 32) : null;
        }
        return [
            'version' => $version,
            'pending' => $by['pending'] ?? 0,
            'pending_past_due' => (int) $db->value("SELECT COUNT(*) FROM {$a} WHERE status = 'pending' AND scheduled_date_gmt < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 10 MINUTE)"),
            'failed' => $by['failed'] ?? 0,
            'failed_24h' => (int) $db->value("SELECT COUNT(*) FROM {$a} WHERE status = 'failed' AND last_attempt_gmt > DATE_SUB(UTC_TIMESTAMP(), INTERVAL 1 DAY)"),
            'complete' => $by['complete'] ?? 0,
            'canceled' => $by['canceled'] ?? 0,
            'logs' => (int) $db->value('SELECT COUNT(*) FROM ' . JobDb::ident($site->t('actionscheduler_logs'))),
            'oldest_pending' => DbSite::iso($db->value("SELECT MIN(scheduled_date_gmt) FROM {$a} WHERE status = 'pending'")),
        ];
    }

    public function progress(): array
    {
        $phase = (string) $this->job['phase'];
        $done = (int) ($this->cur['units'] ?? 0);
        $max = $this->cur['max'] ?? null;
        $total = max($done + ($max === null ? 1 : (int) ceil(max(0, (int) $max - (int) $this->cur['lo']) / DbRules::WINDOW)), 1);
        return ['phase' => in_array($phase, ['tables', 'categories', 'orphans', 'autoload'], true) ? $phase : 'done', 'done' => $done, 'total' => $total];
    }

    protected function result(): array
    {
        $p = (array) $this->cur['part'];
        $o = (array) $this->cur['opt'];
        $cats = (array) $this->cur['cats'];
        $out = [];
        foreach (Bodies::cleanupCategories() as $c) {
            if ($c === 'autoload_off') {
                $names = array_values((array) $o['names']);
                $out[$c] = ['count' => count($names), 'bytes' => (int) $o['names_b'], 'max_id' => count($names) > 0 ? (int) $o['names_max'] : 0,
                    'names' => array_map(static function (string $n): string {
                        return DbSite::text($n);
                    }, $names)];
                continue;
            }
            $out[$c] = $cats[$c] ?? self::emptyCategory($c);
        }
        // SLICE-5-INTERFACES §3.2: revisions carry the `keep` they were counted with (B builds the db.cleanup body from it)
        $out['revisions']['keep'] = (int) $this->params['db']['keep_revisions'];
        $orphanPlugins = [];
        $tablesOrph = (array) $p['orphan_tables'];
        $optsOrph = (array) $o['orphan_opts'];
        foreach (array_unique(array_merge(array_keys($tablesOrph), array_keys($optsOrph))) as $slug) {
            $slug = (string) $slug;
            $owner = null;
            foreach ($this->owners()->owners() as $ow) {
                if ($ow['slug'] === $slug) {
                    $owner = $ow;
                }
            }
            $orphanPlugins[] = ['owner' => $slug, 'name' => (string) ($owner['name'] ?? $slug), 'tables' => array_values((array) ($tablesOrph[$slug]['tables'] ?? [])),
                'tables_bytes' => (int) ($tablesOrph[$slug]['tables_bytes'] ?? 0), 'options' => (int) ($optsOrph[$slug]['options'] ?? 0),
                'options_bytes' => (int) ($optsOrph[$slug]['options_bytes'] ?? 0)];
        }
        usort($orphanPlugins, static function (array $a, array $b): int {
            return strcmp($a['owner'], $b['owner']);
        });
        $info = (array) $this->cur['info'];
        $names = array_values((array) $o['names']);
        return [
            'audit_id' => (string) $this->params['db']['audit_id'], 'job' => self::KIND,
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', (int) $this->job['started_at']), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'ticks' => (int) $this->job['ticks'] + 1,
            'owners_version' => (string) $this->params['db']['owners_version'], 'owners_digest' => (string) $this->params['db']['owners_digest'],
            'db' => $p['db'], 'wp' => $p['wp'], 'tables' => $p['tables'], 'other_tables' => $p['other_tables'],
            'autoload' => ['count' => (int) $o['count'], 'bytes' => (int) $o['bytes'], 'top' => array_values((array) $o['top'])],
            'categories' => $out,
            'info' => $info,
            'orphan_plugins' => $orphanPlugins,
            'autoload_orphans' => ['count' => (int) $o['names_n'], 'bytes' => (int) $o['names_b'], 'names' => array_map(static function (string $n): string {
                return DbSite::text($n);
            }, $names)],
            'advice' => $p['advice'], 'optimize' => $p['optimize'], 'disk' => $p['disk'],
        ];
    }

    /** job.tick answer (SLICE-5-INTERFACES §3.1). @param array<string,mixed> $job @return array<string,mixed> */
    public static function jobStatus(array $job, ?array $progress, ?array $tick): array
    {
        $out = ['job' => self::KIND, 'job_op_id' => (string) $job['op_id'], 'audit_id' => (string) $job['prefix'], 'state' => (string) $job['state'],
            'ticks' => (int) $job['ticks'], 'progress' => $progress ?? ['phase' => $job['state'] === 'running' ? (string) $job['phase'] : 'done', 'done' => 0, 'total' => 0]];
        if ($tick !== null) {
            $out['tick'] = $tick;
        }
        if ($job['state'] === 'done') {
            $out['result'] = $job['result'];
        }
        if ($job['state'] === 'failed') {
            $out['error'] = $job['error'];
            $out['code'] = (string) (((array) $job['error'])['code'] ?? 'E_ENV');
        }
        return $out;
    }
}
