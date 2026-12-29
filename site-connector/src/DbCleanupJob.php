<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\DbOwners;
use Platform\X5f273c5d8f\Protocol\SqlDump;

/**
 * Database cleanup (SLICE-5 §3, SLICE-5-INTERFACES §3.3), JobStore kind "db_cleanup", jobs.prefix = audit_id.
 *
 * Per category (fixed ORDER) the rule of DbRules is re-evaluated in windows of ≤ 50 000 primary-key values; only rows
 * that still match, have id ≤ max_id (revisions: ID ≤ max_id; Action Scheduler logs ≤ max_log_id) are deleted, never more
 * than `count` per category. One batch per unit, inside one InnoDB transaction on WordPress's own mysqli connection:
 *   1. delete — WordPress API for objects (wp_delete_post / wp_delete_post_revision, wp_delete_comment, delete_option,
 *      wp_set_option_autoload_values), 200 per batch; raw DELETE … WHERE pk IN (…) for object-less rows (orphaned meta,
 *      Action Scheduler actions and logs), 5 000 / 2 000 per batch;
 *   2. every row the batch deletes or changes is captured BEFORE it goes: raw categories select the rows first; API calls are
 *      followed through WordPress's own "about to delete" actions (delete_post, delete_{post,comment,term}_meta,
 *      delete_term_relationships, delete_comment, delete_option, update_option, before_delete_post for re-parented
 *      children), so cascades (a trashed post's revisions, comments, meta, term links) are in the undo file too;
 *   3. captured rows are appended to the undo files and fsynced;
 *   4. the cursor (with the committed undo file lengths) is saved and the transaction commits.
 * Nothing of a batch is durable before step 4; a kill -9 rolls the deletes back and the next tick cuts the undo files back
 * to the committed lengths, so the batch runs again without duplicates. Plugin tables are never touched (only core tables
 * and the Action Scheduler tables); never TRUNCATE, never DROP. job.tick cancel:true stops at the next batch.
 */
final class DbCleanupJob extends Job
{
    public const KIND = 'db_cleanup';
    public const ORDER = ['expired_transients', 'auto_drafts', 'revisions', 'trash_posts', 'spam_comments', 'trash_comments', 'orphan_postmeta',
        'orphan_commentmeta', 'orphan_termmeta', 'as_completed', 'as_failed', 'as_orphan_logs', 'autoload_off'];
    public const API_BATCH = 200;
    public const RAW_BATCH = 5000;
    public const AS_BATCH = 2000;
    public const BATCH_BYTES = 2097152;
    public const HINT_PCT = 20;

    private DbSite $site;
    private DbRules $rules;
    private bool $capturing = false;
    /** @var array<string,array<string,array<string,string|null>>> table => key => row */
    private array $buf = [];
    /** @var string[] u.jsonl lines of the batch */
    private array $pre = [];
    /** @var array<string,array<string,bool>> */
    private static array $binaryCache = [];
    /** @var array<string,string[]> */
    private static array $pkCache = [];

    /** @var array<string,array<string,bool>> */
    private static array $generatedCache = [];
    private static ?self $active = null;
    private static bool $hooked = false;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
        $this->cpuPct = (int) $this->params['cpu_limit_pct'];
        $this->site = new DbSite($db);
        $this->rules = new DbRules($db, $this->site);
    }

    /**
     * Estimated size of the undo files (bytes) for the categories of a body: rows × average row length of the tables
     * (information_schema) × 1.5 for the SQL text, + the rows a post or comment takes with it.
     * @param array<string,array<string,mixed>> $cats
     */
    public static function estimate(JobDb $db, DbSite $site, array $cats): int
    {
        $avg = [];
        foreach ($db->rows('SELECT TABLE_NAME AS n, AVG_ROW_LENGTH AS a FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()') as $r) {
            $avg[(string) $r['n']] = max(64, (int) $r['a']);
        }
        $a = static function (string $bare) use ($avg, $site): int {
            return $avg[$site->t($bare)] ?? 256;
        };
        $total = 0;
        foreach ($cats as $c => $spec) {
            $n = (int) $spec['count'];
            switch ($c) {
                case 'expired_transients':
                    $per = 2 * $a('options');
                    break;
                case 'auto_drafts':
                case 'revisions':
                case 'trash_posts':
                    $per = $a('posts') + 4 * $a('postmeta') + ($c === 'trash_posts' ? 2 * $a('comments') : 0);
                    break;
                case 'spam_comments':
                case 'trash_comments':
                    $per = $a('comments') + $a('commentmeta');
                    break;
                case 'orphan_postmeta':
                    $per = $a('postmeta');
                    break;
                case 'orphan_commentmeta':
                    $per = $a('commentmeta');
                    break;
                case 'orphan_termmeta':
                    $per = $a('termmeta');
                    break;
                case 'as_completed':
                case 'as_failed':
                    $per = $a('actionscheduler_actions') + 3 * $a('actionscheduler_logs');
                    break;
                case 'as_orphan_logs':
                    $per = $a('actionscheduler_logs');
                    break;
                default:
                    $per = 200;
            }
            $total += $n * (int) ceil($per * 1.5);
        }
        return $total;
    }

    /**
     * New cleanup job (called by the DbCleanup executor inside the command; the caller made sure no job runs).
     * @param array<string,mixed> $p parsed body @param array<string,string> $cmd m_hash, body_hash
     * @return array<string,mixed>
     */
    public static function create(JobDb $db, string $opId, array $p, int $now, array $cmd): array
    {
        $site = new DbSite($db);
        $before = [];
        foreach ($site->tables()['site'] as $t) {
            $before[$t['name']] = [$t['rows_est'], $t['avg_row'], $t['free']];
        }
        $cats = [];
        foreach (self::ORDER as $c) {
            if (isset($p['categories'][$c])) {
                $cats[] = $c;
            }
        }
        $job = [
            'op_id' => $opId, 'kind' => self::KIND, 'phase' => 'cleanup', 'prefix' => (string) $p['audit_id'], 'set_no' => 0, 'prev_set_no' => null,
            'started_at' => $now,
            'params' => ['audit_id' => $p['audit_id'], 'plan_id' => $p['plan_id'], 'cpu_limit_pct' => $p['cpu_limit_pct'], 'undo' => $p['undo'],
                'categories' => $p['categories'], 'order' => $cats],
            'cur' => ['cmd' => $cmd, 'ci' => 0, 'lo' => 0, 'after' => 0, 'wmax' => null, 'units' => 0, 'cancel' => false, 'done' => (object) [],
                'files' => (object) [], 'frows' => (object) [], 'rows' => (object) [], 'recount' => ['tt' => (object) [], 'posts' => []], 'autoload' => 0,
                'before' => $before],
        ];
        $db->tx(static function () use ($db, $job): void {
            JobStore::insert($db, $job);
        });
        $job['state'] = 'running';
        return $job;
    }

    /** job.tick cancel:true: stop at the next batch. @param array<string,mixed> $job */
    public static function cancel(JobDb $db, array $job): void
    {
        $cur = (array) $job['cur'];
        $cur['cancel'] = true;
        JobStore::saveCur($db, (string) $job['op_id'], (string) $job['phase'], $cur);
    }

    private function undoOn(): bool
    {
        return $this->params['undo'] === true;
    }

    private function undoDir(): string
    {
        $d = DbUndo::dir($this->pa, $this->opId);
        if (!is_dir($d)) {
            Fs::mkdir($d);
        }
        return $d;
    }

    protected function resume(): void
    {
        if ($this->undoOn()) {
            DbUndo::cutBack($this->undoDir(), array_map('intval', (array) $this->cur['files']));
        }
    }

    protected function unit(): bool
    {
        $order = (array) $this->params['order'];
        $ci = (int) $this->cur['ci'];
        if (!empty($this->cur['cancel']) || $ci >= count($order)) {
            $this->finish(!empty($this->cur['cancel']));
            return false;
        }
        $cat = (string) $order[$ci];
        $spec = (array) $this->params['categories'][$cat];
        $done = (array) $this->cur['done'];
        $left = (int) $spec['count'] - (int) ($done[$cat] ?? 0);
        if ($left <= 0 || ($cat !== 'autoload_off' && !$this->rules->available($cat))) {
            $this->nextCategory();
            return true;
        }
        if ($cat === 'autoload_off') {
            return $this->autoloadUnit($spec, $left);
        }
        $maxId = (int) $spec['max_id'];
        if ($this->cur['wmax'] === null) {
            $wm = $this->rules->windowMax($cat);
            $this->cur['wmax'] = $cat === 'revisions' ? $wm : min($wm, $maxId);
        }
        $lo = (int) $this->cur['lo'];
        $hi = $lo + DbRules::WINDOW;
        $batch = in_array($cat, ['orphan_postmeta', 'orphan_commentmeta', 'orphan_termmeta', 'as_orphan_logs'], true) ? self::RAW_BATCH
            : (in_array($cat, ['as_completed', 'as_failed'], true) ? self::AS_BATCH : self::API_BATCH);
        $ids = $this->rules->idsWindow($cat, (int) $this->cur['after'], $hi, $maxId, min($batch, $left), ['keep' => (int) ($spec['keep'] ?? 0)], $lo);
        $ids = $this->capBytes($cat, $ids);
        if ($ids === []) {
            if ($hi >= (int) $this->cur['wmax']) {
                $this->nextCategory();
            } else {
                $this->cur['lo'] = $hi;
                $this->cur['after'] = $cat === 'revisions' ? 0 : $hi;
                $this->cur['units'] = (int) $this->cur['units'] + 1;
                $this->save('cleanup');
            }
            return true;
        }
        $this->db->begin();
        try {
            $n = $this->deleteBatch($cat, $ids, $spec);
            $this->flushUndo();
            $done[$cat] = (int) ($done[$cat] ?? 0) + $n;
            $this->cur['done'] = $done;
            $this->cur['after'] = max($ids);
            $this->cur['units'] = (int) $this->cur['units'] + 1;
            JobStore::saveCur($this->db, $this->opId, 'cleanup', $this->cur);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollback();
            $this->capturing = false;
            throw $e;
        }
        $this->job['phase'] = 'cleanup';
        if (in_array($cat, ['expired_transients', 'autoload_off', 'as_completed', 'as_failed', 'as_orphan_logs'], true)) {
            wp_cache_delete('alloptions', 'options');
        }
        return true;
    }

    /**
     * The undo copy of a batch is held in memory until it is written: a batch stops at about BATCH_BYTES of its largest column
     * (at least one row), so 5 000 orphaned meta rows of 2 KB each or 200 long revisions stay well inside a 128 MB memory_limit.
     * @param int[] $ids @return int[]
     */
    private function capBytes(string $cat, array $ids): array
    {
        $col = ['orphan_postmeta' => ['postmeta', 'meta_id', 'meta_value'], 'orphan_commentmeta' => ['commentmeta', 'meta_id', 'meta_value'],
            'orphan_termmeta' => ['termmeta', 'meta_id', 'meta_value'], 'as_orphan_logs' => ['actionscheduler_logs', 'log_id', 'message'],
            'revisions' => ['posts', 'ID', 'post_content'], 'auto_drafts' => ['posts', 'ID', 'post_content'], 'trash_posts' => ['posts', 'ID', 'post_content'],
            'spam_comments' => ['comments', 'comment_ID', 'comment_content'], 'trash_comments' => ['comments', 'comment_ID', 'comment_content']][$cat] ?? null;
        if ($col === null || $ids === [] || !$this->undoOn()) {
            return $ids;
        }
        sort($ids);
        $len = [];
        foreach ($this->db->rows('SELECT ' . JobDb::ident($col[1]) . ' AS i, LENGTH(' . JobDb::ident($col[2]) . ') AS n FROM ' . JobDb::ident($this->site->t($col[0]))
            . ' WHERE ' . JobDb::ident($col[1]) . ' IN (' . implode(',', array_map('intval', $ids)) . ')') as $r) {
            $len[(int) $r['i']] = (int) $r['n'];
        }
        $out = [];
        $sum = 0;
        foreach ($ids as $id) {
            $sum += ($len[$id] ?? 0) + 200;
            if ($out !== [] && $sum > self::BATCH_BYTES) {
                break;
            }
            $out[] = $id;
        }
        return $out;
    }

    private function nextCategory(): void
    {
        $this->cur['ci'] = (int) $this->cur['ci'] + 1;
        $this->cur['lo'] = 0;
        $this->cur['after'] = 0;
        $this->cur['wmax'] = null;
        $this->cur['units'] = (int) $this->cur['units'] + 1;
        $this->save('cleanup');
    }

    /* ------------------------------------------------------------------------------------------------ deletion */

    /** @param int[] $ids @param array<string,mixed> $spec @return int objects deleted */
    private function deleteBatch(string $cat, array $ids, array $spec): int
    {
        $t = function (string $b): string {
            return $this->site->t($b);
        };
        $in = implode(',', array_map('intval', $ids));
        switch ($cat) {
            case 'orphan_postmeta':
            case 'orphan_commentmeta':
            case 'orphan_termmeta':
                $table = $t(substr($cat, 7));
                $this->captureRows($table, 'meta_id IN (' . $in . ')');
                $this->db->exec('DELETE FROM ' . JobDb::ident($table) . ' WHERE meta_id IN (' . $in . ')');
                return $this->db->affected();
            case 'as_orphan_logs':
                $table = $t('actionscheduler_logs');
                $this->captureRows($table, 'log_id IN (' . $in . ')');
                $this->db->exec('DELETE FROM ' . JobDb::ident($table) . ' WHERE log_id IN (' . $in . ')');
                return $this->db->affected();
            case 'as_completed':
            case 'as_failed':
                $logs = $t('actionscheduler_logs');
                $logCond = 'action_id IN (' . $in . ') AND log_id <= ' . (int) $spec['max_log_id'];
                $this->captureRows($t('actionscheduler_actions'), 'action_id IN (' . $in . ')');
                $this->captureRows($logs, $logCond);
                $this->db->exec('DELETE FROM ' . JobDb::ident($logs) . ' WHERE ' . $logCond);
                $this->db->exec('DELETE FROM ' . JobDb::ident($t('actionscheduler_actions')) . ' WHERE action_id IN (' . $in . ')');
                return $this->db->affected();
        }
        // WordPress objects: the API, followed by the capture hooks
        $this->hooks();
        $this->capturing = true;
        $n = 0;
        try {
            if ($cat === 'expired_transients') {
                $names = [];
                foreach ($this->db->rows('SELECT option_id, option_name FROM ' . JobDb::ident($t('options')) . ' WHERE option_id IN (' . $in . ') ORDER BY option_id') as $r) {
                    $names[] = (string) $r['option_name'];
                }
                foreach ($names as $timeout) {
                    $value = strncmp($timeout, '_site_transient_timeout_', 24) === 0 ? '_site_transient_' . substr($timeout, 24) : '_transient_' . substr($timeout, 19);
                    delete_option($value);
                    if (delete_option($timeout)) {
                        $n++;
                    }
                }
            } elseif ($cat === 'spam_comments' || $cat === 'trash_comments') {
                foreach ($ids as $id) {
                    if (wp_delete_comment($id, true)) {
                        $n++;
                    }
                }
            } else {
                foreach ($ids as $id) {
                    $r = $cat === 'revisions' ? wp_delete_post_revision($id) : wp_delete_post($id, true);
                    if ($r instanceof \WP_Post || (is_object($r) && !is_wp_error($r))) {
                        $n++;
                    }
                }
            }
        } finally {
            $this->capturing = false;
        }
        return $n;
    }

    /** autoload_off: the listed names that are still autoloaded (never a core option), 200 per batch. @param array<string,mixed> $spec */
    private function autoloadUnit(array $spec, int $left): bool
    {
        $names = array_values((array) $spec['names']);
        $pos = (int) $this->cur['after'];
        if ($pos >= count($names)) {
            $this->nextCategory();
            return true;
        }
        $slice = array_slice($names, $pos, min(self::API_BATCH, $left));
        $table = $this->site->t('options');
        $this->db->begin();
        try {
            $n = 0;
            $off = [];
            $rows = $this->db->rows('SELECT option_name, autoload FROM ' . JobDb::ident($table) . ' WHERE option_name IN ('
                . implode(',', array_map([$this->db, 'q'], $slice)) . ') AND ' . $this->site->autoloadIn());
            foreach ($rows as $r) {
                $name = (string) $r['option_name'];
                if (DbOwners::isCoreOption($name, $this->site->prefix())) {
                    continue;
                }
                $this->preImage($table, 'option_name', $name, ['autoload' => (string) $r['autoload']]);
                $off[$name] = false;
                $n++;
            }
            if ($off !== []) {
                if (function_exists('wp_set_option_autoload_values')) {
                    wp_set_option_autoload_values($off);
                } else {
                    $this->db->exec('UPDATE ' . JobDb::ident($table) . " SET autoload = 'no' WHERE option_name IN ("
                        . implode(',', array_map([$this->db, 'q'], array_keys($off))) . ')');
                }
            }
            $this->flushUndo();
            $done = (array) $this->cur['done'];
            $done['autoload_off'] = (int) ($done['autoload_off'] ?? 0) + $n;
            $this->cur['done'] = $done;
            $this->cur['autoload'] = (int) $this->cur['autoload'] + $n;
            $this->cur['after'] = $pos + count($slice);
            $this->cur['units'] = (int) $this->cur['units'] + 1;
            JobStore::saveCur($this->db, $this->opId, 'cleanup', $this->cur);
            $this->db->commit();
        } catch (\Throwable $e) {
            $this->db->rollback();
            throw $e;
        }
        wp_cache_delete('alloptions', 'options');
        foreach ($slice as $name) {
            wp_cache_delete($name, 'options');
        }
        return true;
    }

    /* ------------------------------------------------------------------------------------------------ capture */

    /** Register the capture actions once per request (they only act while a batch of this job runs). */
    private function hooks(): void
    {
        self::$active = $this;
        if (self::$hooked) {
            return;
        }
        self::$hooked = true;
        $first = -PHP_INT_MAX;
        add_action('before_delete_post', static function ($id) {
            if (self::$active !== null && self::$active->capturing) {
                self::$active->captureChildren('posts', 'ID', 'post_parent', (int) $id, "post_type <> 'revision'");
            }
        }, $first, 1);
        add_action('delete_post', static function ($id) {
            if (self::$active !== null && self::$active->capturing) {
                self::$active->captureRows(self::$active->site->t('posts'), 'ID = ' . (int) $id);
            }
        }, $first, 1);
        foreach (['post' => 'postmeta', 'comment' => 'commentmeta', 'term' => 'termmeta'] as $type => $bare) {
            add_action('delete_' . $type . '_meta', static function ($metaIds) use ($bare) {
                $ids = array_filter(array_map('intval', (array) $metaIds));
                if (self::$active !== null && self::$active->capturing && $ids !== []) {
                    self::$active->captureRows(self::$active->site->t($bare), 'meta_id IN (' . implode(',', $ids) . ')');
                }
            }, $first, 1);
        }
        add_action('delete_term_relationships', static function ($objectId, $ttIds, $taxonomy) {
            $tt = array_filter(array_map('intval', (array) $ttIds));
            if (self::$active === null || !self::$active->capturing || $tt === []) {
                return;
            }
            self::$active->captureRows(self::$active->site->t('term_relationships'), 'object_id = ' . (int) $objectId
                . ' AND term_taxonomy_id IN (' . implode(',', $tt) . ')');
            self::$active->recountTerms((string) $taxonomy, $tt);
        }, $first, 3);
        add_action('delete_comment', static function ($id, $comment = null) {
            if (self::$active === null || !self::$active->capturing) {
                return;
            }
            self::$active->captureChildren('comments', 'comment_ID', 'comment_parent', (int) $id, '1 = 1');
            self::$active->captureRows(self::$active->site->t('comments'), 'comment_ID = ' . (int) $id);
            if (is_object($comment) && isset($comment->comment_post_ID)) {
                self::$active->recountPost((int) $comment->comment_post_ID);
            }
        }, $first, 2);
        add_action('delete_option', static function ($name) {
            if (self::$active !== null && self::$active->capturing) {
                self::$active->captureRows(self::$active->site->t('options'), 'option_name = ' . self::$active->db->q((string) $name));
            }
        }, $first, 1);
        add_action('update_option', static function ($name) {
            if (self::$active === null || !self::$active->capturing) {
                return;
            }
            $r = self::$active->db->row('SELECT option_value, autoload FROM ' . JobDb::ident(self::$active->site->t('options')) . ' WHERE option_name = '
                . self::$active->db->q((string) $name));
            if ($r !== null) {
                self::$active->preImage(self::$active->site->t('options'), 'option_name', (string) $name,
                    ['autoload' => (string) $r['autoload'], 'option_value' => $r['option_value']]);
            }
        }, $first, 1);
    }

    /** Pre-images of the rows whose parent column points at $id (WordPress re-parents them). */
    private function captureChildren(string $bare, string $pk, string $col, int $id, string $extra): void
    {
        $table = $this->site->t($bare);
        foreach ($this->db->rows('SELECT ' . JobDb::ident($pk) . ' AS k, ' . JobDb::ident($col) . ' AS v FROM ' . JobDb::ident($table) . ' WHERE '
            . JobDb::ident($col) . ' = ' . $id . ' AND ' . $extra) as $r) {
            $this->preImage($table, $pk, (string) $r['k'], [$col => (string) $r['v']]);
        }
    }

    /** Capture the rows of $table matching $where (before they are deleted). */
    public function captureRows(string $table, string $where): void
    {
        if (!$this->undoOn()) {
            $this->countRows($table, $where);
            return;
        }
        $pk = $this->pk($table);
        $gen = $this->generated($table);
        foreach ($this->db->rows('SELECT * FROM ' . JobDb::ident($table) . ' WHERE ' . $where) as $r) {
            $key = '';
            foreach ($pk as $c) {
                $key .= (string) $r[$c] . "\0";
            }
            if ($pk === []) {
                $key = hash('sha256', serialize($r));
            }
            $this->buf[$table][$key] = $gen === [] ? $r : array_diff_key($r, $gen);
        }
    }

    /** Without an undo file only the row counts per table are kept (result "rows"). */
    private function countRows(string $table, string $where): void
    {
        $n = (int) $this->db->value('SELECT COUNT(*) FROM ' . JobDb::ident($table) . ' WHERE ' . $where);
        $rows = (array) $this->cur['rows'];
        $rows[$table] = (int) ($rows[$table] ?? 0) + $n;
        $this->cur['rows'] = $rows;
    }

    /** @param array<string,string|null> $cols column => value before */
    private function preImage(string $table, string $keyCol, string $key, array $cols): void
    {
        if (!$this->undoOn()) {
            return;
        }
        $c = [];
        foreach ($cols as $k => $v) {
            $c[$k] = $v === null ? null : base64_encode((string) $v);
        }
        ksort($c);
        $line = (string) json_encode(['t' => $table, 'k' => [$keyCol, base64_encode($key)], 'c' => $c], JSON_UNESCAPED_SLASHES);
        // the first pre-image of a row in a batch wins (it is the value before the batch)
        $id = $table . "\0" . $key . "\0" . implode(',', array_keys($c));
        if (!isset($this->pre[$id])) {
            $this->pre[$id] = $line;
        }
    }

    /** @param int[] $tt */
    private function recountTerms(string $taxonomy, array $tt): void
    {
        $rc = (array) $this->cur['recount'];
        $map = (array) $rc['tt'];
        $list = array_values(array_unique(array_merge((array) ($map[$taxonomy] ?? []), $tt)));
        if (count($list) <= DbUndo::MAX_RECOUNT) {
            $map[$taxonomy] = $list;
        }
        $rc['tt'] = $map;
        $this->cur['recount'] = $rc;
    }

    private function recountPost(int $postId): void
    {
        $rc = (array) $this->cur['recount'];
        $posts = (array) $rc['posts'];
        if (!in_array($postId, $posts, true) && count($posts) < DbUndo::MAX_RECOUNT) {
            $posts[] = $postId;
        }
        $rc['posts'] = $posts;
        $this->cur['recount'] = $rc;
    }

    /** @return string[] */
    private function pk(string $table): array
    {
        if (!isset(self::$pkCache[$table])) {
            $cols = [];
            foreach ($this->db->rows('SELECT COLUMN_NAME AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '
                . $this->db->q($table) . " AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX") as $r) {
                $cols[] = (string) $r['c'];
            }
            self::$pkCache[$table] = $cols;
        }
        return self::$pkCache[$table];
    }

    /** @return array<string,bool> */
    private function binary(string $table): array
    {
        if (!isset(self::$binaryCache[$table])) {
            $types = ['binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'bit', 'geometry', 'point', 'linestring', 'polygon',
                'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection', 'geomcollection'];
            $b = [];
            $g = [];
            foreach ($this->db->rows('SELECT COLUMN_NAME AS c, DATA_TYPE AS t, EXTRA AS e FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()'
                . ' AND TABLE_NAME = ' . $this->db->q($table)) as $r) {
                $b[(string) $r['c']] = in_array(strtolower((string) $r['t']), $types, true);
                // VIRTUAL/STORED GENERATED columns are computed by the server and cannot be inserted (MySQL 3105); a column
                // with an expression default (EXTRA "DEFAULT_GENERATED") holds real data and is kept (same rule as backups)
                if (SqlDump::isGeneratedColumn((string) $r['e'])) {
                    $g[(string) $r['c']] = true;
                }
            }
            self::$binaryCache[$table] = $b;
            self::$generatedCache[$table] = $g;
        }
        return self::$binaryCache[$table];
    }

    /** Generated (computed) columns of $table: left out of the undo file. @return array<string,bool> */
    private function generated(string $table): array
    {
        $this->binary($table);
        return self::$generatedCache[$table];
    }

    /** Append the captured rows of the batch to the undo files (fsync) and count them; inside the batch's transaction. */
    private function flushUndo(): void
    {
        if (!$this->undoOn()) {
            $this->buf = [];
            $this->pre = [];
            return;
        }
        $dir = $this->undoDir();
        $files = (array) $this->cur['files'];
        $frows = (array) $this->cur['frows'];
        $rows = (array) $this->cur['rows'];
        ksort($this->buf);
        foreach ($this->buf as $table => $list) {
            if ($list === []) {
                continue;
            }
            $f = 'd-' . $table . '.sql';
            $sql = DbUndo::sql($table, array_values($list), $this->binary($table));
            $files[$f] = DbUndo::append($dir . '/' . $f, $sql, (int) ($files[$f] ?? 0));
            $frows[$f] = (int) ($frows[$f] ?? 0) + count($list);
            $rows[$table] = (int) ($rows[$table] ?? 0) + count($list);
        }
        if ($this->pre !== []) {
            $f = 'u.jsonl';
            $files[$f] = DbUndo::append($dir . '/' . $f, implode("\n", $this->pre) . "\n", (int) ($files[$f] ?? 0));
            $frows[$f] = (int) ($frows[$f] ?? 0) + count($this->pre);
        }
        $this->cur['files'] = $files === [] ? (object) [] : $files;
        $this->cur['frows'] = $frows === [] ? (object) [] : $frows;
        $this->cur['rows'] = $rows === [] ? (object) [] : $rows;
        $this->buf = [];
        $this->pre = [];
    }

    /* ------------------------------------------------------------------------------------------------ end */

    private function finish(bool $cancelled): void
    {
        $this->cur['cancelled'] = $cancelled;
        $this->save('done');
        $this->done();
    }

    /** Write the undo index of a cleanup that ended (also failed ones). @param array<string,mixed> $job */
    public static function closeUndo(PrivateArea $pa, array $job): ?array
    {
        $p = (array) $job['params'];
        if (($p['undo'] ?? false) !== true) {
            return null;
        }
        $dir = DbUndo::dir($pa, (string) $job['op_id']);
        if (!is_dir($dir)) {
            return null;
        }
        $cur = (array) $job['cur'];
        if (array_sum(array_map('intval', (array) ($cur['files'] ?? []))) === 0) {
            Fs::rmTree($dir);
            return null;
        }
        DbUndo::cutBack($dir, array_map('intval', (array) $cur['files']));
        return DbUndo::writeIndex($dir, (string) $job['op_id'], (string) $p['audit_id'], (int) $job['started_at'], $cur);
    }

    public function progress(): array
    {
        $order = (array) $this->params['order'];
        $ci = min((int) $this->cur['ci'], max(0, count($order) - 1));
        $cat = (string) ($order[$ci] ?? '');
        $done = 0;
        $total = 0;
        foreach ($order as $c) {
            $total += (int) $this->params['categories'][$c]['count'];
            $done += (int) (((array) $this->cur['done'])[$c] ?? 0);
        }
        return ['phase' => 'cleanup', 'category' => $cat, 'done' => $done, 'total' => $total];
    }

    protected function result(): array
    {
        $deleted = [];
        $skipped = [];
        foreach ((array) $this->params['order'] as $c) {
            $d = (int) (((array) $this->cur['done'])[$c] ?? 0);
            $deleted[$c] = $d;
            $skipped[$c] = max(0, (int) $this->params['categories'][$c]['count'] - $d);
        }
        $rows = (array) $this->cur['rows'];
        ksort($rows);
        $undo = null;
        $job = $this->job;
        $job['cur'] = $this->cur;
        $idx = self::closeUndo($this->pa, $job);
        if ($idx !== null) {
            $bytes = 0;
            foreach ((array) $idx['files'] as $m) {
                $bytes += (int) $m['bytes'];
            }
            $undo = ['id' => $this->opId, 'bytes' => $bytes, 'tables' => $idx['tables'],
                'index_sha256' => (string) hash_file('sha256', DbUndo::dir($this->pa, $this->opId) . '/index.json'), 'until' => (string) $idx['until']];
        }
        $hints = [];
        foreach ($rows as $table => $n) {
            $b = ((array) $this->cur['before'])[$table] ?? null;
            if (!is_array($b) || (int) $b[0] <= 0) {
                continue;
            }
            $pct = (int) min(100, intdiv(100 * (int) $n, max(1, (int) $b[0])));
            if ($pct >= self::HINT_PCT) {
                $hints[] = ['table' => (string) $table, 'rows_before' => (int) $b[0], 'rows_deleted' => (int) $n, 'pct' => $pct,
                    'free_est' => (int) $n * (int) $b[1] + (int) $b[2]];
            }
        }
        usort($hints, static function (array $a, array $b): int {
            return [$b['free_est'], $a['table']] <=> [$a['free_est'], $b['table']];
        });
        return [
            'job' => self::KIND, 'audit_id' => (string) $this->params['audit_id'],
            'deleted' => $deleted === [] ? (object) [] : $deleted, 'skipped' => $skipped === [] ? (object) [] : $skipped,
            'rows' => $rows === [] ? (object) [] : $rows, 'undo' => $undo, 'optimize_hint' => $hints, 'cancelled' => !empty($this->cur['cancelled']),
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', (int) $this->job['started_at']), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'ticks' => (int) $this->job['ticks'] + 1,
        ];
    }

    /** job.tick answer. @param array<string,mixed> $job @return array<string,mixed> */
    public static function jobStatus(array $job, ?array $progress, ?array $tick): array
    {
        $out = ['job' => self::KIND, 'job_op_id' => (string) $job['op_id'], 'audit_id' => (string) $job['prefix'], 'state' => (string) $job['state'],
            'ticks' => (int) $job['ticks'], 'progress' => $progress ?? ['phase' => $job['state'] === 'running' ? 'cleanup' : 'done', 'category' => '', 'done' => 0, 'total' => 0]];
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
