<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Bodies;

/**
 * Rules of the cleanup categories (SLICE-5-INTERFACES §3.2), evaluated in windows of at most WINDOW primary-key values
 * so no query reads more than 50 000 ids (a 5-million-row postmeta never runs one long LEFT JOIN). The same SQL serves
 * the audit (count, bytes, max_id per window) and the cleanup (ids still matching, re-evaluated at delete time).
 *
 *  expired_transients  options: _transient_timeout_% / _site_transient_timeout_% with a value < now (count = transients)
 *  auto_drafts         posts: post_status auto-draft, post_date older than 7 days (core wp_delete_auto_drafts)
 *  revisions           posts: post_type revision beyond the newest `keep` per parent and older than 30 days (window on the parent)
 *  spam_comments       comments: spam, older than 7 days
 *  trash_posts         posts: trash, not attachment / shop_order* / shop_subscription
 *  trash_comments      comments: trash
 *  orphan_*meta        meta rows whose parent row is missing (parent id 0 never: listed apart)
 *  as_completed        Action Scheduler: complete / canceled, last attempt and schedule older than 31 days (+ their logs)
 *  as_failed           Action Scheduler: failed, older than 93 days (+ logs)
 *  as_orphan_logs      Action Scheduler logs whose action is gone
 * bytes = payload estimate (text/blob lengths of the rows), not the on-disk size.
 */
final class DbRules
{
    public const WINDOW = 50000;
    public const AS_DAYS = 31;
    public const AS_FAILED_DAYS = 93;

    private JobDb $db;
    private DbSite $site;

    public function __construct(JobDb $db, DbSite $site)
    {
        $this->db = $db;
        $this->site = $site;
    }

    /**
     * Table (full name) and primary key the windows of a category run over (revisions: posts by post_parent).
     * @return array{0:string,1:string}
     */
    public function windowOf(string $cat): array
    {
        $t = [$this->site, 't'];
        switch ($cat) {
            case 'expired_transients':
                return [$t('options'), 'option_id'];
            case 'auto_drafts':
            case 'trash_posts':
                return [$t('posts'), 'ID'];
            case 'revisions':
                return [$t('posts'), 'post_parent'];
            case 'spam_comments':
            case 'trash_comments':
                return [$t('comments'), 'comment_ID'];
            case 'orphan_postmeta':
                return [$t('postmeta'), 'meta_id'];
            case 'orphan_commentmeta':
                return [$t('commentmeta'), 'meta_id'];
            case 'orphan_termmeta':
                return [$t('termmeta'), 'meta_id'];
            case 'as_completed':
            case 'as_failed':
                return [$t('actionscheduler_actions'), 'action_id'];
            case 'as_orphan_logs':
                return [$t('actionscheduler_logs'), 'log_id'];
        }
        throw new \InvalidArgumentException('no window for ' . $cat);
    }

    /** Is the category evaluable on this site (AS categories need its tables)? */
    public function available(string $cat): bool
    {
        if (strncmp($cat, 'as_', 3) === 0) {
            return $this->site->hasActionScheduler();
        }
        return in_array($cat, Bodies::cleanupCategories(), true);
    }

    /** Highest window key of a category (0 = empty). */
    public function windowMax(string $cat): int
    {
        [$table, $pk] = $this->windowOf($cat);
        if ($cat === 'revisions') {
            return (int) $this->db->value('SELECT COALESCE(MAX(post_parent), 0) FROM ' . JobDb::ident($table) . " WHERE post_type = 'revision'");
        }
        return $this->site->maxId($table, $pk);
    }

    /**
     * FROM clause, primary key expression, condition and bytes expression of a (non-revision) category.
     * @return array{from:string,pk:string,cond:string,bytes:string}
     */
    public function sql(string $cat): array
    {
        $t = function (string $bare): string {
            return JobDb::ident($this->site->t($bare));
        };
        $postBytes = 'LENGTH(p.post_content) + LENGTH(p.post_title) + LENGTH(p.post_excerpt) + LENGTH(p.post_name) + 200';
        $commentBytes = 'LENGTH(c.comment_content) + LENGTH(c.comment_author) + LENGTH(c.comment_author_email) + LENGTH(c.comment_author_url) + 150';
        switch ($cat) {
            case 'expired_transients':
                $name = "CASE WHEN t.option_name LIKE '\\_site\\_transient\\_timeout\\_%' THEN CONCAT('_site_transient_', SUBSTRING(t.option_name, 25))"
                    . " ELSE CONCAT('_transient_', SUBSTRING(t.option_name, 20)) END";
                return ['from' => $t('options') . ' t LEFT JOIN ' . $t('options') . ' v ON v.option_name = ' . $name, 'pk' => 't.option_id',
                    'cond' => "(t.option_name LIKE '\\_transient\\_timeout\\_%' OR t.option_name LIKE '\\_site\\_transient\\_timeout\\_%')"
                        . ' AND CAST(t.option_value AS UNSIGNED) < UNIX_TIMESTAMP()',
                    'bytes' => 'LENGTH(t.option_name) + LENGTH(t.option_value) + COALESCE(LENGTH(v.option_name) + LENGTH(v.option_value), 0)'];
            case 'auto_drafts':
                return ['from' => $t('posts') . ' p', 'pk' => 'p.ID', 'cond' => "p.post_status = 'auto-draft' AND p.post_date < DATE_SUB(NOW(), INTERVAL 7 DAY)",
                    'bytes' => $postBytes];
            case 'trash_posts':
                return ['from' => $t('posts') . ' p', 'pk' => 'p.ID',
                    'cond' => "p.post_status = 'trash' AND p.post_type NOT IN ('attachment', 'shop_subscription') AND p.post_type NOT LIKE 'shop\\_order%'",
                    'bytes' => $postBytes];
            case 'spam_comments':
                return ['from' => $t('comments') . ' c', 'pk' => 'c.comment_ID',
                    'cond' => "c.comment_approved = 'spam' AND c.comment_date_gmt < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 7 DAY)", 'bytes' => $commentBytes];
            case 'trash_comments':
                return ['from' => $t('comments') . ' c', 'pk' => 'c.comment_ID', 'cond' => "c.comment_approved = 'trash'", 'bytes' => $commentBytes];
            case 'orphan_postmeta':
                return ['from' => $t('postmeta') . ' m LEFT JOIN ' . $t('posts') . ' p ON p.ID = m.post_id', 'pk' => 'm.meta_id',
                    'cond' => 'm.post_id <> 0 AND p.ID IS NULL', 'bytes' => 'LENGTH(m.meta_key) + LENGTH(m.meta_value) + 20'];
            case 'orphan_commentmeta':
                return ['from' => $t('commentmeta') . ' m LEFT JOIN ' . $t('comments') . ' c ON c.comment_ID = m.comment_id', 'pk' => 'm.meta_id',
                    'cond' => 'm.comment_id <> 0 AND c.comment_ID IS NULL', 'bytes' => 'LENGTH(m.meta_key) + LENGTH(m.meta_value) + 20'];
            case 'orphan_termmeta':
                return ['from' => $t('termmeta') . ' m LEFT JOIN ' . $t('terms') . ' x ON x.term_id = m.term_id', 'pk' => 'm.meta_id',
                    'cond' => 'm.term_id <> 0 AND x.term_id IS NULL', 'bytes' => 'LENGTH(m.meta_key) + LENGTH(m.meta_value) + 20'];
            case 'as_completed':
            case 'as_failed':
                $days = $cat === 'as_completed' ? self::AS_DAYS : self::AS_FAILED_DAYS;
                $status = $cat === 'as_completed' ? "a.status IN ('complete', 'canceled')" : "a.status = 'failed'";
                return ['from' => $t('actionscheduler_actions') . ' a', 'pk' => 'a.action_id',
                    'cond' => $status . ' AND a.last_attempt_gmt < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ' . $days . ' DAY)'
                        . ' AND a.scheduled_date_gmt < DATE_SUB(UTC_TIMESTAMP(), INTERVAL ' . $days . ' DAY)',
                    'bytes' => 'LENGTH(a.hook) + COALESCE(LENGTH(a.args), 0) + COALESCE(LENGTH(a.extended_args), 0) + COALESCE(LENGTH(a.schedule), 0) + 100'];
            case 'as_orphan_logs':
                return ['from' => $t('actionscheduler_logs') . ' l LEFT JOIN ' . $t('actionscheduler_actions') . ' a ON a.action_id = l.action_id',
                    'pk' => 'l.log_id', 'cond' => 'a.action_id IS NULL', 'bytes' => 'LENGTH(l.message) + 40'];
        }
        throw new \InvalidArgumentException('no SQL for ' . $cat);
    }

    /**
     * Audit of one window (lo, hi]: count, bytes, max_id and the category's extras for that window.
     * @param array<string,mixed> $opt keep (revisions)
     * @return array<string,mixed>
     */
    public function countWindow(string $cat, int $lo, int $hi, array $opt = []): array
    {
        if ($cat === 'revisions') {
            $out = ['count' => 0, 'bytes' => 0, 'max_id' => 0, 'posts' => 0];
            $parents = [];
            foreach ($this->revisionCandidates($lo, $hi, (int) $opt['keep'], PHP_INT_MAX, 0) as $r) {
                $out['count']++;
                $out['bytes'] += $r['bytes'];
                $out['max_id'] = max($out['max_id'], $r['id']);
                $parents[$r['parent']] = true;
            }
            $out['posts'] = count($parents);
            return $out;
        }
        $s = $this->sql($cat);
        $w = $s['pk'] . ' > ' . $lo . ' AND ' . $s['pk'] . ' <= ' . $hi . ' AND ' . $s['cond'];
        $r = $this->db->row('SELECT COUNT(*) AS n, COALESCE(SUM(' . $s['bytes'] . '), 0) AS b, COALESCE(MAX(' . $s['pk'] . '), 0) AS m'
            . ($cat === 'expired_transients' ? ', COALESCE(SUM(v.option_id IS NOT NULL), 0) AS v' : '') . ' FROM ' . $s['from'] . ' WHERE ' . $w);
        $out = ['count' => (int) $r['n'], 'bytes' => (int) $r['b'], 'max_id' => (int) $r['m']];
        if ($cat === 'expired_transients') {
            $out['rows'] = (int) $r['n'] + (int) $r['v'];
        } elseif ($cat === 'trash_posts') {
            $out['by_type'] = [];
            foreach ($this->db->rows('SELECT p.post_type AS t, COUNT(*) AS n FROM ' . $s['from'] . ' WHERE ' . $w . ' GROUP BY p.post_type') as $x) {
                $out['by_type'][DbSite::ascii((string) $x['t'], 40)] = (int) $x['n'];
            }
        } elseif ($cat === 'as_completed' || $cat === 'as_failed') {
            $l = $this->db->row('SELECT COUNT(*) AS n, COALESCE(MAX(l.log_id), 0) AS m, COALESCE(SUM(LENGTH(l.message) + 40), 0) AS b FROM ' . $s['from']
                . ' JOIN ' . JobDb::ident($this->site->t('actionscheduler_logs')) . ' l ON l.action_id = a.action_id WHERE ' . $w);
            $out['logs'] = (int) $l['n'];
            $out['max_log_id'] = (int) $l['m'];
            $out['bytes'] += (int) $l['b'];
        }
        return $out;
    }

    /**
     * Ids that match the rule now in the window (after, hi], ≤ $maxId, ascending, at most $limit.
     * @param array<string,mixed> $opt keep (revisions)
     * @return int[]
     */
    public function idsWindow(string $cat, int $after, int $hi, int $maxId, int $limit, array $opt = [], int $lo = 0): array
    {
        if ($cat === 'revisions') {
            $ids = [];
            foreach ($this->revisionCandidates($lo, $hi, (int) $opt['keep'], $maxId, $after) as $r) {
                $ids[] = $r['id'];
            }
            sort($ids);
            return array_slice($ids, 0, $limit);
        }
        $s = $this->sql($cat);
        $top = min($hi, $maxId);
        if ($top <= $after) {
            return [];
        }
        $ids = [];
        foreach ($this->db->rows('SELECT ' . $s['pk'] . ' AS id FROM ' . $s['from'] . ' WHERE ' . $s['pk'] . ' > ' . $after . ' AND ' . $s['pk'] . ' <= ' . $top
            . ' AND ' . $s['cond'] . ' ORDER BY ' . $s['pk'] . ' LIMIT ' . $limit) as $r) {
            $ids[] = (int) $r['id'];
        }
        return $ids;
    }

    /**
     * Revisions of parents in (lo, hi] beyond the newest $keep of their parent and older than 30 days, with ID ≤ $maxId and
     * ID > $afterId. Newest = post_date DESC, ID DESC (WordPress's own order of revisions).
     * @return array<int,array{id:int,parent:int,bytes:int}>
     */
    private function revisionCandidates(int $lo, int $hi, int $keep, int $maxId, int $afterId): array
    {
        $local = (string) $this->db->value('SELECT DATE_SUB(NOW(), INTERVAL 30 DAY)');
        $out = [];
        $parent = -1;
        $rank = 0;
        $r = $this->db->stream('SELECT ID, post_parent, post_date, LENGTH(post_content) + LENGTH(post_title) + LENGTH(post_excerpt) + LENGTH(post_name) + 200 AS b FROM '
            . JobDb::ident($this->site->t('posts')) . " WHERE post_type = 'revision' AND post_parent > " . $lo . ' AND post_parent <= ' . $hi
            . ' ORDER BY post_parent, post_date DESC, ID DESC');
        try {
            while (($row = $r->fetch_assoc()) !== null) {
                $p = (int) $row['post_parent'];
                if ($p !== $parent) {
                    $parent = $p;
                    $rank = 0;
                }
                $rank++;
                $id = (int) $row['ID'];
                if ($rank > $keep && (string) $row['post_date'] < $local && $id <= $maxId && $id > $afterId) {
                    $out[] = ['id' => $id, 'parent' => $p, 'bytes' => (int) $row['b']];
                }
            }
        } finally {
            $r->free();
        }
        return $out;
    }
}
