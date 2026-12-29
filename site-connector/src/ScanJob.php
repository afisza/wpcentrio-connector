<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Security scan job (SLICE-4 §4.1–4.2, SLICE-4-INTERFACES §2.2), started by `diagnose` with a scan body, driven by
 * job.tick and WP-Cron like backups (JobStore kind "scan"; jobs.prefix holds the scan_id).
 *
 * Phases: inventory (walk below ABSPATH into job_files rows; symbolic links listed, never followed; the connector's own
 * plugin directory and private area skipped; .git directories reported, not entered) → files (stat, quick-scan cache,
 * hash, ScanEngine rules) → db (ScanDb) → finalize. Every unit commits its page lines, its job_files marks, its cache
 * rows and the cursor in one transaction, so kill -9 never duplicates or loses a page line.
 *
 * Pages: manifest entries and findings are appended to the open page row ({key}_scan_pages); a page closes at 1000
 * manifest entries, 200 findings or ~120 KiB, and at the end of every tick. job.tick sends closed pages (seq > ack,
 * ≤ 4 pages, ≤ 512 KiB) until the App acknowledges them (ack deletes them). Cancel and the 7200 s limit end the job
 * `done` with coverage cancelled / partial after the page in work is closed.
 *
 * Quick scan: {key}_scan_files keeps per path size, mtime, ctime, SHA-256 and the file's findings for one rule set
 * (rules digest + max_file_bytes + scopes); a file is read again only when size, mtime or ctime changed. A partial
 * or cancelled scan therefore costs the next quick scan only the files it did not reach.
 */
final class ScanJob extends Job
{
    public const MAX_SECONDS = 7200;
    public const PAGE_BYTES = 122880;
    public const PAGE_MANIFEST = 1000;
    public const PAGE_FINDINGS = 200;
    public const ANSWER_PAGES = 4;
    public const ANSWER_BYTES = 524288;
    public const UNIT_SECONDS = 1.0;
    public const UNIT_BYTES = 16777216;
    public const CACHE_DAYS = 30;

    private ScanRuleSet $set;
    private ScanEngine $eng;
    private bool $integrity;
    private bool $malware;
    private bool $dbScan;
    private bool $quick;
    private string $cfg;
    /** @var string[] relative paths that are skipped (private area, own plugin directory) */
    private array $skip = [];

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
        $scan = (array) $this->params['scan'];
        $this->cpuPct = (int) $scan['cpu_limit_pct'];
        $scopes = (array) $this->params['scopes'];
        $this->integrity = in_array('integrity', $scopes, true);
        $this->malware = in_array('malware_scan', $scopes, true);
        $this->dbScan = in_array('db_scan', $scopes, true);
        $this->quick = $scan['mode'] === 'quick';
        $this->set = new ScanRuleSet((array) $this->params['rules']);
        $this->eng = new ScanEngine($this->set, (int) $scan['max_file_bytes'], (array) $this->params['layout']);
        $this->eng->malware = $this->malware;
        $this->eng->dropinShippers = (array) ($this->params['dropins'] ?? []);
        $real = realpath($this->root);
        $this->eng->root = rtrim(str_replace('\\', '/', $real !== false ? $real : $this->root), '/');
        $this->eng->own = [$this->eng->layout()['mu'] . '/' . Config::guardFileName() => Config::guardKnown()];
        $this->cfg = self::cfgHash($this->set->digest, (int) $scan['max_file_bytes'], $scopes);
        $this->skip = array_values(array_filter((array) ($this->params['skip'] ?? []), 'is_string'));
    }

    /** @param string[] $scopes */
    private static function cfgHash(string $digest, int $max, array $scopes): string
    {
        return hash('sha256', ScanEngine::VERSION . '|' . $digest . '|' . $max . '|' . (in_array('malware_scan', $scopes, true) ? 'm' : '') . (in_array('integrity', $scopes, true) ? 'i' : ''));
    }

    /**
     * New scan job (called by the diagnose executor inside the command; the caller made sure no job runs).
     * @param array{scopes:string[],scan:array<string,mixed>} $params
     * @param array<string,mixed> $inventory diagnose inventory taken now
     * @param array<string,string> $cmd m_hash, body_hash (for the job's own receipt)
     * @return array<string,mixed> job row
     */
    public static function create(JobDb $db, PrivateArea $pa, string $opId, array $params, array $inventory, int $now, array $cmd): array
    {
        $scan = $params['scan'];
        $root = rtrim(str_replace('\\', '/', (string) realpath(ABSPATH)), '/');
        $rel = static function (string $abs) use ($root): string {
            $r = realpath($abs);
            if ($r === false) {
                return '';
            }
            $r = rtrim(str_replace('\\', '/', $r), '/');
            return strncmp($r . '/', $root . '/', strlen($root) + 1) === 0 ? ltrim(substr($r, strlen($root)), '/') : '';
        };
        $uploads = function_exists('wp_upload_dir') ? (string) (wp_upload_dir(null, false)['basedir'] ?? '') : '';
        $layout = [
            'content' => $rel(WP_CONTENT_DIR), 'plugins' => $rel(WP_PLUGIN_DIR), 'themes' => $rel(function_exists('get_theme_root') ? get_theme_root() : WP_CONTENT_DIR . '/themes'),
            'mu' => $rel(defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins'), 'uploads' => $rel($uploads !== '' ? $uploads : WP_CONTENT_DIR . '/uploads'),
            'languages' => $rel(defined('WP_LANG_DIR') ? WP_LANG_DIR : WP_CONTENT_DIR . '/languages'),
        ];
        foreach (['content' => 'wp-content', 'plugins' => 'wp-content/plugins', 'themes' => 'wp-content/themes', 'mu' => 'wp-content/mu-plugins',
            'uploads' => 'wp-content/uploads', 'languages' => 'wp-content/languages'] as $k => $def) {
            if ($layout[$k] === '') {
                $layout[$k] = $def; // missing directory (no mu-plugins yet) or outside the root
            }
        }
        $skip = [];
        foreach ([$pa->dir(), dirname(Config::pluginFile())] as $d) {
            $r = $rel($d);
            if ($r !== '') {
                $skip[] = $r;
            }
        }
        $dropins = [];
        foreach (ScanEngine::DROPINS as $name) {
            if (!is_file(WP_CONTENT_DIR . '/' . $name)) {
                continue;
            }
            $ship = [];
            foreach (array_merge(glob(WP_PLUGIN_DIR . '/*/' . $name) ?: [], glob(WP_PLUGIN_DIR . '/*/*/' . $name) ?: [], glob(WP_PLUGIN_DIR . '/*/*/*/' . $name) ?: []) as $g) {
                $p = substr($g, strlen(WP_PLUGIN_DIR) + 1);
                $ship[] = ScanEngine::ascii((string) strtok($p, '/'), 100);
            }
            $dropins[$name] = array_values(array_unique($ship));
        }
        $scopes = $params['scopes'];
        $files = in_array('integrity', $scopes, true) || in_array('malware_scan', $scopes, true);
        $job = [
            'op_id' => $opId, 'kind' => 'scan', 'phase' => $files ? 'inventory' : 'db', 'prefix' => (string) $scan['scan_id'], 'set_no' => 0,
            'prev_set_no' => null, 'started_at' => $now,
            'params' => ['scan' => ['scan_id' => $scan['scan_id'], 'mode' => $scan['mode'], 'cpu_limit_pct' => $scan['cpu_limit_pct'],
                'max_file_bytes' => $scan['max_file_bytes'], 'rules_digest' => $scan['rules_digest']], 'rules' => $scan['rules'], 'scopes' => $scopes,
                'layout' => $layout, 'skip' => $skip, 'dropins' => $dropins, 'inventory' => $inventory,
                'content_outside' => $rel(WP_CONTENT_DIR) === ''],
            'cur' => ['cmd' => $cmd, 'counts' => self::zeroCounts(), 'page' => ['seq' => 1, 'nm' => 0, 'nf' => 0, 'bytes' => 0], 'pages_closed' => 0,
                'findings' => 0, 'files_total' => 0, 'dirs' => 1, 'dirs_done' => 0, 'prepend' => [], 'strong_dropins' => [], 'db' => ['step' => 0, 'last' => 0],
                'db_result' => null, 'cancel' => false],
        ];
        $db->tx(static function () use ($db, $job, $files, $opId): void {
            JobStore::insert($db, $job);
            if ($files) {
                $db->exec('INSERT INTO ' . $db->t('job_files') . " (op_id, path_hash, path, kind) VALUES (" . $db->q($opId) . ',' . $db->q(sha1('')) . ",'','d')");
            }
        });
        $job['state'] = 'running';
        return $job;
    }

    /** @return array<string,int> */
    public static function zeroCounts(): array
    {
        return ['bytes_read' => 0, 'cached' => 0, 'files' => 0, 'hashed' => 0, 'pcre_errors' => 0, 'skipped_large' => 0, 'symlinks' => 0, 'unreadable' => 0];
    }

    /** The scan job of a scan_id (running or finished, rows kept 7 days). @return array<string,mixed>|null */
    public static function byScanId(JobDb $db, string $scanId): ?array
    {
        $op = $db->value('SELECT op_id FROM ' . $db->t('jobs') . " WHERE kind = 'scan' AND prefix = " . $db->q($scanId) . ' ORDER BY started_at DESC LIMIT 1');
        return $op === null ? null : JobStore::get($db, (string) $op);
    }

    protected function resume(): void
    {
        // nothing to cut: every unit commits its page lines and cursor in one transaction
    }

    /** Run units, then close the page in work so the App gets everything of this tick. @return array<string,int> */
    public function run(float $budget): array
    {
        $info = parent::run($budget);
        if ($this->job['state'] === 'running' && ((int) $this->cur['page']['nm'] + (int) $this->cur['page']['nf']) > 0) {
            $this->db->tx(function (): void {
                $this->closePage();
                $this->save((string) $this->job['phase']);
            });
        }
        return $info;
    }

    protected function unit(): bool
    {
        if (!empty($this->cur['cancel'])) {
            return $this->finalize('cancelled');
        }
        if (time() - (int) $this->job['started_at'] > self::MAX_SECONDS) {
            return $this->finalize('partial');
        }
        switch ($this->job['phase']) {
            case 'inventory':
                return $this->walk();
            case 'files':
                return $this->files();
            case 'db':
                return $this->dbUnit();
            default:
                return $this->finalize('complete');
        }
    }

    public function progress(): array
    {
        $c = $this->cur;
        switch ($this->job['phase']) {
            case 'inventory':
                return ['phase' => 'inventory', 'done' => (int) $c['dirs_done'], 'total' => (int) $c['dirs']];
            case 'files':
                return ['phase' => 'files', 'done' => (int) $c['counts']['files'], 'total' => (int) $c['files_total']];
            case 'db':
                return ['phase' => 'db', 'done' => (int) $c['db']['step'], 'total' => count(ScanDb::STEPS)];
            default:
                return ['phase' => 'finalize', 'done' => 0, 'total' => 1];
        }
    }

    private function nextAfterFiles(): string
    {
        return $this->dbScan ? 'db' : 'finalize';
    }

    private function skipped(string $rel): bool
    {
        foreach ($this->skip as $s) {
            if ($rel === $s || strncmp($rel, $s . '/', strlen($s) + 1) === 0) {
                return true;
            }
        }
        return false;
    }

    /* ================================================================ inventory */

    private function walk(): bool
    {
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        $dirs = $this->db->rows("SELECT id, path FROM {$f} WHERE op_id = {$op} AND kind = 'd' AND walked = 0 ORDER BY id LIMIT 50");
        if ($dirs === []) {
            $n = (int) $this->db->value("SELECT COUNT(*) FROM {$f} WHERE op_id = {$op} AND kind IN ('f','l','x')");
            $this->db->tx(function () use ($n): void {
                $this->cur['files_total'] = $n;
                $this->save('files');
            });
            return true;
        }
        $t0 = microtime(true);
        $rows = [];
        $findings = [];
        $ids = [];
        $plugins = (string) $this->params['layout']['plugins'];
        foreach ($dirs as $d) {
            if ($ids !== [] && (microtime(true) - $t0 > 0.5 || count($rows) > 5000)) {
                break;
            }
            $ids[] = (int) $d['id'];
            $rel = (string) $d['path'];
            $abs = $rel === '' ? $this->root : $this->root . '/' . $rel;
            $list = is_link($abs) ? false : @scandir($abs);
            if ($list === false) {
                continue;
            }
            foreach ($list as $e) {
                if ($e === '.' || $e === '..') {
                    continue;
                }
                $r = $rel === '' ? $e : $rel . '/' . $e;
                if ($this->skipped($r)) {
                    continue;
                }
                $p = $abs . '/' . $e;
                $st = @lstat($p);
                if ($st === false) {
                    continue;
                }
                $kind = null;
                if (is_link($p)) {
                    $kind = 'l';
                } elseif (is_dir($p)) {
                    if ($e === '.git') {
                        if ($this->malware) {
                            $findings[] = $this->eng->finding('exp.git_dir', $r, $st, null, null, null, null);
                        }
                        continue;
                    }
                    $kind = 'd';
                    if ($this->malware && $rel === $plugins && $this->set->test('fmg.plugin', $e) === true) {
                        $findings[] = $this->eng->finding('fmg.plugin', $r, $st, null, null, null, ['plugin' => ScanEngine::ascii($e, 100)]);
                    }
                } elseif (is_file($p)) {
                    $kind = is_readable($p) ? 'f' : 'x';
                }
                if ($kind !== null) {
                    $rows[] = ['op_id' => $this->db->q($this->opId), 'path_hash' => $this->db->q(sha1($r)), 'path' => $this->db->bin($r), 'kind' => $this->db->q($kind)];
                }
            }
        }
        $newDirs = count(array_filter($rows, static function ($r) {
            return $r['kind'] === "'d'";
        }));
        $this->db->tx(function () use ($f, $rows, $ids, $findings, $newDirs): void {
            $this->db->insertMany($f, $rows, true);
            $this->db->exec("UPDATE {$f} SET walked = 1 WHERE id IN (" . implode(',', $ids) . ')');
            $this->cur['dirs'] += $newDirs;
            $this->cur['dirs_done'] += count($ids);
            $this->appendPage([], $findings);
            $this->save('inventory');
        });
        return true;
    }

    /* ================================================================ files */

    private function files(): bool
    {
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        $rows = $this->db->rows("SELECT id, path, path_hash, kind FROM {$f} WHERE op_id = {$op} AND kind IN ('f','l','x') AND state = 0 ORDER BY id LIMIT 200");
        if ($rows === []) {
            $this->db->tx(function (): void {
                $this->save($this->nextAfterFiles());
            });
            return true;
        }
        $cache = [];
        if ($this->quick) {
            $hs = array_map(function (array $r): string {
                return $this->db->q((string) $r['path_hash']);
            }, $rows);
            foreach ($this->db->rows('SELECT path_hash, size, mtime, ctime, sha256, cfg, data FROM ' . $this->db->t('scan_files') . ' WHERE path_hash IN ('
                . implode(',', $hs) . ')') as $c) {
                $cache[(string) $c['path_hash']] = $c;
            }
        }
        $t0 = microtime(true);
        $done = [];
        $manifest = [];
        $findings = [];
        $cacheRows = [];
        $seen = [];
        $read = 0;
        $c = &$this->cur['counts'];
        $now = time();
        foreach ($rows as $row) {
            if ($done !== [] && (microtime(true) - $t0 > self::UNIT_SECONDS || $read > self::UNIT_BYTES)) {
                break;
            }
            $done[] = (int) $row['id'];
            $rel = (string) $row['path'];
            $abs = $this->root . '/' . $rel;
            clearstatcache(true, $abs);
            $st = @lstat($abs);
            if ($st === false) {
                continue; // vanished since the walk
            }
            $isLink = is_link($abs);
            if (!$isLink && !is_file($abs)) {
                continue;
            }
            $c['files']++;
            $hit = $cache[(string) $row['path_hash']] ?? null;
            $kind = $this->eng->kind($rel);
            if ($hit !== null && !$isLink && $kind !== 'dropin' && (string) $hit['cfg'] === $this->cfg && (int) $hit['size'] === (int) $st['size']
                && (int) $hit['mtime'] === (int) $st['mtime'] && (int) $hit['ctime'] === (int) $st['ctime']) {
                $data = json_decode((string) $hit['data'], true);
                $data = is_array($data) ? $data : ['f' => [], 'p' => []];
                $entry = ScanEngine::pathField($rel, 'p') + ['s' => (int) $st['size'], 'm' => (int) $st['mtime'], 'c' => (int) $st['ctime'],
                    'h' => $hit['sha256'] === null ? null : (string) $hit['sha256'], 'k' => $kind];
                $r = ['entry' => $entry, 'findings' => (array) ($data['f'] ?? []), 'prepend' => (array) ($data['p'] ?? [])];
                $c['cached']++;
                $seen[] = $this->db->q((string) $row['path_hash']);
            } else {
                // a big file is hashed in a unit of its own
                if ((int) $st['size'] > 33554432 && count($done) > 1) {
                    array_pop($done);
                    $c['files']--;
                    break;
                }
                $r = $this->eng->file($abs, $rel, $st, $isLink);
                $read += (int) $r['read'];
                $c['bytes_read'] += (int) $r['read'];
                $c['hashed'] += $r['hashed'] ? 1 : 0;
                $c['skipped_large'] += $r['large'] ? 1 : 0;
                $c['unreadable'] += $r['unreadable'] ? 1 : 0;
                $c['pcre_errors'] += (int) $r['pcre'];
                $c['symlinks'] += $isLink ? 1 : 0;
                if (!$isLink && !$r['unreadable']) {
                    $cacheRows[] = ['path_hash' => $this->db->q((string) $row['path_hash']), 'size' => (string) (int) $st['size'],
                        'mtime' => (string) (int) $st['mtime'], 'ctime' => (string) (int) $st['ctime'], 'sha256' => $this->db->q($r['entry']['h']),
                        'cfg' => $this->db->q($this->cfg), 'data' => $this->db->q(JobStore::json(['f' => self::clean($r['findings']), 'p' => $r['prepend']])),
                        'seen_at' => (string) $now];
                }
            }
            if ($this->integrity) {
                $manifest[] = $r['entry'];
            }
            foreach ($r['findings'] as $fd) {
                $findings[] = $fd;
                if ($kind === 'dropin' && $this->set->has((string) $fd['rule']) && $this->set->rule((string) $fd['rule'])['strength'] === 'strong'
                    && $this->set->rule((string) $fd['rule'])['layer'] === 'content') {
                    $this->cur['strong_dropins'][] = $rel;
                }
            }
            foreach ($r['prepend'] as $t) {
                if (count($this->cur['prepend']) < 100 && !in_array($t, $this->cur['prepend'], true)) {
                    $this->cur['prepend'][] = $t;
                }
            }
        }
        unset($c);
        $this->cur['strong_dropins'] = array_values(array_unique($this->cur['strong_dropins']));
        $this->db->tx(function () use ($f, $done, $manifest, $findings, $cacheRows, $seen, $now): void {
            if ($done !== []) {
                $this->db->exec("UPDATE {$f} SET state = 1 WHERE id IN (" . implode(',', $done) . ')');
            }
            $sf = $this->db->t('scan_files');
            foreach (array_chunk($cacheRows, 100) as $chunk) {
                $this->db->exec("REPLACE INTO {$sf} (" . implode(',', array_keys($chunk[0])) . ') VALUES ' . implode(',', array_map(static function (array $r): string {
                    return '(' . implode(',', $r) . ')';
                }, $chunk)));
            }
            if ($seen !== []) {
                $this->db->exec("UPDATE {$sf} SET seen_at = {$now} WHERE path_hash IN (" . implode(',', $seen) . ')');
            }
            $this->appendPage($manifest, $findings);
            $this->save('files');
        });
        return true;
    }

    /* ================================================================ database */

    private function dbUnit(): bool
    {
        $step = (int) $this->cur['db']['step'];
        if ($step >= count(ScanDb::STEPS)) {
            $this->db->tx(function (): void {
                $this->save('finalize');
            });
            return true;
        }
        $dbCur = (array) $this->cur['db'];
        $out = ScanDb::step($this->db, $this->eng, $dbCur, (array) $this->params['dropins'], (string) $this->params['layout']['content']);
        $this->db->tx(function () use ($dbCur, $out): void {
            $this->cur['db'] = $dbCur;
            if (isset($out['result'])) {
                $this->cur['db_result'] = $out['result'];
            }
            $this->cur['counts']['pcre_errors'] += (int) ($out['pcre'] ?? 0);
            $this->appendPage([], $out['findings']);
            $this->save('db');
        });
        return true;
    }

    /* ================================================================ finalize */

    private function finalize(string $coverage): bool
    {
        $findings = [];
        if ($this->malware) {
            $root = (string) realpath(ABSPATH);
            $fromFiles = (array) $this->cur['prepend']; // targets set by .user.ini / .htaccess / php.ini files of the site tree
            foreach (['auto_prepend_file', 'auto_append_file'] as $ini) {
                $v = (string) ini_get($ini);
                if ($v === '' || strtolower($v) === 'none') {
                    continue;
                }
                $t = ScanEngine::relTarget($v, '', $root);
                if (count($this->cur['prepend']) < 100 && !in_array($t, $this->cur['prepend'], true)) {
                    $this->cur['prepend'][] = $t;
                }
                if (!ScanEngine::isWordfenceWaf($t)) {
                    // origin "site": a file of the site tree sets the same target; "server": only the server/hosting configuration
                    // does (0.7.1); tmp: the target is in a temporary directory (never the hosting's own prepend)
                    $findings[] = ScanEngine::dbFinding($this->set, 'struct.prepend', 'env:' . $ini, null, null, null, null, ['target' => ScanEngine::refField($t),
                        'origin' => in_array($t, $fromFiles, true) ? 'site' : 'server', 'tmp' => ScanEngine::inTempDir($v)]);
                }
            }
        }
        $this->db->tx(function () use ($findings, $coverage): void {
            $this->appendPage([], $findings);
            $this->closePage();
            $this->cur['coverage'] = $coverage;
            $this->save('done');
            $this->done();
        });
        return false;
    }

    protected function result(): array
    {
        $p = $this->params;
        $c = $this->cur;
        $dbr = $c['db_result'] ?? null;
        return [
            'scan_id' => (string) $p['scan']['scan_id'], 'mode' => (string) $p['scan']['mode'], 'scopes' => array_values((array) $p['scopes']),
            'rules_version' => $this->set->version, 'rules_digest' => $this->set->digest, 'coverage' => (string) ($c['coverage'] ?? 'complete'),
            'started_at' => gmdate('Y-m-d\TH:i:s\Z', (int) $this->job['started_at']), 'finished_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'files' => (int) $c['counts']['files'], 'bytes' => (int) $c['counts']['bytes_read'], 'findings' => (int) $c['findings'],
            'pages_total' => (int) $c['pages_closed'], 'counts' => (array) $c['counts'], 'inventory' => $p['inventory'],
            'prepend_targets' => array_values(array_map(static function ($t): string {
                return ScanEngine::refField((string) $t);
            }, (array) $c['prepend'])),
            'db' => $this->dbScan ? ['uncertain' => $dbr['uncertain'] ?? null, 'admins_sql' => (int) ($dbr['admins_sql'] ?? 0),
                'admins_wp' => (int) ($dbr['admins_wp'] ?? 0)] : null,
            'ticks' => (int) $this->job['ticks'] + 1, 'broken_rules' => $this->set->broken,
            'content_outside_root' => (bool) ($p['content_outside'] ?? false),
        ];
    }

    /* ================================================================ pages */

    /**
     * Append manifest entries and findings to the open page, closing full pages (inside the unit's transaction).
     * @param array<int,array<string,mixed>> $manifest
     * @param array<int,array<string,mixed>> $findings
     */
    private function appendPage(array $manifest, array $findings): void
    {
        if ($manifest === [] && $findings === []) {
            return;
        }
        $p = $this->cur['page'];
        $buf = [];
        $add = function (string $type, array $item) use (&$p, &$buf): void {
            $line = JobStore::json(self::clean($item)) . "\n";
            $len = strlen($line);
            $full = ($type === 'm' && $p['nm'] >= self::PAGE_MANIFEST) || ($type === 'f' && $p['nf'] >= self::PAGE_FINDINGS)
                || ($p['bytes'] + $len > self::PAGE_BYTES && $p['nm'] + $p['nf'] > 0);
            if ($full) {
                $buf[$p['seq']] = ($buf[$p['seq']] ?? ['m' => '', 'f' => '', 'nm' => 0, 'nf' => 0, 'b' => 0]);
                $buf[$p['seq']]['closed'] = 1;
                $this->cur['pages_closed']++;
                $p = ['seq' => $p['seq'] + 1, 'nm' => 0, 'nf' => 0, 'bytes' => 0];
            }
            $b = $buf[$p['seq']] ?? ['m' => '', 'f' => '', 'nm' => 0, 'nf' => 0, 'b' => 0];
            $b[$type] .= $line;
            $b['n' . $type]++;
            $b['b'] += $len;
            $buf[$p['seq']] = $b;
            $p['n' . $type]++;
            $p['bytes'] += $len;
        };
        foreach ($manifest as $m) {
            $add('m', $m);
        }
        foreach ($findings as $f) {
            $add('f', $f);
            $this->cur['findings']++;
        }
        $this->cur['page'] = $p;
        $t = $this->db->t('scan_pages');
        foreach ($buf as $seq => $b) {
            $this->db->exec("INSERT INTO {$t} (op_id, seq, closed, n_manifest, n_findings, bytes, manifest, findings) VALUES (" . $this->db->q($this->opId) . ','
                . (int) $seq . ',' . (int) ($b['closed'] ?? 0) . ',' . (int) $b['nm'] . ',' . (int) $b['nf'] . ',' . (int) $b['b'] . ',' . $this->db->q($b['m']) . ','
                . $this->db->q($b['f']) . ') ON DUPLICATE KEY UPDATE closed = GREATEST(closed, VALUES(closed)), n_manifest = n_manifest + VALUES(n_manifest),'
                . ' n_findings = n_findings + VALUES(n_findings), bytes = bytes + VALUES(bytes), manifest = CONCAT(manifest, VALUES(manifest)),'
                . ' findings = CONCAT(findings, VALUES(findings))');
        }
    }

    /** Close the page in work (if it has anything) — inside a transaction. */
    private function closePage(): void
    {
        $p = $this->cur['page'];
        if ((int) $p['nm'] + (int) $p['nf'] === 0) {
            return;
        }
        $this->db->exec('UPDATE ' . $this->db->t('scan_pages') . ' SET closed = 1 WHERE op_id = ' . $this->db->q($this->opId) . ' AND seq = ' . (int) $p['seq']);
        $this->cur['pages_closed']++;
        $this->cur['page'] = ['seq' => (int) $p['seq'] + 1, 'nm' => 0, 'nf' => 0, 'bytes' => 0];
    }

    /** Valid UTF-8 everywhere (strings with invalid bytes are escaped), no floats. @param mixed $v @return mixed */
    public static function clean($v)
    {
        if (is_string($v)) {
            return preg_match('//u', $v) === 1 ? $v : ScanEngine::escape($v);
        }
        if (is_float($v)) {
            return (int) $v;
        }
        if (is_array($v)) {
            foreach ($v as $k => $x) {
                $v[$k] = self::clean($x);
            }
        }
        return $v;
    }

    /** The App acknowledged pages ≤ $ack: they go. */
    public static function ack(JobDb $db, string $opId, int $ack): void
    {
        $db->exec('DELETE FROM ' . $db->t('scan_pages') . ' WHERE op_id = ' . $db->q($opId) . ' AND closed = 1 AND seq <= ' . $ack);
    }

    /** Ask a running scan to stop at its next unit. */
    public static function cancel(JobDb $db, array $job): void
    {
        $cur = (array) $job['cur'];
        $cur['cancel'] = true;
        $db->exec('UPDATE ' . $db->t('jobs') . ' SET cur = ' . $db->q(JobStore::json($cur)) . ' WHERE op_id = ' . $db->q((string) $job['op_id'])
            . " AND state = 'running'");
    }

    /**
     * Closed pages not yet acknowledged, ascending (≤ 4 pages, ≤ 512 KiB of lines; at least one).
     * @return array<int,array{seq:int,manifest:array<int,mixed>,findings:array<int,mixed>}>
     */
    public static function pages(JobDb $db, string $opId): array
    {
        $out = [];
        $bytes = 0;
        $t = $db->t('scan_pages');
        foreach ($db->rows("SELECT seq, bytes FROM {$t} WHERE op_id = " . $db->q($opId) . ' AND closed = 1 ORDER BY seq LIMIT ' . self::ANSWER_PAGES) as $r) {
            if ($out !== [] && $bytes + (int) $r['bytes'] > self::ANSWER_BYTES) {
                break;
            }
            $row = $db->row("SELECT manifest, findings FROM {$t} WHERE op_id = " . $db->q($opId) . ' AND seq = ' . (int) $r['seq']);
            $bytes += (int) $r['bytes'];
            $page = ['seq' => (int) $r['seq'], 'manifest' => [], 'findings' => []];
            foreach (['manifest', 'findings'] as $k) {
                foreach (explode("\n", (string) ($row[$k] ?? '')) as $line) {
                    if ($line !== '') {
                        $page[$k][] = json_decode($line, true);
                    }
                }
            }
            $out[] = $page;
        }
        return $out;
    }

    /**
     * job.tick answer of a scan job (SLICE-4-INTERFACES §2.2), without pages (JobTick adds them).
     * @param array<string,mixed> $job
     * @param array<string,mixed>|null $tick
     * @return array<string,mixed>
     */
    public static function status(JobDb $db, array $job, ?array $progress, ?array $tick): array
    {
        $cur = (array) $job['cur'];
        $params = (array) $job['params'];
        $counts = array_merge(self::zeroCounts(), (array) ($cur['counts'] ?? []));
        if ($progress === null) {
            $progress = $job['state'] === 'running' ? ['phase' => in_array($job['phase'], ['inventory', 'files', 'db'], true) ? (string) $job['phase'] : 'finalize',
                'done' => 0, 'total' => 0]
                : ['phase' => 'done', 'done' => (int) $counts['files'], 'total' => (int) $counts['files']];
        }
        $pending = (int) $db->value('SELECT COUNT(*) FROM ' . $db->t('scan_pages') . ' WHERE op_id = ' . $db->q((string) $job['op_id']) . ' AND closed = 1');
        $out = [
            'job' => 'scan', 'job_op_id' => (string) $job['op_id'], 'scan_id' => (string) ($params['scan']['scan_id'] ?? $job['prefix']),
            'state' => (string) $job['state'], 'ticks' => (int) $job['ticks'], 'progress' => $progress, 'counts' => $counts,
            'pages' => [], 'pages_total' => (int) ($cur['pages_closed'] ?? 0), 'pages_pending' => $pending,
        ];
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

    /** Quick-scan cache rows not seen for CACHE_DAYS go (housekeeping). */
    public static function pruneCache(JobDb $db, int $now): void
    {
        $db->exec('DELETE FROM ' . $db->t('scan_files') . ' WHERE seen_at < ' . ($now - self::CACHE_DAYS * 86400));
    }
}
