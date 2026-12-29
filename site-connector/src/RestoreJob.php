<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Aead;
use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Host;
use Platform\X5f273c5d8f\Protocol\Manifest;
use Platform\X5f273c5d8f\Protocol\ProtocolException;
use Platform\X5f273c5d8f\Protocol\SetReader;
use Platform\X5f273c5d8f\Protocol\SetRoot;
use Platform\X5f273c5d8f\Protocol\SqlDump;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * restore.full in ticks (SLICE-3 §3 "Restore.full").
 *  download     set root (site_id, set_no and set_root must equal the body), manifest parts, manifest checked and
 *               set_root recomputed (SetReader, the verifier's code), then every pack: SHA-256 = name, every record's
 *               SHA-256 = chunk index. Nothing is written outside the private area before all of this passed (E_HASH).
 *               Bounded memory (RUNBOOK 2026-12-10: ~11 000 files ran out of 128M): one unit checks the whole manifest
 *               without keeping it (one part in memory at a time), then one unit per part loads that part's rows
 *               (cursor dl.part, a line cut at a part's end in dl.carry; rows and cursor in one transaction).
 *  apply_files  files decrypted into jobs/<op>/stage (a file resumes at its committed length), modes and mtimes set.
 *  apply_db     every table into nwptmp_<tag>_<table> (InnoDB: each range + cursor in one transaction; other engines:
 *               restarted from empty after a crash); row counts checked; home/siteurl of the set must be the paired host.
 *  switch       live entries replaced per unit (a top-level entry, or deeper where protected paths live: keep list,
 *               the connector, its guard, the private area, excluded patterns, symbolic links of the set); the replaced
 *               live entry goes to <private>/restore-quarantine/<op>/ (kept 7 days). Then the connector's own options and
 *               the raw home/siteurl are copied into the new options table and one RENAME TABLE swaps all tables
 *               (old ones → nwpold_<tag>_…, dropped after 24 h). OPcache reset, page-cache purge, object cache flush.
 *               SLICE-3B §4: every rename of the swap is announced first in jobs/<op>/journal.ndjson (Q live→quarantine,
 *               I stage→live, D directory created, DB the RENAME TABLE pairs, C a constraint rename). Any failure after
 *               the first swap reverses the journal (idempotent) and fails the job E_UNDONE; a tick cut off in the swap
 *               (marker swap-open) is undone by the next tick or the next request (bootCheck). E_UNDO_FAILED keeps
 *               the quarantine, the old tables and the job directory. Constraints (FOREIGN KEY, CHECK) of the set get
 *               temporary names in nwptmp_ tables, REFERENCES point at the temporary tables of the set; after the
 *               RENAME the set's names come back (an old table's colliding name moves aside to nwpo_<tag>_…).
 * The connector's tables (nonces, grants, jobs) are never part of a set and never renamed: pairing stays.
 */
final class RestoreJob extends Job
{
    public const QUARANTINE_DAYS = 7;
    public const OLD_TABLES_HOURS = 24;

    /** @var array<int,string> */
    private array $deks = [];
    private int $setNo;
    private string $tag;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
        $this->setNo = (int) $job['set_no'];
        $this->tag = substr(sha1($this->opId), 0, 6);
    }

    /**
     * @param array<string,mixed> $params parsed body
     * @param array<int,string> $deks opened ticket
     * @return array<string,mixed>
     */
    public static function create(JobDb $db, PrivateArea $pa, string $opId, array $params, array $deks, int $now, array $cmd): array
    {
        $dir = $pa->sub('jobs') . '/' . $opId;
        Fs::mkdir($dir);
        $rec = [];
        foreach ($deks as $n => $k) {
            $rec[(string) $n] = base64_encode($k);
        }
        if (!Fs::writeRecord($dir . '/deks.php', $rec)) {
            throw new Refuse('E_ENV', 'cannot write the private area');
        }
        $p = $params;
        unset($p['ticket']);
        $job = [
            'op_id' => $opId, 'kind' => 'restore', 'phase' => 'download', 'prefix' => $params['storage']['prefix'],
            'set_no' => $params['set_no'], 'prev_set_no' => null, 'params' => $p, 'started_at' => $now,
            'cur' => [
                'cmd' => $cmd, 'dl' => ['root' => false, 'loaded' => false], 'hdr' => null, 'sw' => ['step' => 'plan', 'i' => 0, 'n' => 0],
                'stats' => ['objects_down' => 0, 'bytes_down' => 0, 'files' => 0, 'dirs' => 0, 'protected' => 0, 'tables' => 0, 'rows' => 0,
                    'units' => 0, 'moved_to_quarantine' => 0],
            ],
        ];
        JobStore::insert($db, $job);
        return $job;
    }

    protected function resume(): void
    {
        // A tick that ended in the middle of the swap (crash, timeout) or of an undo: finish the undo before anything else.
        if ($this->undoPending()) {
            $this->failUndone('swap', null);
        }
        $r = Fs::readRecord($this->dir . '/deks.php');
        if (!is_array($r) || $r === []) {
            throw new JobFail('E_ENV', 'restore keys lost (private area)');
        }
        foreach ($r as $n => $k) {
            $this->deks[(int) $n] = (string) base64_decode((string) $k, true);
        }
        Fs::mkdir($this->dir . '/o');
        Fs::mkdir($this->dir . '/stage');
    }

    protected function unit(): bool
    {
        switch ($this->job['phase']) {
            case 'download':
                return $this->download();
            case 'apply_files':
                return $this->applyFiles();
            case 'apply_db':
                return $this->applyDb();
            case 'switch':
                try {
                    return $this->switchUnit();
                } catch (\Throwable $e) {
                    if ($this->swapStarted()) {
                        // any failure after the first swap: the journal is reversed, then the job fails E_UNDONE
                        $this->failUndone((string) ($this->cur['sw']['step'] ?? 'switch'), $e);
                    }
                    throw $e;
                }
        }
        throw new JobFail('E_ENV', 'unknown phase');
    }

    public function progress(): array
    {
        $ph = (string) $this->job['phase'];
        $op = $this->db->q($this->opId);
        switch ($ph) {
            case 'download':
                $r = $this->db->row('SELECT SUM(state) AS d, COUNT(*) AS n FROM ' . $this->db->t('job_objects') . " WHERE op_id = {$op}");
                break;
            case 'apply_files':
                $r = $this->db->row('SELECT SUM(state > 0) AS d, COUNT(*) AS n FROM ' . $this->db->t('job_files') . " WHERE op_id = {$op} AND kind IN ('d','f')");
                break;
            case 'apply_db':
                $r = $this->db->row('SELECT SUM(state = 3) AS d, COUNT(*) AS n FROM ' . $this->db->t('job_tables') . " WHERE op_id = {$op}");
                break;
            default:
                $r = ['d' => (int) $this->cur['sw']['i'], 'n' => (int) $this->cur['sw']['n']];
        }
        return ['done' => (int) ($r['d'] ?? 0), 'phase' => $ph, 'total' => (int) ($r['n'] ?? 0)];
    }

    protected function result(): array
    {
        $s = $this->cur['stats'];
        return [
            'set_no' => $this->setNo, 'set_root' => (string) $this->params['set_root'],
            'files' => (int) $s['files'], 'dirs' => (int) $s['dirs'], 'tables' => (int) $s['tables'], 'rows' => (int) $s['rows'],
            'protected_paths' => (int) $s['protected'], 'units_swapped' => (int) $s['units'], 'moved_to_quarantine' => (int) $s['moved_to_quarantine'],
            'quarantine' => 'restore-quarantine/' . $this->opId, 'old_tables_prefix' => 'nwpold_' . $this->tag . '_',
            'cache_purged' => array_values((array) ($this->cur['post']['purged'] ?? [])), 'opcache_reset' => (bool) ($this->cur['post']['opcache'] ?? false),
            'kept' => array_values($this->exactProtected()), 'bytes_down' => (int) $s['bytes_down'], 'ticks' => (int) $this->job['ticks'] + 1,
        ];
    }

    /* ================================================================ download + verify */

    private function download(): bool
    {
        $c = $this->client();
        $op = $this->db->q($this->opId);
        $objs = $this->db->t('job_objects');
        if (!$this->cur['dl']['root']) {
            $file = $this->dir . '/root.json';
            $g = $this->grantFor(Storage::rootName($this->setNo), 'down');
            if ($g === null) {
                return false; // pull mode: the next job.tick brings the URL
            }
            try {
                $c->download(Storage::rootName($this->setNo), $file, SetRoot::MAX_BYTES, $this->left(), $g === [] ? null : $g);
            } finally {
                $this->transfers()->forget(Storage::rootName($this->setNo));
            }
            try {
                $root = SetRoot::parse((string) file_get_contents($file));
            } catch (ProtocolException $e) {
                throw new JobFail('E_HASH', 'set root: ' . $e->getMessage());
            }
            if ($root['site_id'] !== $this->trust->siteId) {
                throw new JobFail('E_HASH', 'set of another site');
            }
            if ($root['set_no'] !== $this->setNo || !hash_equals((string) $this->params['set_root'], (string) $root['set_root'])) {
                throw new JobFail('E_HASH', 'set_root of the stored set differs from the approved one');
            }
            foreach ($root['dek_sets'] as $s) {
                if (!isset($this->deks[$s])) {
                    throw new JobFail('E_HASH', 'ticket lacks the key of set ' . $s);
                }
            }
            $this->db->tx(function () use ($root, $objs): void {
                $rows = [];
                foreach ($root['manifest'] as $i => $name) {
                    $rows[] = ['op_id' => $this->db->q($this->opId), 'name' => $this->db->q($name), 'kind' => "'m'", 'idx' => (string) $i,
                        'sha256' => $this->db->q(substr($name, 2))];
                }
                $this->db->insertMany($objs, $rows, true);
                $this->cur['dl']['root'] = true;
                $this->save('download');
            });
            return true;
        }
        $kind = $this->cur['dl']['loaded'] ? 'p' : 'm';
        $waiting = $this->db->rows("SELECT id, name, sha256 FROM {$objs} WHERE op_id = {$op} AND state = 0 AND kind = " . $this->db->q($kind) . ' ORDER BY id LIMIT '
            . (2 * self::NEEDED_MAX));
        $o = null;
        $g = null;
        foreach ($waiting as $w) {
            $g = $this->grantFor((string) $w['name'], 'down');
            if ($g !== null) {
                $o = $w;
                break;
            }
        }
        if ($o === null && $waiting !== []) {
            return false; // pull mode: the next job.tick brings the URLs
        }
        if ($o !== null) {
            $hex = (string) $o['sha256'];
            $file = $this->objectFile($hex);
            try {
                $n = $c->download((string) $o['name'], $file, 64 * 1048576, $this->left(), $g === [] ? null : $g);
            } finally {
                if ($g !== []) {
                    $this->transfers()->forget((string) $o['name']);
                }
            }
            if (!hash_equals($hex, (string) hash_file('sha256', $file))) {
                @unlink($file);
                throw new JobFail('E_HASH', 'object bytes differ from its name: ' . $o['name']);
            }
            if ($kind === 'p') {
                $this->checkRecords($hex, $file);
            }
            $this->db->tx(function () use ($o, $n, $objs): void {
                $this->db->exec("UPDATE {$objs} SET state = 1, size = " . $n . ' WHERE id = ' . (int) $o['id']);
                $this->cur['stats']['objects_down']++;
                $this->cur['stats']['bytes_down'] += $n;
                $this->save('download');
            });
            return true;
        }
        if (!$this->cur['dl']['loaded']) {
            if (empty($this->cur['dl']['checked'])) {
                $this->checkManifest();
            } else {
                $this->loadPart();
            }
            return true;
        }
        $next = (int) $this->db->value('SELECT COUNT(*) FROM ' . $this->db->t('job_files') . " WHERE op_id = {$op} AND kind IN ('d','f')") > 0 ? 'apply_files' : 'apply_db';
        $this->db->tx(function () use ($next): void {
            $this->save($next);
        });
        return true;
    }

    /** Every record of a downloaded pack must hash to its index entry (before anything is written). Rows read unbuffered. */
    private function checkRecords(string $hex, string $file): void
    {
        $h = fopen($file, 'rb');
        if ($h === false) {
            throw new JobFail('E_ENV', 'downloaded pack missing');
        }
        $size = (int) filesize($file);
        $res = $this->db->stream('SELECT off, len, rec_hash FROM ' . $this->db->t('job_chunks') . ' WHERE op_id = ' . $this->db->q($this->opId)
            . ' AND object = ' . $this->db->q($hex));
        try {
            while (($r = $res->fetch_assoc()) !== null) {
                if ((int) $r['off'] + (int) $r['len'] > $size) {
                    throw new JobFail('E_HASH', 'record outside its pack');
                }
                fseek($h, (int) $r['off']);
                $rec = (string) fread($h, (int) $r['len']);
                if (!hash_equals((string) $r['rec_hash'], self::sha($rec))) {
                    throw new JobFail('E_HASH', 'record hash differs from the chunk index');
                }
            }
        } finally {
            // the rest of an unbuffered result must be read before the connection takes the next query
            $res->free();
            fclose($h);
        }
    }

    /** Rows of manifest lines inserted per statement batch while a part is loaded. */
    private const LOAD_BATCH = 1000;

    private function setReader(): SetReader
    {
        $dir = $this->dir;
        $fetch = static function (string $name) use ($dir): ?string {
            if (strncmp($name, 'sets/', 5) === 0) {
                $f = $dir . '/root.json';
            } elseif (Storage::isObjectName($name)) {
                $f = $dir . '/o/' . substr($name, 2);
            } else {
                return null;
            }
            $b = is_file($f) ? file_get_contents($f) : false;
            return is_string($b) ? $b : null;
        };
        return new SetReader($fetch, $this->trust->siteId, $this->setNo);
    }

    /**
     * Manifest parts → checked (SetReader: order, references, set_root, stats, dek_sets) without keeping the lines: memory
     * = the checker's state (≈ 430 bytes per file) + one part. Then the free disk space for staging.
     */
    private function checkManifest(): void
    {
        $reader = $this->setReader();
        try {
            $sum = $reader->manifest($this->deks, false);
        } catch (ProtocolException $e) {
            throw new JobFail('E_HASH', 'manifest: ' . $e->getMessage());
        }
        if (!hash_equals((string) $this->params['set_root'], (string) $sum['set_root'])) {
            throw new JobFail('E_HASH', 'set_root recomputed from the manifest differs from the approved one');
        }
        $hdr = $sum['header'];
        if ($hdr['table_prefix'] !== $this->db->wpPrefix()) {
            throw new JobFail('E_DRIFT', 'the set was made with another table prefix');
        }
        $need = (int) $sum['bytes'] * 2 + 64 * 1048576;
        $free = @disk_free_space($this->dir);
        if (is_float($free) && $free < $need) {
            throw new JobFail('E_ENV', 'not enough free disk space for staging (' . (int) ($need / 1048576) . ' MiB needed)');
        }
        unset($reader, $sum);
        $this->db->tx(function () use ($hdr): void {
            $this->cur['dl']['checked'] = true;
            $this->cur['dl']['part'] = 0;
            $this->cur['dl']['carry'] = '';
            $this->cur['dl']['ord'] = 0;
            $this->cur['hdr'] = ['scope' => $hdr['scope'], 'exclude' => $hdr['exclude'], 'table_prefix' => $hdr['table_prefix']];
            $this->save('download');
        });
    }

    /**
     * One manifest part (checked as a whole by checkManifest) → job rows: files, chunk index, tables, packs to download.
     * The part's object is hashed against its name in the root again; rows and the cursor commit together.
     */
    private function loadPart(): void
    {
        $reader = $this->setReader();
        $i = (int) $this->cur['dl']['part'];
        try {
            $root = $reader->root();
            if (!hash_equals((string) $this->params['set_root'], (string) $root['set_root'])) {
                throw new JobFail('E_HASH', 'set_root of the stored set differs from the approved one');
            }
            $text = $reader->part($i, $this->deks[$this->setNo] ?? '');
        } catch (ProtocolException $e) {
            throw new JobFail('E_HASH', 'manifest: ' . $e->getMessage());
        }
        $lastPart = $i >= count($root['manifest']) - 1;
        unset($root, $reader);
        $carry = (string) base64_decode((string) ($this->cur['dl']['carry'] ?? ''), true);
        if ($carry !== '') {
            $text = $carry . $text;
        }
        $end = strrpos($text, "\n");
        $tail = $end === false ? $text : (string) substr($text, $end + 1);
        if ($lastPart && $tail !== '') {
            throw new JobFail('E_HASH', 'manifest ends inside a line');
        }
        $ord = (int) ($this->cur['dl']['ord'] ?? 0);
        $this->db->tx(function () use ($text, $end, $tail, $i, $lastPart, &$ord): void {
            $batch = [];
            for ($pos = 0; $end !== false && $pos <= $end; $pos = $nl + 1) {
                $nl = (int) strpos($text, "\n", $pos);
                $batch[] = substr($text, $pos, $nl - $pos);
                if (count($batch) >= self::LOAD_BATCH) {
                    $this->insertLines($batch, $ord);
                    $batch = [];
                }
            }
            $this->insertLines($batch, $ord);
            $this->cur['dl']['part'] = $i + 1;
            $this->cur['dl']['carry'] = base64_encode($tail);
            $this->cur['dl']['ord'] = $ord;
            if ($lastPart) {
                $this->cur['dl']['loaded'] = true;
            }
            $this->save('download');
        });
    }

    /** Job rows of checked manifest lines (inside the part's transaction). @param string[] $lines */
    private function insertLines(array $lines, int &$ord): void
    {
        if ($lines === []) {
            return;
        }
        $files = [];
        $chunks = [];
        $tables = [];
        $objects = [];
        $q = function ($v): string {
            return $this->db->q($v);
        };
        $op = $q($this->opId);
        foreach ($lines as $line) {
            $v = json_decode($line, true);
            switch ($v['t'] ?? '') {
                case 'c':
                    $chunks[] = ['op_id' => $op, 'chunk_id' => $q($v['i']), 'object' => $q($v['o']), 'off' => (string) $v['off'], 'len' => (string) $v['len'],
                        'rec_hash' => $q($v['h']), 'dek_set' => (string) $v['s']];
                    $objects[$v['o']] = true;
                    break;
                case 'd':
                case 'f':
                case 'l':
                case 'x':
                    $p = isset($v['p']) ? (string) $v['p'] : Bytes::fromB64u((string) $v['p64']);
                    $files[] = ['op_id' => $op, 'path_hash' => $q(sha1($p)), 'path' => $this->db->bin($p), 'kind' => $q($v['t']),
                        'size' => (string) ($v['size'] ?? 0), 'mtime' => (string) ($v['mtime'] ?? 0), 'mode' => (string) ($v['mode'] ?? 0),
                        'chunks' => $q(isset($v['c']) ? JobStore::json($v['c']) : null), 'why' => $q($v['why'] ?? null)];
                    break;
                case 't':
                    $tables[] = ['op_id' => $op, 'ord' => (string) $ord++, 'name' => $q($v['n']), 'cols' => $q(JobStore::json($v['cols'])),
                        'pk' => $q(JobStore::json($v['pk'])), 'schema_chunk' => $q($v['schema']), 'ranges' => $q(JobStore::json($v['r'])),
                        'bounds' => "'[]'", 'nrows' => (string) $v['rows']];
                    break;
            }
        }
        $this->db->insertMany($this->db->t('job_files'), $files);
        $this->db->insertMany($this->db->t('job_chunks'), $chunks);
        $this->db->insertMany($this->db->t('job_tables'), $tables);
        $rows = [];
        foreach (array_keys($objects) as $hex) {
            $rows[] = ['op_id' => $op, 'name' => $q(Storage::objectName((string) $hex)), 'kind' => "'p'", 'idx' => '0', 'sha256' => $q((string) $hex)];
        }
        // a pack holds chunks of several parts and batches: the first one adds it (UNIQUE op_id, name)
        $this->db->insertMany($this->db->t('job_objects'), $rows, true);
    }

    /* ================================================================ files */

    private function applyFiles(): bool
    {
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        $rows = $this->db->rows("SELECT id, path, kind, size, mtime, mode, chunks, done_bytes, walked FROM {$f} WHERE op_id = {$op} AND state = 0 AND kind IN ('d','f') ORDER BY id LIMIT 200");
        if ($rows === []) {
            $next = $this->db->value('SELECT 1 FROM ' . $this->db->t('job_tables') . " WHERE op_id = {$op} LIMIT 1") !== null ? 'apply_db' : 'switch';
            $this->db->tx(function () use ($next): void {
                $this->save($next);
            });
            return true;
        }
        $stage = $this->dir . '/stage';
        $t0 = microtime(true);
        $written = 0;
        $updates = [];
        $c = $this->db->t('job_chunks');
        foreach ($rows as $r) {
            $p = (string) $r['path'];
            if ($this->isProtected($p)) {
                $updates[] = [(int) $r['id'], 3, 0, 0];
                $this->cur['stats']['protected']++;
                continue;
            }
            $target = $stage . '/' . $p;
            if ($r['kind'] === 'd') {
                Fs::mkdir($target, (((int) $r['mode']) & 0777) | 0700);
                $updates[] = [(int) $r['id'], 1, 0, 0];
                $this->cur['stats']['dirs']++;
                continue;
            }
            $ids = (array) json_decode((string) $r['chunks'], true);
            $done = (int) $r['done_bytes'];
            $idx = (int) $r['walked'];
            Fs::mkdir(dirname($target), 0755);
            $h = @fopen($target, $done === 0 ? 'wb' : 'r+b');
            if ($h === false || ($done > 0 && (!ftruncate($h, $done) || fseek($h, $done) !== 0))) {
                throw new JobFail('E_ENV', 'cannot write the staging area');
            }
            $info = [];
            if ($idx < count($ids)) {
                $in = implode(',', array_map([$this->db, 'q'], array_unique(array_slice($ids, $idx))));
                foreach ($this->db->rows("SELECT chunk_id, object, off, len, dek_set FROM {$c} WHERE op_id = {$op} AND chunk_id IN ({$in})") as $ci) {
                    $info[$ci['chunk_id']] = $ci;
                }
            }
            while ($idx < count($ids)) {
                $ci = $info[$ids[$idx]] ?? null;
                if ($ci === null) {
                    fclose($h);
                    throw new JobFail('E_HASH', 'chunk missing in the index');
                }
                $data = $this->openChunk($ci);
                if (fwrite($h, $data) !== strlen($data)) {
                    fclose($h);
                    throw new JobFail('E_ENV', 'disk full while staging');
                }
                $done += strlen($data);
                $written += strlen($data);
                $idx++;
                unset($data);
                if ($written >= 8 * 1048576 || microtime(true) - $t0 > 3.0) {
                    break;
                }
            }
            fflush($h);
            fclose($h);
            if ($idx >= count($ids)) {
                if ($done !== (int) $r['size']) {
                    throw new JobFail('E_HASH', 'restored file size differs from the manifest');
                }
                @chmod($target, ((int) $r['mode']) & 07777);
                @touch($target, (int) $r['mtime']);
                $updates[] = [(int) $r['id'], 1, $done, $idx];
                $this->cur['stats']['files']++;
            } else {
                $updates[] = [(int) $r['id'], 0, $done, $idx];
                break;
            }
            if ($written >= 8 * 1048576 || microtime(true) - $t0 > 3.0) {
                break;
            }
        }
        $this->db->tx(function () use ($updates, $f): void {
            foreach ($updates as [$id, $state, $done, $idx]) {
                $this->db->exec("UPDATE {$f} SET state = {$state}, done_bytes = {$done}, walked = {$idx} WHERE id = {$id}");
            }
            $this->save('apply_files');
        });
        return true;
    }

    /** @param array<string,mixed> $ci chunk index row */
    private function openChunk(array $ci): string
    {
        $file = $this->objectFile((string) $ci['object']);
        $h = @fopen($file, 'rb');
        if ($h === false) {
            throw new JobFail('E_ENV', 'downloaded pack missing');
        }
        fseek($h, (int) $ci['off']);
        $rec = (string) fread($h, (int) $ci['len']);
        fclose($h);
        $s = (int) $ci['dek_set'];
        if (!isset($this->deks[$s])) {
            throw new JobFail('E_HASH', 'no key for set ' . $s);
        }
        try {
            return Aead::open($this->deks[$s], $this->trust->siteId, $s, Aead::chunkName((string) $ci['chunk_id']), $rec);
        } catch (ProtocolException $e) {
            throw new JobFail('E_HASH', 'record does not authenticate');
        }
    }

    /** @return array<string,mixed> */
    private function chunkInfo(string $id): array
    {
        $ci = $this->db->row('SELECT chunk_id, object, off, len, dek_set FROM ' . $this->db->t('job_chunks') . ' WHERE op_id = ' . $this->db->q($this->opId)
            . ' AND chunk_id = ' . $this->db->q($id));
        if ($ci === null) {
            throw new JobFail('E_HASH', 'chunk missing in the index');
        }
        return $ci;
    }

    /* ================================================================ database */

    public static function tmpName(string $tag, string $table, int $ord): string
    {
        $n = 'nwptmp_' . $tag . '_' . $table;
        return strlen($n) <= 64 ? $n : 'nwptmp_' . $tag . '_t' . $ord;
    }

    public static function oldName(string $tag, string $table, int $ord): string
    {
        $n = 'nwpold_' . $tag . '_' . $table;
        return strlen($n) <= 64 ? $n : 'nwpold_' . $tag . '_t' . $ord;
    }

    private function applyDb(): bool
    {
        $tt = $this->db->t('job_tables');
        $op = $this->db->q($this->opId);
        $t = $this->db->row("SELECT * FROM {$tt} WHERE op_id = {$op} AND state < 3 ORDER BY ord LIMIT 1");
        if ($t === null) {
            $this->checkTables();
            $this->db->tx(function (): void {
                $this->save('switch');
            });
            return true;
        }
        $name = (string) $t['name'];
        $tmp = self::tmpName($this->tag, $name, (int) $t['ord']);
        $saved = $this->db->row('SELECT @@SESSION.sql_mode AS m, @@SESSION.foreign_key_checks AS f, @@SESSION.unique_checks AS u');
        $this->db->exec("SET SESSION sql_mode = 'NO_AUTO_VALUE_ON_ZERO', SESSION foreign_key_checks = 0, SESSION unique_checks = 0");
        try {
            $state = (int) $t['state'];
            if ($state === 0) {
                $sql = $this->openChunk($this->chunkInfo((string) $t['schema_chunk']));
                try {
                    SqlDump::checkCreate($sql, $name);
                    $create = SqlDump::retarget($sql, $name, $tmp);
                    // constraint names are unique per schema: temporary names now, the set's names after the switch
                    $ord = (int) $t['ord'];
                    [$create, $cons] = SqlDump::rewriteConstraints($create, function (int $i, string $n) use ($ord): string {
                        return self::consName($this->tag, $ord, $i);
                    }, $this->tmpMap());
                } catch (ProtocolException $e) {
                    throw new JobFail('E_HASH', 'schema of ' . $name . ': ' . $e->getMessage());
                }
                $this->db->exec('DROP TABLE IF EXISTS ' . JobDb::ident($tmp));
                $this->db->exec($create);
                $eng = (string) $this->db->value('SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ' . $this->db->q($tmp));
                $this->db->tx(function () use ($tt, $t, $eng, $cons): void {
                    $this->db->exec("UPDATE {$tt} SET state = 1, range_idx = 0, engine = " . $this->db->q($eng)
                        . ', cur = ' . $this->db->q($cons === [] ? null : JobStore::json(['cons' => $cons])) . ' WHERE id = ' . (int) $t['id']);
                    $this->dbAt($t, 0);
                });
                return true;
            }
            if ($state === 2) {
                // A non-transactional table was interrupted while loading: start it again from empty.
                $this->db->exec('TRUNCATE TABLE ' . JobDb::ident($tmp));
                $this->db->tx(function () use ($tt, $t): void {
                    $this->db->exec("UPDATE {$tt} SET state = 1, range_idx = 0 WHERE id = " . (int) $t['id']);
                    $this->dbAt($t, 0);
                });
                return true;
            }
            $ranges = (array) json_decode((string) $t['ranges'], true);
            $i = (int) $t['range_idx'];
            if ($i >= count($ranges)) {
                $this->db->tx(function () use ($tt, $t): void {
                    $this->db->exec("UPDATE {$tt} SET state = 3 WHERE id = " . (int) $t['id']);
                    $this->cur['stats']['tables']++;
                    $this->cur['stats']['rows'] += (int) $t['nrows'];
                    $this->save('apply_db');
                });
                return true;
            }
            [$n, $chunk] = $ranges[$i];
            $sql = $this->openChunk($this->chunkInfo((string) $chunk));
            $cols = array_map(static function ($c) { return (string) $c[0]; }, (array) json_decode((string) $t['cols'], true));
            try {
                if (SqlDump::checkRows($sql, $name, $cols) !== (int) $n) {
                    throw new JobFail('E_HASH', 'row count of a range differs from the manifest');
                }
                $stmts = [];
                foreach (SqlDump::statements($sql) as $s) {
                    $stmts[] = SqlDump::retarget($s, $name, $tmp);
                }
            } catch (ProtocolException $e) {
                throw new JobFail('E_HASH', 'range of ' . $name . ': ' . $e->getMessage());
            }
            unset($sql);
            $innodb = strcasecmp((string) $t['engine'], 'InnoDB') === 0;
            if (!$innodb) {
                $this->db->exec("UPDATE {$tt} SET state = 2 WHERE id = " . (int) $t['id']);
            }
            $this->db->tx(function () use ($stmts, $tt, $t, $i): void {
                foreach ($stmts as $s) {
                    $this->db->exec($s);
                }
                $this->db->exec("UPDATE {$tt} SET state = 1, range_idx = " . ($i + 1) . ' WHERE id = ' . (int) $t['id']);
                $this->dbAt($t, $i + 1);
            });
            return true;
        } finally {
            $this->db->exec('SET SESSION sql_mode = ' . $this->db->q((string) $saved['m']) . ', SESSION foreign_key_checks = ' . (int) $saved['f']
                . ', SESSION unique_checks = ' . (int) $saved['u']);
        }
    }

    /**
     * Where the import stands (table, ranges loaded) into the job cursor, inside the unit's transaction, so that a tick
     * that dies after the unit made progress (DeadTicks). A position, not a count of units: a non-transactional table
     * interrupted in a range starts again from empty, and the ranges loaded again come back to the same position, so
     * ticks that die at the same range again and again are still counted as dead (the redo is no progress).
     * @param array<string,mixed> $t job_tables row
     */
    private function dbAt(array $t, int $ranges): void
    {
        $this->cur['db'] = [(int) $t['ord'], $ranges];
        $this->save('apply_db', false);
    }

    /** Row counts of the temporary tables; home/siteurl of the set must be the paired host. */
    private function checkTables(): void
    {
        foreach ($this->db->rows('SELECT name, ord, nrows FROM ' . $this->db->t('job_tables') . ' WHERE op_id = ' . $this->db->q($this->opId) . ' ORDER BY ord') as $t) {
            $tmp = self::tmpName($this->tag, (string) $t['name'], (int) $t['ord']);
            if ((int) $this->db->value('SELECT COUNT(*) FROM ' . JobDb::ident($tmp)) !== (int) $t['nrows']) {
                throw new JobFail('E_HASH', 'row count of ' . $t['name'] . ' differs from the manifest after import');
            }
            if ($t['name'] === $this->db->wpPrefix() . 'options') {
                foreach ($this->db->rows('SELECT option_name, option_value FROM ' . JobDb::ident($tmp) . " WHERE option_name IN ('home','siteurl')") as $o) {
                    try {
                        $h = Host::normalize((string) $o['option_value']);
                    } catch (\Throwable $e) {
                        $h = '';
                    }
                    if ($h !== $this->trust->host) {
                        throw new JobFail('E_DRIFT', $o['option_name'] . ' of the set is not the paired host');
                    }
                }
            }
        }
    }

    /* ================================================================ switch */

    /** @return string[] exact relative paths never touched (keep list, connector, guard, private area) */
    private function exactProtected(): array
    {
        $out = [];
        foreach ((array) $this->params['keep'] as $k) {
            $out[] = rtrim((string) $k, '/');
        }
        foreach ([dirname(Config::pluginFile()), (defined('WPMU_PLUGIN_DIR') ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins') . '/' . Config::guardFileName(),
                     $this->pa->dir()] as $abs) {
            $rel = $this->rel($abs);
            if ($rel !== null && $rel !== '') {
                $out[] = $rel;
            }
        }
        return array_values(array_unique($out));
    }

    private function rel(string $abs): ?string
    {
        $real = realpath($abs);
        $root = realpath($this->root);
        if ($root === false) {
            return null;
        }
        if ($real === false) {
            $real = $abs;
        }
        if (strpos($real . '/', $root . '/') !== 0) {
            return null;
        }
        return ltrim(substr($real, strlen($root)), '/');
    }

    /** @var array<string,bool>|null */
    private ?array $setSpecial = null;

    /** Symbolic links and skipped entries of the set: the live ones are left as they are. @return array<string,bool> */
    private function setSpecial(): array
    {
        if ($this->setSpecial === null) {
            $this->setSpecial = [];
            foreach ($this->db->rows('SELECT path FROM ' . $this->db->t('job_files') . ' WHERE op_id = ' . $this->db->q($this->opId) . " AND kind IN ('l','x')") as $r) {
                $this->setSpecial[(string) $r['path']] = true;
            }
        }
        return $this->setSpecial;
    }

    private function isProtected(string $p): bool
    {
        foreach ($this->exactProtected() as $e) {
            if ($p === $e || strpos($p, $e . '/') === 0) {
                return true;
            }
        }
        foreach ((array) ($this->cur['hdr']['exclude'] ?? []) as $pat) {
            if (Bodies::matchesPattern($p, (string) $pat)) {
                return true;
            }
        }
        return isset($this->setSpecial()[$p]);
    }

    private function protectedBelow(string $p): bool
    {
        $pre = $p . '/';
        foreach ($this->exactProtected() as $e) {
            if (strpos($e, $pre) === 0) {
                return true;
            }
        }
        foreach (array_keys($this->setSpecial()) as $s) {
            if (strpos((string) $s, $pre) === 0) {
                return true;
            }
        }
        $ps = explode('/', $p);
        foreach ((array) ($this->cur['hdr']['exclude'] ?? []) as $pat) {
            $segs = explode('/', rtrim((string) $pat, '/'));
            if (count($ps) >= count($segs)) {
                continue;
            }
            $all = true;
            foreach ($ps as $i => $seg) {
                if (preg_match('#\A' . str_replace('\*', '[^/]*', preg_quote($segs[$i], '#')) . '\z#', $seg) !== 1) {
                    $all = false;
                    break;
                }
            }
            if ($all) {
                return true;
            }
        }
        return false;
    }

    /** Swap units: [type, path], type "swap" (move live → quarantine, staged → live) or "dir" (descend; make the live dir). @return array<int,array{0:string,1:string}> */
    private function planUnits(string $rel, array &$out): void
    {
        $live = $rel === '' ? $this->root : $this->root . '/' . $rel;
        $stage = $this->dir . '/stage' . ($rel === '' ? '' : '/' . $rel);
        $names = [];
        foreach ([$live, $stage] as $d) {
            if (is_dir($d) && !is_link($d)) {
                foreach (scandir($d) ?: [] as $e) {
                    if ($e !== '.' && $e !== '..') {
                        $names[$e] = true;
                    }
                }
            }
        }
        $names = array_keys($names);
        sort($names, SORT_STRING);
        foreach ($names as $e) {
            $p = $rel === '' ? (string) $e : $rel . '/' . $e;
            if ($this->isProtected($p)) {
                continue;
            }
            $L = $this->root . '/' . $p;
            $S = $this->dir . '/stage/' . $p;
            $lDir = is_dir($L) && !is_link($L);
            $sDir = is_dir($S) && !is_link($S);
            $lExists = file_exists($L) || is_link($L);
            $sExists = file_exists($S) || is_link($S);
            if ($this->protectedBelow($p) && ($lDir || !$lExists) && ($sDir || !$sExists)) {
                $out[] = ['dir', $p];
                $this->planUnits($p, $out);
            } else {
                $out[] = ['swap', $p];
            }
        }
    }

    private function switchUnit(): bool
    {
        $sw = $this->cur['sw'];
        $hasFiles = !empty($this->cur['hdr']['scope']['files']);
        if ($sw['step'] === 'plan') {
            $units = [];
            if ($hasFiles) {
                $this->planUnits('', $units);
            }
            self::writeFile($this->dir . '/units.json', JobStore::json($units));
            $this->db->tx(function () use ($units): void {
                $this->cur['sw'] = ['step' => 'files', 'i' => 0, 'n' => count($units)];
                $this->save('switch');
            });
            return true;
        }
        if ($sw['step'] === 'files') {
            $units = (array) json_decode((string) file_get_contents($this->dir . '/units.json'), true);
            $q = $this->quarantine();
            $i = (int) $sw['i'];
            $moved = 0;
            $end = min(count($units), $i + 100);
            $this->openSwap();
            for (; $i < $end; $i++) {
                [$type, $p] = $units[$i];
                $L = $this->root . '/' . $p;
                $S = $this->dir . '/stage/' . $p;
                $Q = $q . '/' . $p;
                if ($type === 'dir') {
                    if (!is_dir($L)) {
                        $this->mkdirJournaled($L, is_dir($S) ? (fileperms($S) & 0777) : 0755);
                    }
                    $this->fault('swap_unit', $i, count($units));
                    continue;
                }
                $lExists = file_exists($L) || is_link($L);
                if ($lExists && !file_exists($Q) && !is_link($Q)) {
                    Fs::mkdir(dirname($Q));
                    $this->journal('Q', $p);
                    if (!@rename($L, $Q)) {
                        throw new JobFail('E_ENV', 'cannot move a live entry to the quarantine: ' . $p);
                    }
                    $moved++;
                }
                if (file_exists($S) || is_link($S)) {
                    $this->mkdirJournaled(dirname($L), 0755);
                    $this->journal('I', $p);
                    if (file_exists($L) || is_link($L) || !@rename($S, $L)) {
                        throw new JobFail('E_ENV', 'cannot move a restored entry into place: ' . $p);
                    }
                }
                $this->fault('swap_unit', $i, count($units));
            }
            $this->db->tx(function () use ($i, $units, $moved): void {
                $this->cur['sw']['i'] = $i;
                $this->cur['stats']['units'] = $i;
                $this->cur['stats']['moved_to_quarantine'] += $moved;
                if ($i >= count($units)) {
                    $this->cur['sw']['step'] = 'db';
                }
                $this->save('switch');
            });
            $this->closeSwap();
            if (function_exists('opcache_reset') && !Fs::disabled('opcache_reset')) {
                @opcache_reset();
            }
            return true;
        }
        if ($sw['step'] === 'db') {
            $this->openSwap();
            $this->fault('after_files');
            $this->switchTables();
            $this->closeSwap();
            return true;
        }
        // post
        $opc = function_exists('opcache_reset') && !Fs::disabled('opcache_reset') ? (bool) @opcache_reset() : false;
        wp_cache_flush();
        $purged = CachePurge::all();
        $this->fault('post');
        $this->cur['post'] = ['opcache' => $opc, 'purged' => $purged];
        $this->db->tx(function (): void {
            $this->done((string) $this->params['set_root']);
        });
        Fs::rmTree($this->dir);
        @unlink(self::pendingFile());
        JobStore::prune($this->db, time());
        return false;
    }

    /** Connector options + raw home/siteurl into the new options table, connector kept active, then one RENAME TABLE. */
    private function switchTables(): void
    {
        $tables = $this->db->rows('SELECT name, ord FROM ' . $this->db->t('job_tables') . ' WHERE op_id = ' . $this->db->q($this->opId) . ' ORDER BY ord');
        $pairs = [];
        $old = [];
        $pending = false;
        foreach ($tables as $t) {
            $tmp = self::tmpName($this->tag, (string) $t['name'], (int) $t['ord']);
            if ($this->db->value('SHOW TABLES LIKE ' . $this->db->q(addcslashes($tmp, '_%\\'))) !== null) {
                $pending = true;
            }
        }
        if ($pending && $tables !== []) {
            $live = $this->db->wpPrefix() . 'options';
            $k = str_replace('_', '\\_', Config::key('')) . '\\_%';
            foreach ($tables as $t) {
                if ($t['name'] !== $live) {
                    continue;
                }
                $tmp = JobDb::ident(self::tmpName($this->tag, $live, (int) $t['ord']));
                $where = "option_name LIKE '{$k}'";
                $this->db->tx(function () use ($tmp, $live, $where): void {
                    $l = JobDb::ident($live);
                    $this->db->exec("DELETE FROM {$tmp} WHERE {$where}");
                    $this->db->exec("INSERT INTO {$tmp} (option_name, option_value, autoload) SELECT option_name, option_value, autoload FROM {$l} WHERE {$where}");
                    // home/siteurl: the live raw values (already checked to be the paired host), the set's rows otherwise kept.
                    $this->db->exec("UPDATE {$tmp} t JOIN {$l} s ON s.option_name = t.option_name SET t.option_value = s.option_value"
                        . " WHERE t.option_name IN ('home','siteurl')");
                    $this->db->exec("INSERT INTO {$tmp} (option_name, option_value, autoload) SELECT s.option_name, s.option_value, s.autoload FROM {$l} s"
                        . " WHERE s.option_name IN ('home','siteurl') AND NOT EXISTS (SELECT 1 FROM {$tmp} t WHERE t.option_name = s.option_name)");
                    // The connector stays active whatever the set says.
                    $raw = $this->db->value("SELECT option_value FROM {$tmp} WHERE option_name = 'active_plugins'");
                    $list = is_string($raw) ? @unserialize($raw, ['allowed_classes' => false]) : [];
                    $list = is_array($list) ? $list : [];
                    $me = plugin_basename(Config::pluginFile());
                    if (!in_array($me, $list, true)) {
                        $list[] = $me;
                        $v = $this->db->q(serialize(array_values($list)));
                        if ($raw === null) {
                            $this->db->exec("INSERT INTO {$tmp} (option_name, option_value, autoload) VALUES ('active_plugins', {$v}, 'yes')");
                        } else {
                            $this->db->exec("UPDATE {$tmp} SET option_value = {$v} WHERE option_name = 'active_plugins'");
                        }
                    }
                });
            }
            $named = [];
            foreach ($tables as $t) {
                $name = (string) $t['name'];
                $tmp = self::tmpName($this->tag, $name, (int) $t['ord']);
                if ($this->db->value('SHOW TABLES LIKE ' . $this->db->q(addcslashes($name, '_%\\'))) !== null) {
                    $o = self::oldName($this->tag, $name, (int) $t['ord']);
                    $pairs[] = JobDb::ident($name) . ' TO ' . JobDb::ident($o);
                    $named[] = [$name, $o];
                    $old[] = $o;
                }
                $pairs[] = JobDb::ident($tmp) . ' TO ' . JobDb::ident($name);
                $named[] = [$tmp, $name];
            }
            Fs::writeRecord($this->pa->sub('jobs') . '/old-tables-' . $this->opId . '.php', ['tables' => $old, 'at' => time()]);
            $this->journalRaw(['t' => 'DB', 'pairs' => $named]);
            $this->db->exec('RENAME TABLE ' . implode(', ', $pairs));
        }
        // the restored tables get the set's constraint names back (old tables' colliding names move aside first)
        $this->fixConstraints();
        $this->fault('after_db');
        wp_cache_flush();
        $this->db->tx(function (): void {
            $this->cur['sw']['step'] = 'post';
            $this->save('switch');
        });
    }

    /* ================================================================ constraints (SLICE-3B §4) */

    /** @var array<string,string>|null */
    private ?array $tmpMap = null;

    /** @return array<string,string> set table => its temporary name */
    private function tmpMap(): array
    {
        if ($this->tmpMap === null) {
            $this->tmpMap = [];
            foreach ($this->db->rows('SELECT name, ord FROM ' . $this->db->t('job_tables') . ' WHERE op_id = ' . $this->db->q($this->opId)) as $t) {
                $this->tmpMap[(string) $t['name']] = self::tmpName($this->tag, (string) $t['name'], (int) $t['ord']);
            }
        }
        return $this->tmpMap;
    }

    /** Temporary name of the i-th constraint of a restored table (unique per schema, ≤ 64). */
    public static function consName(string $tag, int $ord, int $i): string
    {
        return 'nwpc_' . $tag . '_' . $ord . '_' . $i;
    }

    /** After the RENAME: every restored constraint gets its name from the set; an old table holding that name gets a free one. */
    private function fixConstraints(): void
    {
        foreach ($this->db->rows('SELECT name, ord, cur FROM ' . $this->db->t('job_tables') . ' WHERE op_id = ' . $this->db->q($this->opId)
            . ' AND cur IS NOT NULL ORDER BY ord') as $t) {
            $c = json_decode((string) $t['cur'], true);
            foreach ((array) ($c['cons'] ?? []) as $i => $orig) {
                $orig = (string) $orig;
                $tc = self::consName($this->tag, (int) $t['ord'], (int) $i);
                $holder = $this->consTable($tc);
                if ($holder === null) {
                    continue;
                }
                $other = $this->consTable($orig);
                if ($other !== null) {
                    $free = $this->freeConsName($orig);
                    $this->journalRaw(['t' => 'C', 'from' => $orig, 'to' => $free]);
                    $this->renameConstraint($other, $orig, $free);
                }
                $this->journalRaw(['t' => 'C', 'from' => $tc, 'to' => $orig]);
                $this->renameConstraint($holder, $tc, $orig);
            }
        }
    }

    /** Table that holds a FOREIGN KEY or CHECK constraint of this name in the site's schema. */
    private function consTable(string $name): ?string
    {
        $v = $this->db->value("SELECT TABLE_NAME FROM information_schema.TABLE_CONSTRAINTS WHERE CONSTRAINT_SCHEMA = DATABASE()"
            . " AND CONSTRAINT_TYPE IN ('FOREIGN KEY','CHECK') AND CONSTRAINT_NAME = " . $this->db->q($name) . ' LIMIT 1');
        return $v === null ? null : (string) $v;
    }

    private function freeConsName(string $orig): string
    {
        for ($n = 0;; $n++) {
            $c = 'nwpo_' . $this->tag . '_' . substr(sha1($orig . '|' . $n), 0, 12);
            if ($this->consTable($c) === null) {
                return $c;
            }
        }
    }

    /** MySQL has no RENAME CONSTRAINT for foreign keys: drop and add the same definition under the new name. */
    private function renameConstraint(string $table, string $from, string $to): void
    {
        $create = (string) (($this->db->row('SHOW CREATE TABLE ' . JobDb::ident($table)) ?? [])['Create Table'] ?? '');
        $cl = SqlDump::constraintClause($create, $from);
        if ($cl === null) {
            throw new JobFail('E_ENV', 'constraint ' . $from . ' not found on ' . $table);
        }
        $f = (int) $this->db->value('SELECT @@SESSION.foreign_key_checks');
        $this->db->exec('SET SESSION foreign_key_checks = 0');
        try {
            $this->db->exec('ALTER TABLE ' . JobDb::ident($table) . ' ' . ($cl[0] === 'CHECK' ? 'DROP CHECK ' : 'DROP FOREIGN KEY ') . JobDb::ident($from)
                . ', ADD CONSTRAINT ' . JobDb::ident($to) . ' ' . $cl[1]);
        } finally {
            $this->db->exec('SET SESSION foreign_key_checks = ' . $f);
        }
    }

    private function tableExists(string $name): bool
    {
        return $this->db->value('SHOW TABLES LIKE ' . $this->db->q(addcslashes($name, '_%\\'))) !== null;
    }

    /* ================================================================ swap journal and undo (SLICE-3B §4) */

    /** The restore failed after the first swap; the journal was reversed: files and tables are as before. */
    public const E_UNDONE = 'E_UNDONE';
    /** The restore failed and the undo could not finish: quarantine, old tables and the job's directory are kept. */
    public const E_UNDO_FAILED = 'E_UNDO_FAILED';

    private function journalFile(): string
    {
        return $this->dir . '/journal.ndjson';
    }

    private function quarantine(): string
    {
        return $this->pa->sub('restore-quarantine') . '/' . $this->opId;
    }

    /** Marker for the boot check: op_id of a restore whose swap has started (one stat per request when absent). */
    public static function pendingFile(): string
    {
        return dirname(Config::pluginFile()) . '/.restore-pending';
    }

    private function openSwap(): void
    {
        $p = self::pendingFile();
        if (!is_file($p)) {
            $old = umask(077);
            @file_put_contents($p, $this->opId);
            umask($old);
        }
        if (!is_file($this->dir . '/swap-open')) {
            self::writeFile($this->dir . '/swap-open', (string) time());
        }
    }

    private function closeSwap(): void
    {
        @unlink($this->dir . '/swap-open');
    }

    private function swapStarted(): bool
    {
        clearstatcache();
        return is_file($this->dir . '/swap-open') || (is_file($this->journalFile()) && (int) filesize($this->journalFile()) > 0);
    }

    private function undoPending(): bool
    {
        return is_file($this->dir . '/swap-open') || is_file($this->dir . '/undo.json');
    }

    private function journal(string $type, string $path): void
    {
        $this->journalRaw(['t' => $type, 'p' => base64_encode($path)]);
    }

    /** Write-ahead: the entry is on disk before the rename it names. @param array<string,mixed> $e */
    private function journalRaw(array $e): void
    {
        $line = JobStore::json($e) . "\n";
        $h = @fopen($this->journalFile(), 'ab');
        $ok = $h !== false && fwrite($h, $line) === strlen($line) && fflush($h);
        if ($h !== false) {
            if ($ok && function_exists('fsync')) {
                @fsync($h);
            }
            fclose($h);
        }
        if (!$ok) {
            throw new JobFail('E_ENV', 'cannot write the swap journal');
        }
    }

    /** Creates missing live directories (top-down), each journaled first. */
    private function mkdirJournaled(string $abs, int $mode): void
    {
        if (is_dir($abs)) {
            return;
        }
        $missing = [];
        for ($d = $abs; !is_dir($d) && strlen($d) > strlen($this->root); $d = dirname($d)) {
            $missing[] = $d;
        }
        foreach (array_reverse($missing) as $d) {
            $rel = ltrim(substr($d, strlen($this->root)), '/');
            $this->journal('D', $rel);
            if (!Fs::mkdir($d, $mode)) {
                throw new JobFail('E_ENV', 'cannot create a directory: ' . $rel);
            }
        }
    }

    /**
     * Reverses the journal (idempotent), then ends the job: E_UNDONE, or E_UNDO_FAILED when the undo cannot finish.
     * $cause null = found pending at the start of a tick (a crash or timeout in the swap, or an undo cut off).
     * @return never
     */
    private function failUndone(string $step, ?\Throwable $cause): void
    {
        $this->db->rollback();
        $mark = $this->dir . '/undo.json';
        $why = is_file($mark) ? json_decode((string) @file_get_contents($mark), true) : null;
        if (!is_array($why)) {
            $why = $cause === null
                ? ['step' => $step, 'code' => 'E_INTERRUPTED', 'message' => 'the previous tick ended in the middle of the swap (crash or timeout)']
                : ['step' => $step, 'code' => $cause instanceof JobFail ? $cause->errorCode : 'E_ENV',
                    'message' => Jobs::clean(($cause instanceof JobFail ? '' : get_class($cause) . ': ') . $cause->getMessage())];
            $old = umask(077);
            @file_put_contents($mark, JobStore::json($why));
            umask($old);
        }
        @unlink($this->pa->dir() . '/test-skip-boot-check'); // dev tests only (see fault())
        $last = null;
        for ($a = 0; $a < 3; $a++) {
            try {
                $this->undoOnce();
                $last = null;
                break;
            } catch (\Throwable $e) {
                $last = $e;
                usleep(500000);
            }
        }
        if ($last !== null) {
            @touch($this->dir . '/undo-failed');
            $e = new JobFail(self::E_UNDO_FAILED, 'restore failed in ' . $why['step'] . ' (' . $why['code'] . ') and the undo did not finish: '
                . Jobs::clean($last->getMessage()) . '; replaced files stay in restore-quarantine/' . $this->opId . ', old tables under nwpold_' . $this->tag . '_');
            $e->details = ['cause' => $why, 'undo' => 'failed'];
            throw $e;
        }
        $e = new JobFail(self::E_UNDONE, 'restore undone after a failure in ' . $why['step'] . ' (' . $why['code'] . ': ' . $why['message']
            . '); files and tables are as before the restore');
        $e->details = ['cause' => $why, 'undo' => 'done'];
        throw $e;
    }

    /** One pass over the journal in reverse; every step checks the current state first, so it can run again after a crash. */
    private function undoOnce(): void
    {
        $lines = is_file($this->journalFile()) ? (file($this->journalFile(), FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: []) : [];
        $q = $this->quarantine();
        $steps = 0;
        foreach (array_reverse($lines) as $line) {
            $e = json_decode((string) $line, true);
            if (!is_array($e)) {
                continue; // a torn last line: the rename it announced never started
            }
            if ($this->faultUndo && $steps++ >= 1) {
                throw new \RuntimeException('test fault in the undo'); // dev tests only (fault "undo_fail")
            }
            $t = (string) ($e['t'] ?? '');
            if ($t === 'DB') {
                $this->undoTables((array) ($e['pairs'] ?? []));
                continue;
            }
            if ($t === 'C') {
                $holder = $this->consTable((string) $e['to']);
                if ($holder !== null && $this->consTable((string) $e['from']) === null) {
                    $this->renameConstraint($holder, (string) $e['to'], (string) $e['from']);
                }
                continue;
            }
            $p = (string) base64_decode((string) ($e['p'] ?? ''), true);
            if ($p === '' || strpos('/' . $p . '/', '/../') !== false) {
                continue;
            }
            $L = $this->root . '/' . $p;
            $S = $this->dir . '/stage/' . $p;
            $Q = $q . '/' . $p;
            clearstatcache();
            if ($t === 'I' && (file_exists($L) || is_link($L)) && !file_exists($S) && !is_link($S)) {
                Fs::mkdir(dirname($S));
                if (!@rename($L, $S)) {
                    throw new \RuntimeException('cannot move a restored entry out again: ' . $p);
                }
            } elseif ($t === 'Q' && (file_exists($Q) || is_link($Q)) && !file_exists($L) && !is_link($L)) {
                if (!@rename($Q, $L)) {
                    throw new \RuntimeException('cannot put a live entry back: ' . $p);
                }
            } elseif ($t === 'D' && is_dir($L) && !is_link($L)) {
                @unlink($L . '/.DS_Store');
                @rmdir($L);
            }
        }
        @unlink($this->dir . '/swap-open');
        if (is_dir($q) && !self::hasEntries($q)) {
            Fs::rmTree($q);
        }
        if (function_exists('opcache_reset') && !Fs::disabled('opcache_reset')) {
            @opcache_reset();
        }
        wp_cache_flush();
    }

    /** The RENAME TABLE switch reversed (atomic, like the switch); the connector's own options move into the old options table first. */
    private function undoTables(array $pairs): void
    {
        $tmp = null;
        $oldOptions = null;
        $live = $this->db->wpPrefix() . 'options';
        foreach ($pairs as $p) {
            if ($tmp === null && strpos((string) $p[0], 'nwptmp_') === 0) {
                $tmp = (string) $p[0];
            }
            if ((string) $p[0] === $live) {
                $oldOptions = (string) $p[1];
            }
        }
        if ($tmp === null || $this->tableExists($tmp)) {
            return; // the switch never ran
        }
        if ($oldOptions !== null && $this->tableExists($oldOptions)) {
            $k = str_replace('_', '\\_', Config::key('')) . '\\_%';
            $o = JobDb::ident($oldOptions);
            $l = JobDb::ident($live);
            $this->db->tx(function () use ($o, $l, $k): void {
                $this->db->exec("DELETE FROM {$o} WHERE option_name LIKE '{$k}'");
                $this->db->exec("INSERT INTO {$o} (option_name, option_value, autoload) SELECT option_name, option_value, autoload FROM {$l} WHERE option_name LIKE '{$k}'");
            });
        }
        $back = [];
        foreach (array_reverse($pairs) as $p) {
            $back[] = JobDb::ident((string) $p[1]) . ' TO ' . JobDb::ident((string) $p[0]);
        }
        $this->db->exec('RENAME TABLE ' . implode(', ', $back));
        @unlink($this->pa->sub('jobs') . '/old-tables-' . $this->opId . '.php');
        wp_cache_flush();
    }

    private static function hasEntries(string $dir): bool
    {
        foreach (scandir($dir) ?: [] as $e) {
            if ($e === '.' || $e === '..' || $e === '.DS_Store') {
                continue;
            }
            $p = $dir . '/' . $e;
            if (is_link($p) || !is_dir($p) || self::hasEntries($p)) {
                return true;
            }
        }
        return false;
    }

    /** Is an undo of this restore pending (a swap cut off, or an undo begun)? */
    public static function hasPendingUndo(string $opId): bool
    {
        $d = self::jobDir($opId);
        return $d !== null && (is_file($d . '/swap-open') || is_file($d . '/undo.json'));
    }

    /** Has this restore started to change the site (the 12-hour limit must not cut a half-done swap)? */
    public static function swapBegun(string $opId): bool
    {
        $d = self::jobDir($opId);
        return $d !== null && (is_file($d . '/swap-open') || is_file($d . '/undo.json') || (int) @filesize($d . '/journal.ndjson') > 0);
    }

    private static function jobDir(string $opId): ?string
    {
        $pa = PrivateArea::current();
        if ($pa === null || preg_match('/\A[0-9a-f-]{36}\z/', $opId) !== 1) {
            return null;
        }
        clearstatcache();
        return $pa->dir() . '/jobs/' . $opId;
    }

    /**
     * Boot check (plugins_loaded): a restore whose swap was cut off is undone at the next request, without waiting for a
     * tick, when no tick holds its locks. Nothing pending = one stat of the marker in the plugin's directory.
     */
    public static function bootCheck(): void
    {
        $marker = self::pendingFile();
        if (!is_file($marker) || !JobDb::available()) {
            return;
        }
        $op = trim((string) @file_get_contents($marker));
        if (preg_match('/\A[0-9a-f-]{36}\z/', $op) !== 1) {
            @unlink($marker);
            return;
        }
        if (!self::hasPendingUndo($op)) {
            return;
        }
        $store = new WpStore();
        $trust = $store->trust();
        $pa = PrivateArea::current();
        if ($pa !== null && Config::profile() === 'dev' && is_file($pa->dir() . '/test-skip-boot-check')) {
            return; // dev tests: leave the undo to the next tick (fault "boot":false)
        }
        if ($trust === null || $pa === null || !$store->lock()) {
            return;
        }
        try {
            $db = new JobDb();
            $lock = Jobs::jobLock($db, $op);
            if (!$db->lock($lock)) {
                return;
            }
            try {
                clearstatcache();
                $job = JobStore::get($db, $op);
                if ($job === null || $job['state'] !== 'running' || $job['kind'] !== 'restore') {
                    @unlink($marker);
                    return;
                }
                if (!self::hasPendingUndo($op)) {
                    return;
                }
                try {
                    (new self($db, $job, $pa, $trust))->failUndone('swap', null);
                } catch (JobFail $e) {
                    Jobs::fail($db, $op, $e->errorCode, $e->getMessage(), $e->details);
                }
                Jobs::ended($db, $pa, $op);
            } finally {
                $db->unlock($lock);
            }
        } catch (\Throwable $e) {
            // never break the request; the next tick finishes the undo
        } finally {
            $store->unlock();
        }
    }

    /* ================================================================ dev-only fault injection (tests) */

    /** @var array<string,mixed>|null */
    private ?array $faultSpec = null;
    private bool $faultRead = false;
    /** dev tests: every undo attempt of this process fails after its first journal step (fault "undo_fail":true) */
    private bool $faultUndo = false;

    /**
     * Dev build only: <private area>/test-fault.json {"point":"swap_unit"|"after_files"|"after_db"|"post",
     * "at":<unit index, negative = from the end, "mid" = the middle unit>, "mode":"fail"|"exit", "boot":true|false,
     * "undo_fail":true|false} fires once (the file is removed): fail = an error at that point, exit = the PHP process
     * ends there without an answer (a crash; "boot":false also makes the boot check stand aside, so the next tick has to
     * undo it); undo_fail (with fail) = the undo that follows breaks after its first step, every attempt (E_UNDO_FAILED).
     * @param int|null $at index of the swap unit just done, $count units in all
     */
    private function fault(string $point, ?int $at = null, int $count = 0): void
    {
        if (Config::profile() !== 'dev') {
            return;
        }
        $f = $this->pa->dir() . '/test-fault.json';
        if (!$this->faultRead) {
            $this->faultRead = true;
            $v = is_file($f) ? json_decode((string) @file_get_contents($f), true) : null;
            $this->faultSpec = is_array($v) ? $v : null;
        }
        $s = $this->faultSpec;
        if ($s === null || ($s['point'] ?? '') !== $point) {
            return;
        }
        if ($point === 'swap_unit') {
            $want = ($s['at'] ?? 0) === 'mid' ? intdiv($count, 2) : (int) ($s['at'] ?? 0);
            if ($want < 0) {
                $want += $count;
            }
            if ($want !== $at) {
                return;
            }
        }
        $this->faultSpec = null;
        @unlink($f);
        $this->faultUndo = ($s['undo_fail'] ?? false) === true;
        if (($s['mode'] ?? 'fail') === 'exit') {
            if (($s['boot'] ?? true) === false) {
                @file_put_contents($this->pa->dir() . '/test-skip-boot-check', (string) time());
            }
            if (!headers_sent()) {
                http_response_code(500);
            }
            exit(1);
        }
        throw new JobFail('E_ENV', 'test fault at ' . $point . ($at !== null ? ' ' . $at . '/' . $count : ''));
    }
}
