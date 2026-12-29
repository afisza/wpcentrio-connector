<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Aead;
use Platform\X5f273c5d8f\Protocol\Bodies;
use Platform\X5f273c5d8f\Protocol\Bytes;
use Platform\X5f273c5d8f\Protocol\Manifest;
use Platform\X5f273c5d8f\Protocol\SetRoot;
use Platform\X5f273c5d8f\Protocol\SqlDump;
use Platform\X5f273c5d8f\Protocol\Storage;

/**
 * backup.run in ticks (SLICE-3 §2–§3; format: packages/protocol README "Interface changes (slice 3)").
 * Phases: inventory (walk ABSPATH, one directory per unit, at most INVENTORY_SLICE of its entries — a flat uploads
 * directory can hold tens of thousands; the name cursor of a directory listed in slices is kept in its row's `chunks`
 * column, unused for directories otherwise) → files (chunks of 4 MiB; small files one chunk each;
 * incremental: same path, size, mtime and mode as the previous set reuse its chunks) → db (per table: schema, then
 * primary-key ranges of ≈ 1 MiB SQL, the previous set's range bounds reused; LIMIT/OFFSET without a primary key)
 * → manifest (NDJSON lines from the job rows) → finalize (set_root, manifest parts, uploads, set root object).
 * Chunk records are appended to jobs/<op>/spool.bin; at ≥ 4 MiB the spool becomes a pack "o/<sha256>" and waits
 * for upload (one object per unit, uploads first, so at most a few packs sit on disk). Pull mode (default): an object
 * is uploaded once a job.tick brought its URL; with BACKLOG objects waiting, the job stops producing and the tick ends
 * (the answer lists them in uploads_needed); the set root is written only when every pack and part is uploaded.
 */
final class BackupJob extends Job
{
    public const PACK_BYTES = 4194304;
    public const RANGE_SQL = 1048576;
    public const BOUND_SQL_MAX = 4194304;
    public const SMALL_UNIT_BYTES = 4194304;
    /** Entries of one directory listed per unit (memory: about 1 KiB per entry while its rows are built). */
    public const INVENTORY_SLICE = 2000;
    public const MEDIA = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'heic', 'mp4', 'm4v', 'mov', 'webm', 'mp3', 'm4a', 'ogg',
        'zip', 'gz', 'tgz', 'bz2', 'xz', '7z', 'rar', 'woff', 'woff2', 'pdf', 'jar', 'docx', 'xlsx', 'pptx'];
    private const BINARY_TYPES = ['binary', 'varbinary', 'tinyblob', 'blob', 'mediumblob', 'longblob', 'bit', 'geometry', 'point',
        'linestring', 'polygon', 'multipoint', 'multilinestring', 'multipolygon', 'geometrycollection', 'geomcollection'];

    private string $dek = '';
    private string $chunkKey = '';
    private int $setNo;
    private ?string $prevOp;
    /** @var string[] */
    private array $exclude;
    private ?string $privateRel = null;

    /** @param array<string,mixed> $job */
    public function __construct(JobDb $db, array $job, PrivateArea $pa, Trust $trust)
    {
        parent::__construct($db, $job, $pa, $trust);
        $this->setNo = (int) $job['set_no'];
        $this->prevOp = isset($this->cur['prev_op']) && is_string($this->cur['prev_op']) ? $this->cur['prev_op'] : null;
        $this->exclude = array_values((array) $this->params['exclude']);
        $this->cpuPct = (int) $this->params['cpu_limit_pct'];
        $real = realpath($pa->dir());
        $rootReal = realpath($this->root);
        if ($real !== false && $rootReal !== false && strpos($real . '/', $rootReal . '/') === 0) {
            $this->privateRel = ltrim(substr($real, strlen($rootReal)), '/');
        }
    }

    /**
     * New job row (called by the backup.run executor inside the command).
     * @param array<string,mixed> $params parsed body
     * @return array<string,mixed> job row
     */
    public static function create(JobDb $db, PrivateArea $pa, string $opId, array $params, ?string $prevOp, int $now, array $cmd): array
    {
        $dek = random_bytes(32);
        $dir = $pa->sub('jobs') . '/' . $opId;
        Fs::mkdir($dir);
        if (!Fs::writeRecord($dir . '/dek.php', ['dek' => base64_encode($dek)])) {
            throw new Refuse('E_ENV', 'cannot write the private area');
        }
        self::chunkKeyOf($pa);
        $sealed = Bytes::b64u(\Platform\X5f273c5d8f\Protocol\Crypto::boxSeal($dek, Bytes::fromB64u((string) $params['org_pub'])));
        $files = (bool) $params['scope']['files'];
        $job = [
            'op_id' => $opId, 'kind' => 'backup', 'phase' => $files ? 'inventory' : 'db', 'prefix' => $params['storage']['prefix'],
            'set_no' => $params['set_no'], 'prev_set_no' => $params['prev_set_no'], 'params' => $params, 'started_at' => $now,
            'cur' => [
                'cmd' => $cmd, 'prev_op' => $prevOp, 'created_at' => gmdate('Y-m-d\TH:i:s\Z', $now), 'sealed_dek' => $sealed,
                'spool_len' => 0, 'pack_seq' => 1, 'inv_init' => false, 'db_init' => false,
                'man' => ['sec' => 'h', 'last' => 0, 'len' => 0], 'fin' => ['sum' => null, 'off' => 0, 'part' => 0],
                'stats' => ['files' => 0, 'bytes' => 0, 'reused_files' => 0, 'new_chunks' => 0, 'tables' => 0, 'rows' => 0,
                    'bytes_up' => 0, 'objects_up' => 0, 'objects_existing' => 0, 'skipped' => 0],
            ],
        ];
        JobStore::insert($db, $job);
        return $job;
    }

    /** Per-site chunk key (HMAC key of chunk ids; never leaves the site). */
    public static function chunkKeyOf(PrivateArea $pa): string
    {
        $f = $pa->dir() . '/backup-key.php';
        $r = Fs::readRecord($f);
        $k = is_array($r) && is_string($r['k'] ?? null) ? base64_decode($r['k'], true) : false;
        if (is_string($k) && strlen($k) === 32) {
            return $k;
        }
        $k = random_bytes(32);
        if (!Fs::writeRecord($f, ['k' => base64_encode($k)])) {
            throw new Refuse('E_ENV', 'cannot write the private area');
        }
        return $k;
    }

    protected function resume(): void
    {
        $r = Fs::readRecord($this->dir . '/dek.php');
        $dek = is_array($r) ? base64_decode((string) ($r['dek'] ?? ''), true) : false;
        if (!is_string($dek) || strlen($dek) !== 32) {
            throw new JobFail('E_ENV', 'set key lost (private area)');
        }
        $this->dek = $dek;
        $this->chunkKey = self::chunkKeyOf($this->pa);
        Fs::mkdir($this->dir . '/o');
        $spool = $this->dir . '/spool.bin';
        // A pack committed but not yet renamed (kill between commit and rename): finish the rename.
        foreach ($this->pendingObjects(50) as $o) {
            $hex = substr((string) $o['name'], 2);
            if ($o['kind'] === 'p' && !is_file($this->objectFile($hex))) {
                if (is_file($spool) && hash_file('sha256', $spool) === $hex) {
                    rename($spool, $this->objectFile($hex));
                } else {
                    throw new JobFail('E_ENV', 'pack lost before upload: ' . $o['name']);
                }
            }
        }
        self::cut($spool, (int) $this->cur['spool_len']);
        if ($this->job['phase'] === 'manifest') {
            self::cut($this->dir . '/manifest.ndjson', (int) $this->cur['man']['len']);
        }
        if (!$this->cur['inv_init']) {
            $this->db->tx(function (): void {
                $this->db->exec('INSERT IGNORE INTO ' . $this->db->t('job_files') . ' (op_id, path_hash, path, kind) VALUES ('
                    . $this->db->q($this->opId) . ',' . $this->db->q(sha1('')) . ",'','d')");
                $this->cur['inv_init'] = true;
                $this->save($this->job['phase']);
            });
        }
    }

    protected function unit(): bool
    {
        // Uploads first: keeps at most a few packs on disk.
        $pending = $this->pendingObjects(self::BACKLOG + 1);
        foreach ($pending as $o) {
            $g = $this->grantFor((string) $o['name'], 'up');
            if ($g !== null) {
                $this->upload($o, $g === [] ? null : $g);
                return true;
            }
        }
        if (count($pending) > self::BACKLOG) {
            return false; // pull mode: wait for the URLs of the next job.tick
        }
        switch ($this->job['phase']) {
            case 'inventory':
                return $this->inventory();
            case 'files':
                return $this->files();
            case 'db':
                return $this->dbUnit();
            case 'manifest':
                return $this->manifest();
            case 'finalize':
                return $this->finalize();
        }
        throw new JobFail('E_ENV', 'unknown phase');
    }

    public function progress(): array
    {
        $ph = (string) $this->job['phase'];
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        switch ($ph) {
            case 'inventory':
                $r = $this->db->row("SELECT SUM(walked) AS d, COUNT(*) AS n FROM {$f} WHERE op_id = {$op} AND kind = 'd'");
                return ['done' => (int) ($r['d'] ?? 0), 'phase' => $ph, 'total' => (int) ($r['n'] ?? 0)];
            case 'files':
                $r = $this->db->row("SELECT SUM(CASE WHEN state > 0 THEN size ELSE done_bytes END) AS d, SUM(size) AS n FROM {$f} WHERE op_id = {$op} AND kind = 'f'");
                return ['done' => (int) ($r['d'] ?? 0), 'phase' => $ph, 'total' => (int) ($r['n'] ?? 0)];
            case 'db':
                $r = $this->db->row('SELECT SUM(state = 2) AS d, COUNT(*) AS n FROM ' . $this->db->t('job_tables') . " WHERE op_id = {$op}");
                return ['done' => (int) ($r['d'] ?? 0), 'phase' => $ph, 'total' => (int) ($r['n'] ?? 0)];
            case 'manifest':
                return ['done' => array_search($this->cur['man']['sec'], ['h', 'c', 'f', 't', 'end'], true) ?: 0, 'phase' => $ph, 'total' => 4];
            default:
                $r = $this->db->row('SELECT SUM(state) AS d, COUNT(*) AS n FROM ' . $this->db->t('job_objects') . " WHERE op_id = {$op}");
                return ['done' => (int) ($r['d'] ?? 0), 'phase' => $ph, 'total' => (int) ($r['n'] ?? 0)];
        }
    }

    protected function result(): array
    {
        $s = $this->cur['stats'];
        $sum = $this->cur['fin']['sum'];
        return [
            'set_no' => $this->setNo, 'set_root' => $sum['set_root'], 'prev_set_no' => $this->job['prev_set_no'],
            'root_name' => Storage::rootName($this->setNo), 'dek_sets' => $sum['dek_sets'],
            'objects' => (int) $s['objects_up'] + (int) $s['objects_existing'], 'bytes_up' => (int) $s['bytes_up'],
            'files' => (int) $sum['files'], 'bytes' => (int) $sum['bytes'], 'tables' => (int) $sum['tables'], 'rows' => (int) $sum['rows'],
            'reused_files' => (int) $s['reused_files'], 'new_chunks' => (int) $s['new_chunks'], 'skipped' => (int) $s['skipped'],
            'ticks' => (int) $this->job['ticks'] + 1,
        ];
    }

    /* ================================================================ uploads */

    /**
     * @param array<string,mixed> $o
     * @param array<string,mixed>|null $pull URL entry of a job.tick (null: push mode)
     */
    private function upload(array $o, ?array $pull): void
    {
        $name = (string) $o['name'];
        $file = $o['kind'] === 'r' ? $this->dir . '/root.json' : $this->objectFile(substr($name, 2));
        try {
            $how = $this->client()->upload($name, $file, (string) $o['sha256'], (int) $o['size'], $this->left(), $pull);
        } catch (JobFail $e) {
            $this->db->exec('UPDATE ' . $this->db->t('job_objects') . ' SET tries = tries + 1 WHERE id = ' . (int) $o['id']);
            if ($pull !== null) {
                $this->transfers()->forget($name); // asked for again in the next answer
            }
            throw $e;
        }
        if ($pull !== null) {
            $this->transfers()->forget($name);
        }
        $this->db->tx(function () use ($o, $how): void {
            $this->db->exec('UPDATE ' . $this->db->t('job_objects') . ' SET state = 1 WHERE id = ' . (int) $o['id']);
            if ($how === 'uploaded') {
                $this->cur['stats']['bytes_up'] += (int) $o['size'];
                $this->cur['stats']['objects_up']++;
            } else {
                $this->cur['stats']['objects_existing']++;
            }
            $this->save($this->job['phase']);
        });
        if ($o['kind'] !== 'r') {
            @unlink($file);
        }
    }

    /* ================================================================ inventory */

    private function inventory(): bool
    {
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        $row = $this->db->row("SELECT id, path, chunks FROM {$f} WHERE op_id = {$op} AND kind = 'd' AND walked = 0 ORDER BY id LIMIT 1");
        if ($row === null) {
            $this->db->tx(function (): void {
                $this->save('files');
            });
            return true;
        }
        $rel = (string) $row['path'];
        $abs = $rel === '' ? $this->root : $this->root . '/' . $rel;
        $list = is_link($abs) ? false : @scandir($abs);
        // entries up to this name (byte order) were listed by an earlier unit
        $c = $row['chunks'] === null ? null : json_decode((string) $row['chunks'], true);
        $after = is_array($c) && is_string($c['after'] ?? null) ? base64_decode($c['after'], true) : false;
        $after = is_string($after) ? $after : null;
        $rows = [];
        $more = false;
        $lastName = null;
        if ($list !== false) {
            sort($list, SORT_STRING);
            $n = 0;
            foreach ($list as $e) {
                if ($e === '.' || $e === '..' || ($after !== null && strcmp($e, $after) <= 0)) {
                    continue;
                }
                if ($n >= self::INVENTORY_SLICE) {
                    $more = true;
                    break;
                }
                $n++;
                $lastName = $e;
                $r = $rel === '' ? $e : $rel . '/' . $e;
                if ($this->skipPath($r)) {
                    continue;
                }
                $p = $abs . '/' . $e;
                $st = @lstat($p);
                if (!Manifest::isPath($r)) {
                    $rows[] = $this->fileRow($r, 'x', null, 'name');
                } elseif ($st === false) {
                    $rows[] = $this->fileRow($r, 'x', null, 'vanished');
                } elseif (is_link($p)) {
                    $rows[] = $this->fileRow($r, 'l', null, null);
                } elseif (is_dir($p)) {
                    $rows[] = $this->fileRow($r, 'd', $st, null);
                } elseif (is_file($p)) {
                    $rows[] = $this->fileRow($r, is_readable($p) ? 'f' : 'x', $st, is_readable($p) ? null : 'unreadable');
                }
            }
        }
        $this->db->tx(function () use ($f, $rows, $row, $list, $more, $lastName, $after): void {
            $this->db->insertMany($f, $rows, true);
            if ($more) {
                $this->db->exec("UPDATE {$f} SET chunks = " . $this->db->q(JobStore::json(['after' => base64_encode((string) $lastName)]))
                    . ' WHERE id = ' . (int) $row['id']);
            } else {
                // unreadable: skipped as a whole, unless earlier slices were listed (their entries stay)
                $this->db->exec("UPDATE {$f} SET walked = 1, chunks = NULL" . ($list === false && $row['path'] !== '' && $after === null
                    ? ", kind = 'x', why = 'unreadable'" : '') . ' WHERE id = ' . (int) $row['id']);
            }
            $this->save('inventory');
        });
        return true;
    }

    private function skipPath(string $rel): bool
    {
        if ($this->privateRel !== null && ($rel === $this->privateRel || strpos($rel . '/', $this->privateRel . '/') === 0)) {
            return true;
        }
        foreach ($this->exclude as $pat) {
            if (Bodies::matchesPattern($rel, $pat)) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string,mixed>|false|null $st @return array<string,string> */
    private function fileRow(string $rel, string $kind, $st, ?string $why): array
    {
        return [
            'op_id' => $this->db->q($this->opId), 'path_hash' => $this->db->q(sha1($rel)), 'path' => $this->db->bin($rel),
            'kind' => $this->db->q($kind), 'size' => (string) (is_array($st) && $kind === 'f' ? (int) $st['size'] : 0),
            'mtime' => (string) (is_array($st) ? (int) $st['mtime'] : 0), 'mode' => (string) (is_array($st) ? (int) $st['mode'] : 0),
            'why' => $this->db->q($why),
        ];
    }

    /* ================================================================ files */

    private function files(): bool
    {
        $f = $this->db->t('job_files');
        $op = $this->db->q($this->opId);
        $rows = $this->db->rows("SELECT id, path, path_hash, size, mtime, mode, done_bytes, chunks FROM {$f} WHERE op_id = {$op} AND kind = 'f' AND state = 0 ORDER BY id LIMIT 100");
        if ($rows === []) {
            if (!empty($this->params['scope']['db'])) {
                $this->db->tx(function (): void {
                    $this->save('db');
                });
            } else {
                $this->toManifest();
            }
            return true;
        }
        $prev = [];
        if ($this->prevOp !== null) {
            $hs = [];
            foreach ($rows as $r) {
                if ((int) $r['done_bytes'] === 0) {
                    $hs[] = $this->db->q((string) $r['path_hash']);
                }
            }
            if ($hs !== []) {
                foreach ($this->db->rows("SELECT path_hash, size, mtime, mode, chunks FROM {$f} WHERE op_id = " . $this->db->q($this->prevOp)
                    . " AND kind = 'f' AND state IN (1,2) AND path_hash IN (" . implode(',', $hs) . ')') as $p) {
                    $prev[$p['path_hash']] = $p;
                }
            }
        }
        $t0 = microtime(true);
        $buf = '';
        $spoolLen = (int) $this->cur['spool_len'];
        $updates = [];
        $newChunks = [];
        $copyChunks = [];
        $local = [];
        $read = 0;
        foreach ($rows as $r) {
            $rel = (string) $r['path'];
            $abs = $this->root . '/' . $rel;
            $done = (int) $r['done_bytes'];
            $chunks = $r['chunks'] === null ? [] : (array) json_decode((string) $r['chunks'], true);
            $size = (int) $r['size'];
            $mtime = (int) $r['mtime'];
            $mode = (int) $r['mode'];
            if ($done === 0) {
                clearstatcache(true, $abs);
                $st = @lstat($abs);
                if ($st === false || !is_file($abs) || is_link($abs)) {
                    $updates[] = ['id' => (int) $r['id'], 'kind' => 'x', 'why' => 'vanished', 'state' => 3];
                    $this->cur['stats']['skipped']++;
                    continue;
                }
                [$size, $mtime, $mode] = [(int) $st['size'], (int) $st['mtime'], (int) $st['mode']];
                $p = $prev[$r['path_hash']] ?? null;
                if ($p !== null && (int) $p['size'] === $size && (int) $p['mtime'] === $mtime && (int) $p['mode'] === $mode) {
                    $ids = (array) json_decode((string) $p['chunks'], true);
                    foreach ($ids as $id) {
                        $copyChunks[$id] = true;
                    }
                    $updates[] = ['id' => (int) $r['id'], 'state' => 2, 'size' => $size, 'mtime' => $mtime, 'mode' => $mode, 'done' => $size, 'chunks' => $ids];
                    $this->cur['stats']['reused_files']++;
                    $this->cur['stats']['files']++;
                    $this->cur['stats']['bytes'] += $size;
                    continue;
                }
                if ($size === 0) {
                    $updates[] = ['id' => (int) $r['id'], 'state' => 1, 'size' => 0, 'mtime' => $mtime, 'mode' => $mode, 'done' => 0, 'chunks' => []];
                    $this->cur['stats']['files']++;
                    continue;
                }
            }
            $len = min(Aead::CHUNK_BYTES, $size - $done);
            $data = self::readAt($abs, $done, $len);
            if ($data === null) {
                $updates[] = ['id' => (int) $r['id'], 'kind' => 'x', 'why' => 'vanished', 'state' => 3];
                $this->cur['stats']['skipped']++;
                continue;
            }
            $id = bin2hex(Aead::chunkId($this->chunkKey, $data));
            if (!isset($local[$id]) && !$this->haveChunk($id, $copyChunks)) {
                $ext = strtolower(pathinfo($rel, PATHINFO_EXTENSION));
                $rec = Aead::seal($this->dek, $this->trust->siteId, $this->setNo, Aead::chunkName($id), $data, !in_array($ext, self::MEDIA, true));
                $newChunks[] = [$id, $spoolLen + strlen($buf), strlen($rec), self::sha($rec)];
                $local[$id] = true;
                $buf .= $rec;
            }
            $read += $len;
            unset($data);
            $chunks[] = $id;
            $done += $len;
            $state = $done >= $size ? 1 : 0;
            $updates[] = ['id' => (int) $r['id'], 'state' => $state, 'size' => $size, 'mtime' => $mtime, 'mode' => $mode, 'done' => $done, 'chunks' => $chunks];
            if ($state === 1) {
                $this->cur['stats']['files']++;
                $this->cur['stats']['bytes'] += $size;
            }
            if ($read >= self::SMALL_UNIT_BYTES || strlen($buf) >= self::PACK_BYTES || microtime(true) - $t0 > 2.0) {
                break;
            }
        }
        if ($buf !== '') {
            $spoolLen = self::append($this->dir . '/spool.bin', $buf, $spoolLen);
        }
        unset($buf);
        $this->db->tx(function () use ($f, $updates, $newChunks, $copyChunks, $spoolLen): void {
            $this->insertChunks($newChunks);
            $this->copyChunks(array_keys($copyChunks));
            foreach ($updates as $u) {
                $set = ['state = ' . (int) $u['state']];
                if (isset($u['kind'])) {
                    $set[] = 'kind = ' . $this->db->q($u['kind']);
                    $set[] = 'why = ' . $this->db->q($u['why']);
                } else {
                    $set[] = 'size = ' . (int) $u['size'];
                    $set[] = 'mtime = ' . (int) $u['mtime'];
                    $set[] = 'mode = ' . (int) $u['mode'];
                    $set[] = 'done_bytes = ' . (int) $u['done'];
                    $set[] = 'chunks = ' . $this->db->q(JobStore::json(array_values($u['chunks'])));
                }
                $this->db->exec("UPDATE {$f} SET " . implode(', ', $set) . ' WHERE id = ' . (int) $u['id']);
            }
            $this->cur['spool_len'] = $spoolLen;
            $this->cur['stats']['new_chunks'] += count($newChunks);
            $this->save('files');
        });
        if ($spoolLen >= self::PACK_BYTES) {
            $this->sealPack();
        }
        return true;
    }

    private static function readAt(string $file, int $off, int $len): ?string
    {
        $h = @fopen($file, 'rb');
        if ($h === false) {
            return null;
        }
        if ($off > 0 && fseek($h, $off) !== 0) {
            fclose($h);
            return null;
        }
        $out = '';
        while (strlen($out) < $len && !feof($h)) {
            $b = fread($h, $len - strlen($out));
            if ($b === false || $b === '') {
                break;
            }
            $out .= $b;
        }
        fclose($h);
        return strlen($out) === $len ? $out : null;
    }

    /**
     * Is the chunk already in this set (current rows) or reusable from the previous set? A reusable chunk is
     * added to $copy (its row is copied into this job in the unit's transaction).
     * @param array<string,bool> $copy
     */
    private function haveChunk(string $id, array &$copy): bool
    {
        if (isset($copy[$id])) {
            return true;
        }
        $c = $this->db->t('job_chunks');
        if ($this->db->value("SELECT 1 FROM {$c} WHERE op_id = " . $this->db->q($this->opId) . ' AND chunk_id = ' . $this->db->q($id)) !== null) {
            return true;
        }
        if ($this->prevOp !== null && $this->db->value("SELECT 1 FROM {$c} WHERE op_id = " . $this->db->q($this->prevOp) . " AND object <> '' AND chunk_id = "
            . $this->db->q($id)) !== null) {
            $copy[$id] = true;
            return true;
        }
        return false;
    }

    /** @param array<int,array{0:string,1:int,2:int,3:string}> $chunks [id, off, len, rec sha hex] in the current spool */
    private function insertChunks(array $chunks): void
    {
        $rows = [];
        foreach ($chunks as [$id, $off, $len, $h]) {
            $rows[] = ['op_id' => $this->db->q($this->opId), 'chunk_id' => $this->db->q($id), 'object' => "''",
                'pack_seq' => (string) (int) $this->cur['pack_seq'], 'off' => (string) $off, 'len' => (string) $len,
                'rec_hash' => $this->db->q($h), 'dek_set' => (string) $this->setNo];
        }
        $this->db->insertMany($this->db->t('job_chunks'), $rows);
    }

    /** @param string[] $ids chunk ids of the previous set to copy into this set's index */
    private function copyChunks(array $ids): void
    {
        if ($ids === [] || $this->prevOp === null) {
            return;
        }
        $c = $this->db->t('job_chunks');
        foreach (array_chunk($ids, 500) as $part) {
            $in = implode(',', array_map([$this->db, 'q'], $part));
            $this->db->exec("INSERT IGNORE INTO {$c} (op_id, chunk_id, object, pack_seq, off, len, rec_hash, dek_set) SELECT "
                . $this->db->q($this->opId) . ", chunk_id, object, 0, off, len, rec_hash, dek_set FROM {$c} WHERE op_id = "
                . $this->db->q($this->prevOp) . " AND object <> '' AND chunk_id IN ({$in})");
        }
    }

    /** Store one data chunk (schema or range SQL): new record into the spool, or dedup. @return array{0:string,1:string} [id, record or ''] */
    private function chunk(string $data, array &$copy): array
    {
        $id = bin2hex(Aead::chunkId($this->chunkKey, $data));
        if ($this->haveChunk($id, $copy)) {
            return [$id, ''];
        }
        return [$id, Aead::seal($this->dek, $this->trust->siteId, $this->setNo, Aead::chunkName($id), $data, true)];
    }

    /** Spool → pack object (commit first, then rename; resume() finishes an interrupted rename). */
    private function sealPack(): void
    {
        $len = (int) $this->cur['spool_len'];
        if ($len === 0) {
            return;
        }
        $spool = $this->dir . '/spool.bin';
        clearstatcache(true, $spool);
        if ((int) @filesize($spool) !== $len) {
            throw new JobFail('E_ENV', 'spool length differs from the cursor');
        }
        $hex = (string) hash_file('sha256', $spool); // streamed: the spool (4–8 MiB) is not read into memory
        $this->db->tx(function () use ($hex, $len): void {
            $this->db->exec('UPDATE ' . $this->db->t('job_chunks') . ' SET object = ' . $this->db->q($hex) . ' WHERE op_id = ' . $this->db->q($this->opId)
                . " AND object = '' AND pack_seq = " . (int) $this->cur['pack_seq']);
            $this->db->exec('INSERT INTO ' . $this->db->t('job_objects') . ' (op_id, name, kind, size, sha256) VALUES (' . $this->db->q($this->opId) . ','
                . $this->db->q(Storage::objectName($hex)) . ",'p'," . $len . ',' . $this->db->q($hex) . ')');
            $this->cur['pack_seq'] = (int) $this->cur['pack_seq'] + 1;
            $this->cur['spool_len'] = 0;
            $this->save($this->job['phase']);
        });
        if (!@rename($spool, $this->objectFile($hex))) {
            throw new JobFail('E_ENV', 'cannot move the pack', true);
        }
    }

    /* ================================================================ database */

    private function dbUnit(): bool
    {
        if (!$this->cur['db_init']) {
            $this->listTables();
            return true;
        }
        $tt = $this->db->t('job_tables');
        $t = $this->db->row("SELECT * FROM {$tt} WHERE op_id = " . $this->db->q($this->opId) . ' AND state < 2 ORDER BY ord LIMIT 1');
        if ($t === null) {
            $this->toManifest();
            return true;
        }
        $name = (string) $t['name'];
        $copy = [];
        if ((int) $t['state'] === 0) {
            $create = $this->db->row('SHOW CREATE TABLE ' . JobDb::ident($name));
            $sql = SqlDump::schema((string) ($create['Create Table'] ?? ''));
            SqlDump::checkCreate($sql, $name);
            [$id, $rec] = $this->chunk($sql, $copy);
            $this->commitDbChunk($rec, $id, $copy, "UPDATE {$tt} SET state = 1, schema_chunk = " . $this->db->q($id) . ' WHERE id = ' . (int) $t['id']);
            return true;
        }
        $cols = (array) json_decode((string) $t['cols'], true);
        $names = array_map(static function ($c) { return (string) $c[0]; }, $cols);
        $bins = array_map(static function ($c) { return (bool) $c[1]; }, $cols);
        $pk = (array) json_decode((string) $t['pk'], true);
        $tc = $t['cur'] === null ? ['last' => null, 'bi' => 0, 'off' => 0] : (array) json_decode((string) $t['cur'], true);
        $bj = (array) json_decode((string) $t['bounds'], true);
        $prevBounds = (array) ($bj['prev'] ?? []);
        $where = [];
        if ($name === $this->db->wpPrefix() . 'options') {
            $k = str_replace('_', '\\_', Config::key(''));
            $where[] = "option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%' AND option_name NOT LIKE '{$k}\\_%'";
        }
        $colList = implode(',', array_map([JobDb::class, 'ident'], $names));
        $bound = null;
        if ($pk !== []) {
            $pkList = '(' . implode(',', array_map([JobDb::class, 'ident'], $pk)) . ')';
            if ($tc['last'] !== null) {
                $where[] = $pkList . ' > (' . implode(',', array_map([$this->db, 'q'], (array) $tc['last'])) . ')';
            }
            $bound = $prevBounds[(int) $tc['bi']] ?? null;
            if ($bound !== null) {
                $where[] = $pkList . ' <= (' . implode(',', array_map([$this->db, 'q'], (array) $bound)) . ')';
            }
            $limit = $bound !== null ? 50000 : 20000;
            $sql = "SELECT {$colList} FROM " . JobDb::ident($name) . ($where !== [] ? ' WHERE ' . implode(' AND ', $where) : '')
                . ' ORDER BY ' . implode(',', array_map([JobDb::class, 'ident'], $pk)) . ' LIMIT ' . $limit;
        } else {
            $limit = 5000;
            $sql = "SELECT {$colList} FROM " . JobDb::ident($name) . ($where !== [] ? ' WHERE ' . implode(' AND ', $where) : '')
                . ' LIMIT ' . (int) $tc['off'] . ', ' . $limit;
        }
        $pkIdx = [];
        foreach ($pk as $c) {
            $pkIdx[] = (int) array_search($c, $names, true);
        }
        $max = $bound !== null ? self::BOUND_SQL_MAX : self::RANGE_SQL;
        $res = $this->db->stream($sql);
        $rows = [];
        $size = 0;
        $last = null;
        $early = false;
        while (($row = $res->fetch_row()) !== null) {
            $rows[] = $row;
            foreach ($row as $i => $v) {
                $size += $v === null ? 5 : ($bins[$i] ? 2 * strlen((string) $v) + 3 : strlen((string) $v) + 3);
            }
            if ($pkIdx !== []) {
                $last = [];
                foreach ($pkIdx as $i) {
                    $last[] = $row[$i];
                }
            }
            if ($size >= $max) {
                $early = true;
                break;
            }
        }
        $res->free();
        $n = count($rows);
        $early = $early || $n >= $limit;
        if ($n === 0) {
            if ($bound !== null) {
                // The rows of this previous range are gone: skip the bound.
                $tc = ['last' => $bound, 'bi' => (int) $tc['bi'] + 1, 'off' => 0];
                $this->db->tx(function () use ($tt, $t, $tc): void {
                    $this->db->exec("UPDATE {$tt} SET cur = " . $this->db->q(JobStore::json($tc)) . ' WHERE id = ' . (int) $t['id']);
                    $this->save('db');
                });
                return true;
            }
            $this->db->tx(function () use ($tt, $t): void {
                $this->db->exec("UPDATE {$tt} SET state = 2 WHERE id = " . (int) $t['id']);
                $this->cur['stats']['tables']++;
                $this->cur['stats']['rows'] += (int) $t['nrows'];
                $this->save('db');
            });
            return true;
        }
        $sqlText = SqlDump::rows($name, $names, $bins, $rows);
        unset($rows);
        [$id, $rec] = $this->chunk($sqlText, $copy);
        unset($sqlText);
        $ranges = (array) json_decode((string) $t['ranges'], true);
        $ranges[] = [$n, $id];
        $bounds = (array) json_decode((string) $t['bounds'], true);
        $bounds['mine'][] = $last;
        $tc = ['last' => $last, 'bi' => (int) $tc['bi'] + ($bound !== null && !$early ? 1 : 0), 'off' => (int) $tc['off'] + $n];
        $this->commitDbChunk($rec, $id, $copy, "UPDATE {$tt} SET ranges = " . $this->db->q(JobStore::json($ranges)) . ', bounds = '
            . $this->db->q(JobStore::json($bounds)) . ', cur = ' . $this->db->q(JobStore::json($tc)) . ', nrows = nrows + ' . $n . ' WHERE id = ' . (int) $t['id']);
        return true;
    }

    /** @param array<string,bool> $copy */
    private function commitDbChunk(string $rec, string $id, array $copy, string $update): void
    {
        $spoolLen = (int) $this->cur['spool_len'];
        $new = [];
        if ($rec !== '') {
            $new[] = [$id, $spoolLen, strlen($rec), self::sha($rec)];
            $spoolLen = self::append($this->dir . '/spool.bin', $rec, $spoolLen);
        }
        $this->db->tx(function () use ($new, $copy, $update, $spoolLen): void {
            $this->insertChunks($new);
            $this->copyChunks(array_keys($copy));
            $this->db->exec($update);
            $this->cur['spool_len'] = $spoolLen;
            $this->cur['stats']['new_chunks'] += count($new);
            $this->save('db');
        });
        if ($spoolLen >= self::PACK_BYTES) {
            $this->sealPack();
        }
    }

    private function listTables(): void
    {
        $pre = $this->db->wpPrefix();
        $own = $pre . Config::key('') . '_';
        $rows = [];
        $ord = 0;
        $prevBounds = [];
        if ($this->prevOp !== null) {
            foreach ($this->db->rows('SELECT name, pk, bounds FROM ' . $this->db->t('job_tables') . ' WHERE op_id = ' . $this->db->q($this->prevOp)) as $p) {
                $b = (array) json_decode((string) $p['bounds'], true);
                $prevBounds[$p['name']] = [(string) $p['pk'], (array) ($b['mine'] ?? [])];
            }
        }
        $names = [];
        foreach ($this->db->rows("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'") as $r) {
            $n = (string) array_values($r)[0];
            if (strncmp($n, $pre, strlen($pre)) === 0 && strncmp($n, $own, strlen($own)) !== 0 && preg_match('/\A[A-Za-z0-9_$]{1,64}\z/', $n) === 1) {
                $names[] = $n;
            }
        }
        sort($names, SORT_STRING);
        foreach ($names as $n) {
            $eng = (string) $this->db->value('SELECT ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ' . $this->db->q($n));
            $cols = [];
            foreach ($this->db->rows('SELECT COLUMN_NAME AS c, DATA_TYPE AS t, EXTRA AS e FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '
                . $this->db->q($n) . ' ORDER BY ORDINAL_POSITION') as $c) {
                if (SqlDump::isGeneratedColumn((string) $c['e'])) {
                    continue;
                }
                $cols[] = [(string) $c['c'], in_array(strtolower((string) $c['t']), self::BINARY_TYPES, true)];
            }
            $pk = [];
            foreach ($this->db->rows('SELECT COLUMN_NAME AS c FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = '
                . $this->db->q($n) . " AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX") as $c) {
                $pk[] = (string) $c['c'];
            }
            if ($cols === []) {
                continue;
            }
            $rows[] = [
                'op_id' => $this->db->q($this->opId), 'ord' => (string) $ord++, 'name' => $this->db->q($n), 'engine' => $this->db->q($eng),
                'cols' => $this->db->q(JobStore::json($cols)), 'pk' => $this->db->q(JobStore::json($pk)), 'ranges' => "'[]'",
                // Range bounds of the previous set are reused only for the same primary key (same SQL → same chunk).
                'bounds' => $this->db->q(JobStore::json(['prev' => isset($prevBounds[$n]) && $prevBounds[$n][0] === JobStore::json($pk) && $pk !== []
                    ? $prevBounds[$n][1] : [], 'mine' => []])),
            ];
        }
        $this->db->tx(function () use ($rows): void {
            $this->db->insertMany($this->db->t('job_tables'), $rows);
            $this->cur['db_init'] = true;
            $this->save('db');
        });
    }

    /* ================================================================ manifest */

    private function toManifest(): void
    {
        $this->sealPack();
        $this->db->tx(function (): void {
            $this->cur['man'] = ['sec' => 'h', 'last' => 0, 'len' => 0];
            $this->save('manifest');
        });
        self::cut($this->dir . '/manifest.ndjson', 0);
    }

    private function manifest(): bool
    {
        $m = $this->cur['man'];
        $op = $this->db->q($this->opId);
        $text = '';
        switch ($m['sec']) {
            case 'h':
                $text = Manifest::header($this->trust->siteId, $this->setNo, $this->job['prev_set_no'],
                    ['db' => (bool) $this->params['scope']['db'], 'files' => (bool) $this->params['scope']['files']], $this->exclude, $this->db->wpPrefix());
                $m = ['sec' => 'c', 'last' => 0];
                break;
            case 'c':
                $rows = $this->db->rows('SELECT id, chunk_id, object, off, len, rec_hash, dek_set FROM ' . $this->db->t('job_chunks')
                    . " WHERE op_id = {$op} AND id > " . (int) $m['last'] . ' ORDER BY id LIMIT 5000');
                foreach ($rows as $r) {
                    if ($r['object'] === '') {
                        throw new JobFail('E_ENV', 'chunk without a pack');
                    }
                    $text .= Manifest::chunk((string) $r['chunk_id'], (string) $r['object'], (int) $r['off'], (int) $r['len'], (string) $r['rec_hash'], (int) $r['dek_set']);
                    $m['last'] = (int) $r['id'];
                }
                if ($rows === []) {
                    $m = ['sec' => 'f', 'last' => 0];
                }
                break;
            case 'f':
                $rows = $this->db->rows('SELECT id, path, kind, size, mtime, mode, state, chunks, why FROM ' . $this->db->t('job_files')
                    . " WHERE op_id = {$op} AND id > " . (int) $m['last'] . ' ORDER BY id LIMIT 3000');
                foreach ($rows as $r) {
                    $m['last'] = (int) $r['id'];
                    $p = (string) $r['path'];
                    if ($p === '') {
                        continue;
                    }
                    switch ($r['kind']) {
                        case 'd':
                            $text .= Manifest::dir($p, (int) $r['mode']);
                            break;
                        case 'l':
                            $text .= Manifest::link($p);
                            break;
                        case 'x':
                            $text .= Manifest::skipped($p, (string) ($r['why'] ?? 'unreadable'));
                            break;
                        default:
                            if ((int) $r['state'] === 0) {
                                throw new JobFail('E_ENV', 'file not finished before the manifest');
                            }
                            $text .= Manifest::file($p, (int) $r['mode'], (int) $r['size'], (int) $r['mtime'], (array) json_decode((string) $r['chunks'], true));
                    }
                }
                if ($rows === []) {
                    $m = ['sec' => 't', 'last' => 0];
                }
                break;
            case 't':
                foreach ($this->db->rows('SELECT name, schema_chunk, cols, pk, nrows, ranges FROM ' . $this->db->t('job_tables')
                    . " WHERE op_id = {$op} AND state = 2 ORDER BY ord") as $r) {
                    $text .= Manifest::table((string) $r['name'], (string) $r['schema_chunk'], (array) json_decode((string) $r['cols'], true),
                        (array) json_decode((string) $r['pk'], true), (int) $r['nrows'], (array) json_decode((string) $r['ranges'], true));
                }
                $m = ['sec' => 'end', 'last' => 0];
                break;
        }
        $file = $this->dir . '/manifest.ndjson';
        $len = $text === '' ? (int) $this->cur['man']['len'] : self::append($file, $text, (int) $this->cur['man']['len']);
        $m['len'] = $len;
        $this->db->tx(function () use ($m): void {
            $this->cur['man'] = $m;
            $this->save($m['sec'] === 'end' ? 'finalize' : 'manifest');
        });
        return true;
    }

    /* ================================================================ finalize */

    private function finalize(): bool
    {
        $fin = $this->cur['fin'];
        $file = $this->dir . '/manifest.ndjson';
        $total = (int) $this->cur['man']['len'];
        if ($fin['sum'] === null) {
            // set_root and statistics recomputed from the manifest itself (same code as the verifier).
            $m = new Manifest($this->trust->siteId, $this->setNo);
            $h = fopen($file, 'rb');
            if ($h === false || (int) filesize($file) !== $total) {
                throw new JobFail('E_ENV', 'manifest file differs from the cursor');
            }
            while (($line = fgets($h)) !== false) {
                $m->feed($line);
            }
            fclose($h);
            $s = $m->finish();
            unset($m);
            $sets = $s['dek_sets'];
            if (!in_array($this->setNo, $sets, true)) {
                $sets[] = $this->setNo;
                sort($sets);
            }
            $this->db->tx(function () use ($s, $sets): void {
                $this->cur['fin']['sum'] = ['set_root' => $s['set_root'], 'files' => $s['files'], 'bytes' => $s['bytes'], 'tables' => $s['tables'],
                    'rows' => $s['rows'], 'dek_sets' => $sets];
                $this->save('finalize');
            });
            return true;
        }
        if ((int) $fin['off'] < $total) {
            $h = fopen($file, 'rb');
            fseek($h, (int) $fin['off']);
            $chunk = (string) fread($h, min(Manifest::PART_BYTES, $total - (int) $fin['off']));
            fclose($h);
            $cut = strrpos($chunk, "\n");
            if ($cut === false) {
                throw new JobFail('E_ENV', 'manifest line longer than a part');
            }
            $text = substr($chunk, 0, $cut + 1);
            $rec = Aead::seal($this->dek, $this->trust->siteId, $this->setNo, 'm/' . (int) $fin['part'], $text, true);
            $hex = self::sha($rec);
            self::writeFile($this->objectFile($hex), $rec);
            $this->db->tx(function () use ($hex, $rec, $text): void {
                $this->db->exec('INSERT INTO ' . $this->db->t('job_objects') . ' (op_id, name, kind, idx, size, sha256) VALUES (' . $this->db->q($this->opId)
                    . ',' . $this->db->q(Storage::objectName($hex)) . ",'m'," . (int) $this->cur['fin']['part'] . ',' . strlen($rec) . ',' . $this->db->q($hex) . ')');
                $this->cur['fin']['off'] = (int) $this->cur['fin']['off'] + strlen($text);
                $this->cur['fin']['part'] = (int) $this->cur['fin']['part'] + 1;
                $this->save('finalize');
            });
            return true;
        }
        // The set root is written only when every pack and part is uploaded (push: uploads run first in every unit;
        // pull: they may still wait for their URLs).
        $rootName = Storage::rootName($this->setNo);
        $have = $this->db->row('SELECT id, state FROM ' . $this->db->t('job_objects') . ' WHERE op_id = ' . $this->db->q($this->opId) . ' AND name = ' . $this->db->q($rootName));
        if ($have === null && $this->pendingObjects(1) !== []) {
            return false;
        }
        if ($have !== null && (int) $have['state'] !== 1) {
            return false;
        }
        if ($have === null) {
            $parts = [];
            foreach ($this->db->rows('SELECT name FROM ' . $this->db->t('job_objects') . ' WHERE op_id = ' . $this->db->q($this->opId) . " AND kind = 'm' ORDER BY idx") as $r) {
                $parts[] = (string) $r['name'];
            }
            $sum = $fin['sum'];
            $root = SetRoot::build([
                'site_id' => $this->trust->siteId, 'set_no' => $this->setNo, 'prev_set_no' => $this->job['prev_set_no'],
                'created_at' => (string) $this->cur['created_at'], 'sealed_dek' => (string) $this->cur['sealed_dek'], 'manifest' => $parts,
                'set_root' => $sum['set_root'], 'stats' => ['files' => $sum['files'], 'bytes' => $sum['bytes'], 'tables' => $sum['tables'], 'rows' => $sum['rows']],
                'dek_sets' => $sum['dek_sets'],
            ]);
            self::writeFile($this->dir . '/root.json', $root);
            $this->db->tx(function () use ($rootName, $root): void {
                $this->db->exec('INSERT INTO ' . $this->db->t('job_objects') . ' (op_id, name, kind, size, sha256) VALUES (' . $this->db->q($this->opId) . ','
                    . $this->db->q($rootName) . ",'r'," . strlen($root) . ',' . $this->db->q(self::sha($root)) . ')');
                $this->save('finalize');
            });
            return true;
        }
        // The root is uploaded (state 1): the set is complete.
        $this->db->tx(function () use ($fin): void {
            $this->done((string) $fin['sum']['set_root']);
        });
        foreach (['spool.bin', 'manifest.ndjson', 'root.json', 'dek.php'] as $f) {
            @unlink($this->dir . '/' . $f);
        }
        Fs::rmTree($this->dir);
        JobStore::prune($this->db, time());
        return false;
    }
}
