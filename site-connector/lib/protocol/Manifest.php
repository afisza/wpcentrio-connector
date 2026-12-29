<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Manifest of a backup set (SLICE-3 §2): NDJSON, one canonical JSON object per line ("\n" after each), split into
 * parts of at most PART_BYTES plain bytes at line boundaries; part i is the record "m/<i>" (DEK of the set) and is its
 * own object; SetRoot.manifest lists the part objects in order. Line order: one "h", then every "c", then the
 * rest ("d", "f", "l", "x", "t") in any order.
 *
 *  h  {"t":"h","format":"nwp-backup/1","site_id","set_no","prev_set_no":n|null,"scope":{"db":bool,"files":bool},
 *      "exclude":[patterns],"table_prefix":"wp_"}
 *  c  {"t":"c","i":<chunk id hex>,"o":<object hex>,"off":n,"len":n,"h":<sha256 hex of the record>,"s":<dek set_no>}
 *  d  {"t":"d","p":path,"mode":n}                                 directory (restore creates it)
 *  f  {"t":"f","p":path,"mode":n,"size":n,"mtime":n,"c":[chunk ids]}   regular file (leaf of set_root)
 *  l  {"t":"l","p":path}                                          symbolic link: not followed, not restored, left alone
 *  x  {"t":"x","p":path,"why":"unreadable"|"vanished"} or {"t":"x","p64":b64u(raw name),"why":"name"}   skipped
 *  t  {"t":"t","n":table,"schema":<chunk id>,"cols":[[name,binary bool],…],"pk":[names],"rows":n,"r":[[nrows,<chunk id>],…]}
 *
 * Paths are relative to the WordPress root (ABSPATH), "/"-separated, UTF-8, no "." or ".." segment.
 * Usage (streaming, bounded memory): $m = new Manifest($siteId, $setNo); foreach line: $m->feed($line);
 * $m->finish() → ['set_root' => hex, 'files', 'bytes', 'tables', 'rows', 'chunks', 'dek_sets' => [n…], 'header' => […]].
 */
final class Manifest
{
    public const FORMAT = 'nwp-backup/1';
    public const PART_BYTES = 4194304;
    public const WHY = ['unreadable', 'vanished', 'name'];

    private string $siteId;
    private int $setNo;
    private ?array $header = null;
    /**
     * Chunk index, compact (about 180 bytes per chunk instead of 430–590: a set of 50 000 files is checked in ~20 MiB less,
     * which decides whether a 128M site can back up and restore it): raw chunk id (32 bytes) => raw record hash (32 bytes)
     * followed by the DEK set as U32 big-endian.
     * @var array<string,string>
     */
    private array $index = [];
    private bool $indexDone = false;
    /** @var string[] leaf hashes */
    private array $leaves = [];
    /** @var array<string,true> */
    private array $paths = [];
    /** @var array<string,true> */
    private array $tables = [];
    /** @var array<int,true> */
    private array $dekSets = [];
    private int $files = 0;
    private int $bytes = 0;
    private int $rows = 0;

    public function __construct(string $siteId, int $setNo)
    {
        $this->siteId = $siteId;
        $this->setNo = $setNo;
    }

    /* ------------------------------------------------------------ line builders */

    /** @param array{db:bool,files:bool} $scope @param string[] $exclude */
    public static function header(string $siteId, int $setNo, ?int $prevSetNo, array $scope, array $exclude, string $tablePrefix): string
    {
        return self::line(['t' => 'h', 'format' => self::FORMAT, 'site_id' => $siteId, 'set_no' => $setNo, 'prev_set_no' => $prevSetNo,
            'scope' => ['db' => (bool) $scope['db'], 'files' => (bool) $scope['files']], 'exclude' => array_values($exclude),
            'table_prefix' => $tablePrefix]);
    }

    public static function chunk(string $idHex, string $objectHex, int $off, int $len, string $recordShaHex, int $dekSet): string
    {
        return self::line(['t' => 'c', 'i' => $idHex, 'o' => $objectHex, 'off' => $off, 'len' => $len, 'h' => $recordShaHex, 's' => $dekSet]);
    }

    public static function dir(string $path, int $mode): string
    {
        return self::line(['t' => 'd', 'p' => $path, 'mode' => $mode]);
    }

    /** @param string[] $chunks */
    public static function file(string $path, int $mode, int $size, int $mtime, array $chunks): string
    {
        return self::line(['t' => 'f', 'p' => $path, 'mode' => $mode, 'size' => $size, 'mtime' => $mtime, 'c' => array_values($chunks)]);
    }

    public static function link(string $path): string
    {
        return self::line(['t' => 'l', 'p' => $path]);
    }

    public static function skipped(string $rawPath, string $why): string
    {
        return preg_match('//u', $rawPath) === 1 && $why !== 'name'
            ? self::line(['t' => 'x', 'p' => $rawPath, 'why' => $why])
            : self::line(['t' => 'x', 'p64' => Bytes::b64u($rawPath), 'why' => 'name']);
    }

    /**
     * @param array<int,array{0:string,1:bool}> $cols
     * @param string[] $pk
     * @param array<int,array{0:int,1:string}> $ranges [nrows, chunk id] in order
     */
    public static function table(string $name, string $schemaChunk, array $cols, array $pk, int $rows, array $ranges): string
    {
        return self::line(['t' => 't', 'n' => $name, 'schema' => $schemaChunk, 'cols' => array_values($cols), 'pk' => array_values($pk),
            'rows' => $rows, 'r' => array_values($ranges)]);
    }

    /** @param array<string,mixed> $v */
    private static function line(array $v): string
    {
        ksort($v, SORT_STRING);
        $j = json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS);
        if (!is_string($j)) {
            throw new ProtocolException('manifest: value not encodable (UTF-8)');
        }
        return $j . "\n";
    }

    public static function isPath(string $p): bool
    {
        if ($p === '' || strlen($p) > 4096 || preg_match('//u', $p) !== 1 || $p[0] === '/' || substr($p, -1) === '/'
            || preg_match('/[\x00-\x1f]/', $p) === 1) {
            return false;
        }
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        return true;
    }

    /* ------------------------------------------------------------ parsing */

    /** Parse and check one line (with or without the trailing "\n"). @return array<string,mixed> */
    public static function parseLine(string $line): array
    {
        $line = rtrim($line, "\n");
        $v = $line !== '' && $line[0] === '{' ? json_decode($line, true, 8) : null;
        // Canonical: keys in byte order (checked below per type), no whitespace, minimal escaping. The lines hold no
        // empty objects and no floats, so ext-json's own encoding equals Json::canonical() here (and is much faster).
        if (!is_array($v) || json_encode($v, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_LINE_TERMINATORS) !== $line) {
            throw new ProtocolException('manifest: line not canonical');
        }
        $t = $v['t'] ?? null;
        $keys = array_keys($v);
        $want = [
            'h' => ['exclude', 'format', 'prev_set_no', 'scope', 'set_no', 'site_id', 't', 'table_prefix'],
            'c' => ['h', 'i', 'len', 'o', 'off', 's', 't'],
            'd' => ['mode', 'p', 't'],
            'f' => ['c', 'mode', 'mtime', 'p', 'size', 't'],
            'l' => ['p', 't'],
            't' => ['cols', 'n', 'pk', 'r', 'rows', 'schema', 't'],
        ];
        if ($t === 'x') {
            $ok = $keys === ['p', 't', 'why'] || $keys === ['p64', 't', 'why'];
            if (!$ok || !in_array($v['why'], self::WHY, true)) {
                throw new ProtocolException('manifest: bad x line');
            }
            if (isset($v['p']) && (!is_string($v['p']) || !self::isPath($v['p']))) {
                throw new ProtocolException('manifest: bad path');
            }
            if (isset($v['p64'])) {
                Bytes::fromB64u((string) $v['p64']);
            }
            return $v;
        }
        if (!is_string($t) || !isset($want[$t]) || $keys !== $want[$t]) {
            throw new ProtocolException('manifest: unknown line or fields');
        }
        $hex = static function ($x): bool {
            return is_string($x) && preg_match('/\A[0-9a-f]{64}\z/', $x) === 1;
        };
        $nat = static function ($x): bool {
            return is_int($x) && $x >= 0;
        };
        switch ($t) {
            case 'h':
                $ok = $v['format'] === self::FORMAT && is_string($v['site_id']) && Uuid::isCanonical($v['site_id'])
                    && is_int($v['set_no']) && $v['set_no'] >= 1 && ($v['prev_set_no'] === null || (is_int($v['prev_set_no']) && $v['prev_set_no'] >= 1))
                    && is_array($v['scope']) && array_keys($v['scope']) === ['db', 'files'] && is_bool($v['scope']['db']) && is_bool($v['scope']['files'])
                    && is_array($v['exclude']) && is_string($v['table_prefix']) && preg_match('/\A[A-Za-z0-9_]{1,32}\z/', $v['table_prefix']) === 1;
                foreach ((array) $v['exclude'] as $x) {
                    $ok = $ok && is_string($x) && Bodies::isExcludePattern($x);
                }
                break;
            case 'c':
                $ok = $hex($v['i']) && $hex($v['o']) && $hex($v['h']) && $nat($v['off']) && is_int($v['len']) && $v['len'] > 0
                    && $v['len'] <= Aead::MAX_RECORD && is_int($v['s']) && $v['s'] >= 1;
                break;
            case 'd':
                $ok = is_string($v['p']) && self::isPath($v['p']) && $nat($v['mode']);
                break;
            case 'f':
                $ok = is_string($v['p']) && self::isPath($v['p']) && $nat($v['mode']) && $nat($v['size']) && $nat($v['mtime']) && is_array($v['c']);
                foreach ((array) $v['c'] as $c) {
                    $ok = $ok && $hex($c);
                }
                break;
            case 'l':
                $ok = is_string($v['p']) && self::isPath($v['p']);
                break;
            default: // t
                $ok = is_string($v['n']) && preg_match('/\A[A-Za-z0-9_$]{1,64}\z/', $v['n']) === 1 && $hex($v['schema'])
                    && is_array($v['cols']) && $v['cols'] !== [] && is_array($v['pk']) && $nat($v['rows']) && is_array($v['r']);
                foreach ((array) $v['cols'] as $c) {
                    $ok = $ok && is_array($c) && count($c) === 2 && is_string($c[0]) && $c[0] !== '' && is_bool($c[1]);
                }
                foreach ((array) $v['pk'] as $c) {
                    $ok = $ok && is_string($c);
                }
                foreach ((array) $v['r'] as $r) {
                    $ok = $ok && is_array($r) && count($r) === 2 && is_int($r[0]) && $r[0] > 0 && $hex($r[1]);
                }
        }
        if (!$ok) {
            throw new ProtocolException('manifest: bad ' . $t . ' line');
        }
        return $v;
    }

    /* ------------------------------------------------------------ streaming check + set_root */

    /** Feed one line; returns the parsed line. Order and references are enforced. @return array<string,mixed> */
    public function feed(string $line): array
    {
        $v = self::parseLine($line);
        $t = $v['t'];
        if ($this->header === null) {
            if ($t !== 'h') {
                throw new ProtocolException('manifest: header first');
            }
            if ($v['site_id'] !== $this->siteId || $v['set_no'] !== $this->setNo) {
                throw new ProtocolException('manifest: other site or set');
            }
            $this->header = $v;
            return $v;
        }
        if ($t === 'h') {
            throw new ProtocolException('manifest: second header');
        }
        if ($t === 'c') {
            if ($this->indexDone) {
                throw new ProtocolException('manifest: chunk index after files or tables');
            }
            $id = (string) hex2bin($v['i']);
            if (isset($this->index[$id])) {
                throw new ProtocolException('manifest: duplicate chunk');
            }
            if ($v['s'] > $this->setNo) {
                throw new ProtocolException('manifest: chunk of a later set');
            }
            $this->index[$id] = hex2bin($v['h']) . pack('N', $v['s']);
            $this->dekSets[$v['s']] = true;
            return $v;
        }
        $this->indexDone = true;
        $key = $t === 't' ? 't:' . $v['n'] : 'p:' . ($v['p'] ?? '#' . ($v['p64'] ?? ''));
        if ($t === 't' ? isset($this->tables[$v['n']]) : isset($this->paths[$key])) {
            throw new ProtocolException('manifest: duplicate entry');
        }
        if ($t === 't') {
            $this->tables[$v['n']] = true;
            $this->leaves[] = Merkle::leafHash(Merkle::dbLeaf($v['n'], 'schema', Merkle::chunksSha256([$this->rec($v['schema'])])));
            $n = 0;
            foreach ($v['r'] as $ord => $r) {
                $this->leaves[] = Merkle::leafHash(Merkle::dbLeaf($v['n'], (string) $ord, Merkle::chunksSha256([$this->rec($r[1])])));
                $n += $r[0];
            }
            if ($n !== $v['rows']) {
                throw new ProtocolException('manifest: table rows differ from its ranges');
            }
            $this->rows += $n;
            return $v;
        }
        $this->paths[$key] = true;
        if ($t === 'f') {
            $hs = [];
            foreach ($v['c'] as $c) {
                $hs[] = $this->rec($c);
            }
            if (($v['size'] === 0) !== ($v['c'] === []) || count($v['c']) < intdiv($v['size'] + Aead::CHUNK_BYTES - 1, Aead::CHUNK_BYTES)) {
                throw new ProtocolException('manifest: file size and chunk list disagree');
            }
            $this->leaves[] = Merkle::leafHash(Merkle::fileLeaf($v['p'], $v['mode'], $v['size'], Merkle::chunksSha256($hs)));
            $this->files++;
            $this->bytes += $v['size'];
        }
        return $v;
    }

    /** @return array{set_root:string,files:int,bytes:int,tables:int,rows:int,chunks:int,dek_sets:int[],header:array<string,mixed>} */
    public function finish(): array
    {
        if ($this->header === null) {
            throw new ProtocolException('manifest: empty');
        }
        $sets = array_keys($this->dekSets);
        sort($sets);
        return [
            'set_root' => Merkle::rootHex($this->leaves),
            'files' => $this->files, 'bytes' => $this->bytes, 'tables' => count($this->tables), 'rows' => $this->rows,
            'chunks' => count($this->index), 'dek_sets' => $sets, 'header' => $this->header,
        ];
    }

    /** Record hash and DEK set of a chunk of the index. @return array{0:string,1:int} */
    public function chunkInfo(string $hex): array
    {
        $v = $this->entry($hex);
        return [substr($v, 0, 32), (int) unpack('N', substr($v, 32, 4))[1]];
    }

    private function rec(string $hex): string
    {
        return substr($this->entry($hex), 0, 32);
    }

    /** Index entry of a chunk id (64 lower-case hex, as in the manifest lines). */
    private function entry(string $hex): string
    {
        $id = preg_match('/\A[0-9a-f]{64}\z/', $hex) === 1 ? (string) hex2bin($hex) : '';
        if (!isset($this->index[$id])) {
            throw new ProtocolException('manifest: chunk not in index');
        }
        return $this->index[$id];
    }
}
