<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Reference reader and verifier of one backup set (SLICE-3 §2, §5 "Verifier"). Storage access is a callback, so
 * the same code runs against R2 (App, read-only keys), the dev receiver's directory or a test array.
 *
 *   $r = new SetReader(fn (string $name): string => …bytes of {prefix}$name…, $siteId, $setNo);
 *   $root = $r->root();                                          // parsed SetRoot, site_id/set_no checked
 *   $deks = [$setNo => DEK, …]                                   // every set of $root['dek_sets'] (org key: SetReader::openSealedDek)
 *   $report = $r->verify($deks);                                 // throws ProtocolException with the reason, or returns
 *       ['set_root','files','bytes','tables','rows','objects','records','dek_sets','manifest_objects']
 *
 * verify(): every object's SHA-256 equals its name; every record's SHA-256 equals the chunk index; every record
 * authenticates (AES-256-GCM, AAD site/set/name) and inflates; every file's chunks add up to its size; every schema
 * chunk is one CREATE TABLE of its table and every range chunk only INSERT INTO that table with the manifest's columns
 * and exactly the manifest's row count; set_root recomputed from the manifest equals the root's set_root.
 * With $chunkKey (only the site has it) also chunk id = HMAC(chunk key, data).
 *
 * Memory: the manifest is read one part at a time (≤ Manifest::PART_BYTES of text) and checked line by line; only the
 * Manifest checker's own state grows with the set. manifest($deks, false) keeps no lines (the site's restore: it reads
 * each part again with part() to load its rows); verify() needs them and reads the manifest again when they were not kept.
 */
final class SetReader
{
    /** @var callable(string):string */
    private $fetch;
    private string $siteId;
    private int $setNo;
    private ?array $root = null;
    /** @var string[] */
    private array $lines = [];
    private bool $kept = false;
    private ?array $summary = null;

    /** @param callable(string):string $fetch */
    public function __construct(callable $fetch, string $siteId, int $setNo)
    {
        $this->fetch = $fetch;
        $this->siteId = $siteId;
        $this->setNo = $setNo;
    }

    /** Open the sealed DEK of a root with the organization's X25519 key pair. */
    public static function openSealedDek(string $sealedB64u, string $orgSk, string $orgPub): string
    {
        $dek = Crypto::boxSealOpen(Bytes::fromB64u($sealedB64u), $orgSk, $orgPub);
        if (strlen($dek) !== 32) {
            throw new ProtocolException('sealed DEK: 32 bytes expected');
        }
        return $dek;
    }

    /** @return array<string,mixed> */
    public function root(): array
    {
        if ($this->root === null) {
            $root = SetRoot::parse($this->get(Storage::rootName($this->setNo)));
            if ($root['site_id'] !== $this->siteId) {
                throw new ProtocolException('set of another site');
            }
            if ($root['set_no'] !== $this->setNo) {
                throw new ProtocolException('set number differs');
            }
            $this->root = $root;
        }
        return $this->root;
    }

    /**
     * Fetch, check and decrypt the manifest; recompute set_root and compare with the root.
     * $keepLines false: the lines are only checked, not kept (lines() stays empty; bounded memory for large sets).
     * @param array<int,string> $deks
     * @return array<string,mixed> summary of Manifest::finish()
     */
    public function manifest(array $deks, bool $keepLines = true): array
    {
        if ($this->summary !== null && ($this->kept || !$keepLines)) {
            return $this->summary;
        }
        $root = $this->root();
        $dek = $deks[$this->setNo] ?? null;
        if (!is_string($dek)) {
            throw new ProtocolException('DEK of the set missing');
        }
        $m = new Manifest($this->siteId, $this->setNo);
        $carry = '';
        $this->lines = [];
        $this->kept = false;
        foreach ($root['manifest'] as $i => $name) {
            $text = $this->partText($i, $name, $dek);
            if ($carry !== '') {
                $text = $carry . $text;
                $carry = '';
            }
            $last = strrpos($text, "\n");
            if ($last === false) {
                throw new ProtocolException('manifest part without a line end');
            }
            // line by line in place: no copy of the part, no array of its lines
            for ($pos = 0; $pos <= $last; $pos = $nl + 1) {
                $nl = (int) strpos($text, "\n", $pos);
                $line = substr($text, $pos, $nl - $pos);
                $m->feed($line);
                if ($keepLines) {
                    $this->lines[] = $line;
                }
            }
            $carry = (string) substr($text, $last + 1);
            unset($text);
        }
        if ($carry !== '') {
            throw new ProtocolException('manifest ends inside a line');
        }
        $sum = $m->finish();
        unset($m);
        if ($sum['set_root'] !== $root['set_root']) {
            throw new ProtocolException('set_root differs from the manifest');
        }
        // dek_sets = the sets named in the chunk index, plus the set itself (it may have no new chunk).
        $want = $sum['dek_sets'];
        if (!in_array($this->setNo, $want, true)) {
            $want[] = $this->setNo;
            sort($want);
        }
        if ($want !== $root['dek_sets']) {
            throw new ProtocolException('dek_sets differ from the chunk index');
        }
        $st = $root['stats'];
        if ($st['files'] !== $sum['files'] || $st['bytes'] !== $sum['bytes'] || $st['tables'] !== $sum['tables'] || $st['rows'] !== $sum['rows']) {
            throw new ProtocolException('stats differ from the manifest');
        }
        $this->summary = $sum;
        $this->kept = $keepLines;
        return $sum;
    }

    /**
     * Decrypted text of manifest part $i (its object's SHA-256 checked against its name in the root). A part normally ends
     * with a line end; a line may continue in the next part. Use after manifest() has checked the whole manifest.
     */
    public function part(int $i, string $dek): string
    {
        $names = $this->root()['manifest'];
        if (!isset($names[$i])) {
            throw new ProtocolException('manifest part out of range');
        }
        return $this->partText($i, (string) $names[$i], $dek);
    }

    private function partText(int $i, string $name, string $dek): string
    {
        $obj = $this->object($name);
        return Aead::open($dek, $this->siteId, $this->setNo, 'm/' . $i, $obj, Manifest::PART_BYTES);
    }

    /** Lines of the manifest (after manifest()). @return string[] */
    public function lines(): array
    {
        return $this->lines;
    }

    /**
     * Full verification (see class comment).
     * @param array<int,string> $deks
     * @return array<string,mixed>
     */
    public function verify(array $deks, ?string $chunkKey = null): array
    {
        $sum = $this->manifest($deks, true);
        foreach ($sum['dek_sets'] as $s) {
            if (!isset($deks[$s]) || strlen($deks[$s]) !== 32) {
                throw new ProtocolException('DEK of set ' . $s . ' missing');
            }
        }
        // Index: object => [[off, len, chunk, rec hash, set]]; chunk kind from files/tables.
        $byObject = [];
        $kind = [];
        $plainLen = [];
        foreach ($this->lines as $line) {
            $v = json_decode($line, true);
            if ($v['t'] === 'c') {
                $byObject[$v['o']][] = [$v['off'], $v['len'], $v['i'], $v['h'], $v['s']];
            } elseif ($v['t'] === 't') {
                $cols = array_map(static function ($c) { return $c[0]; }, $v['cols']);
                $kind[$v['schema']][] = ['schema', $v['n'], $cols, 0];
                foreach ($v['r'] as $r) {
                    $kind[$r[1]][] = ['rows', $v['n'], $cols, $r[0]];
                }
            }
        }
        $records = 0;
        foreach ($byObject as $objHex => $list) {
            $obj = $this->object('o/' . $objHex);
            usort($list, static function ($a, $b) { return $a[0] <=> $b[0]; });
            foreach ($list as [$off, $len, $id, $h, $s]) {
                if ($off + $len > strlen($obj)) {
                    throw new ProtocolException('record outside its object');
                }
                $rec = substr($obj, $off, $len);
                if (!hash_equals($h, bin2hex(Aead::sha256($rec)))) {
                    throw new ProtocolException('record hash differs from the index');
                }
                $data = Aead::open($deks[$s], $this->siteId, $s, Aead::chunkName($id), $rec);
                if ($chunkKey !== null && !hash_equals($id, bin2hex(Aead::chunkId($chunkKey, $data)))) {
                    throw new ProtocolException('chunk id differs from its data');
                }
                $plainLen[$id] = strlen($data);
                foreach ($kind[$id] ?? [] as [$k, $table, $cols, $rows]) {
                    if ($k === 'schema') {
                        SqlDump::checkCreate($data, $table);
                    } elseif (SqlDump::checkRows($data, $table, $cols) !== $rows) {
                        throw new ProtocolException('range row count differs from the manifest');
                    }
                }
                $records++;
                unset($data, $rec);
            }
            unset($obj);
        }
        foreach ($this->lines as $line) {
            if (strpos($line, '"t":"f"') === false) {
                continue;
            }
            $v = json_decode($line, true);
            if ($v['t'] !== 'f') {
                continue;
            }
            $n = 0;
            foreach ($v['c'] as $c) {
                $n += $plainLen[$c] ?? -PHP_INT_MAX;
            }
            if ($n !== $v['size']) {
                throw new ProtocolException('file size differs from its chunks: ' . $v['p']);
            }
        }
        return [
            'set_root' => $sum['set_root'], 'files' => $sum['files'], 'bytes' => $sum['bytes'], 'tables' => $sum['tables'],
            'rows' => $sum['rows'], 'objects' => count($byObject), 'records' => $records, 'dek_sets' => $sum['dek_sets'],
            'manifest_objects' => count($this->root()['manifest']),
        ];
    }

    private function object(string $name): string
    {
        $b = $this->get($name);
        if (!hash_equals(substr($name, 2), bin2hex(Aead::sha256($b)))) {
            throw new ProtocolException('object bytes differ from its name');
        }
        return $b;
    }

    private function get(string $name): string
    {
        $b = ($this->fetch)($name);
        if (!is_string($b)) {
            throw new ProtocolException('object missing: ' . $name);
        }
        return $b;
    }
}
