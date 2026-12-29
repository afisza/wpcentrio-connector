<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * set_root of a backup set (SLICE-3 §2, SECURITY_ARCHITECTURE §9.9).
 *
 * Leaves:
 *   file      LP(path) ‖ U32(mode) ‖ U64(size) ‖ chunks_sha256
 *   database  LP("db:" + table + ":" + range) ‖ chunks_sha256      range = "schema" or the range ordinal ("0", "1", …)
 * chunks_sha256 = SHA-256( SHA-256(record_1) ‖ SHA-256(record_2) ‖ … )  over the encrypted records of the
 *                 file's chunks in order (raw 32-byte hashes); SHA-256("") for an empty file; one record for a range.
 * Tree (RFC 6962 shape): leaf hash = SHA-256(0x00 ‖ leaf); the leaf hashes are sorted ascending (bytewise);
 *   MTH(n = 1) = the leaf hash; MTH(n > 1) = SHA-256(0x01 ‖ MTH(first k) ‖ MTH(rest)), k = largest power of 2 < n;
 *   MTH(empty) = SHA-256(""). set_root = lower-case hex of MTH.
 * Symlinks, unreadable files and directories are not leaves (the manifest records them; restore leaves them alone).
 *
 * Usage: Merkle::rootHex($leafHashes) for a list in any order, or the streaming builder
 * (new Merkle(); add() in ascending order; rootHex()) for long lists read from a database in order.
 */
final class Merkle
{
    /** @var array<int,string> stack of [height => subtree hash] in insertion order */
    private array $stack = [];
    /** @var int[] */
    private array $heights = [];
    private ?string $last = null;
    private int $count = 0;

    public static function fileLeaf(string $path, int $mode, int $size, string $chunksSha256): string
    {
        if ($path === '' || strlen($chunksSha256) !== 32) {
            throw new ProtocolException('file leaf: path and 32-byte hash required');
        }
        return Bytes::lp($path) . Bytes::u32($mode & 0xffffffff) . Bytes::u64($size) . $chunksSha256;
    }

    public static function dbLeaf(string $table, string $range, string $chunksSha256): string
    {
        if ($table === '' || strlen($chunksSha256) !== 32 || ($range !== 'schema' && preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $range) !== 1)) {
            throw new ProtocolException('db leaf: table, range ("schema" or ordinal) and 32-byte hash required');
        }
        return Bytes::lp('db:' . $table . ':' . $range) . $chunksSha256;
    }

    /** @param string[] $recordHashes raw 32-byte SHA-256 of each encrypted record, in order */
    public static function chunksSha256(array $recordHashes): string
    {
        $cat = '';
        foreach ($recordHashes as $h) {
            if (strlen($h) !== 32) {
                throw new ProtocolException('record hash must be 32 bytes');
            }
            $cat .= $h;
        }
        return hash('sha256', $cat, true);
    }

    public static function leafHash(string $leaf): string
    {
        return hash('sha256', "\x00" . $leaf, true);
    }

    /** @param string[] $leafHashes raw 32-byte leaf hashes in any order */
    public static function rootHex(array $leafHashes): string
    {
        sort($leafHashes, SORT_STRING);
        $m = new self();
        foreach ($leafHashes as $h) {
            $m->add($h);
        }
        return $m->root();
    }

    /** Add the next leaf hash; leaf hashes must come in strictly ascending byte order. */
    public function add(string $leafHash): void
    {
        if (strlen($leafHash) !== 32) {
            throw new ProtocolException('leaf hash must be 32 bytes');
        }
        if ($this->last !== null && strcmp($leafHash, $this->last) <= 0) {
            throw new ProtocolException('leaf hashes must be unique and ascending');
        }
        $this->last = $leafHash;
        $this->count++;
        $h = $leafHash;
        $height = 0;
        // Merge complete subtrees of equal height (binary counter): yields the RFC 6962 shape.
        while ($this->heights !== [] && end($this->heights) === $height) {
            $left = array_pop($this->stack);
            array_pop($this->heights);
            $h = hash('sha256', "\x01" . $left . $h, true);
            $height++;
        }
        $this->stack[] = $h;
        $this->heights[] = $height;
    }

    public function count(): int
    {
        return $this->count;
    }

    /** Hex root of the leaves added so far. */
    public function root(): string
    {
        if ($this->stack === []) {
            return hash('sha256', '');
        }
        $h = end($this->stack);
        for ($i = count($this->stack) - 2; $i >= 0; $i--) {
            $h = hash('sha256', "\x01" . $this->stack[$i] . $h, true);
        }
        return bin2hex((string) $h);
    }

    /** Reference implementation (recursive, RFC 6962 §2.1) for tests. @param string[] $sortedLeafHashes */
    public static function mth(array $sortedLeafHashes): string
    {
        $n = count($sortedLeafHashes);
        if ($n === 0) {
            return hash('sha256', '', true);
        }
        if ($n === 1) {
            return $sortedLeafHashes[0];
        }
        $k = 1;
        while ($k * 2 < $n) {
            $k *= 2;
        }
        return hash('sha256', "\x01" . self::mth(array_slice($sortedLeafHashes, 0, $k)) . self::mth(array_slice($sortedLeafHashes, $k)), true);
    }
}
