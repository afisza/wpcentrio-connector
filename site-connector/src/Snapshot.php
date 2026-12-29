<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

use Platform\X5f273c5d8f\Protocol\Json;
use Platform\X5f273c5d8f\Protocol\ProtocolException;

/**
 * File snapshot of one component (SLICE-2 §2 snapshot.create, update.rollback). No WordPress.
 *
 * Layout of one snapshot directory:
 *   manifest.json   canonical JSON list [{path, mode, size, sha256}] sorted by path; snapshot_sha256 = SHA-256(bytes)
 *   meta.php        record (Fs::writeRecord): snapshot_id, op_id, component, version, created_at, db_marks, files, bytes
 *   blobs/ab/<sha256>  file contents by hash (no .php extension: never executable from a web root)
 */
final class Snapshot
{
    /**
     * Copy $src into $snapDir and verify it (every blob re-read, and the live directory re-hashed).
     * @return array{manifest:string,sha256:string,files:int,bytes:int}
     */
    public static function create(string $src, string $snapDir): array
    {
        $files = Fs::files($src);
        if ($files === null) {
            throw new Refuse('E_ENV', 'component directory unreadable or contains a symbolic link');
        }
        return self::createFiles($src, $files, $snapDir, true);
    }

    /**
     * Copy the listed files (relative to $src) into $snapDir and verify them. $wholeDir: the live check compares the
     * whole directory (a component), else only the listed files (WordPress core, SLICE-2B).
     * @param string[] $files
     * @return array{manifest:string,sha256:string,files:int,bytes:int}
     */
    public static function createFiles(string $src, array $files, string $snapDir, bool $wholeDir = false): array
    {
        if (!Fs::mkdir($snapDir . '/blobs')) {
            throw new Refuse('E_ENV', 'cannot create snapshot directory');
        }
        $entries = [];
        $bytes = 0;
        foreach ($files as $rel) {
            if (preg_match('//u', $rel) !== 1) {
                throw new Refuse('E_ENV', 'file name is not UTF-8');
            }
            $abs = $src . '/' . $rel;
            $tmp = $snapDir . '/blobs/.in-' . bin2hex(random_bytes(6));
            if (!@copy($abs, $tmp)) {
                @unlink($tmp);
                throw new Refuse('E_ENV', 'copy failed');
            }
            $sha = (string) hash_file('sha256', $tmp);
            $blob = self::blobPath($snapDir, $sha);
            if (!Fs::mkdir(dirname($blob)) || (!is_file($blob) && !@rename($tmp, $blob))) {
                @unlink($tmp);
                throw new Refuse('E_ENV', 'blob write failed');
            }
            @unlink($tmp);
            $size = (int) filesize($blob);
            $entries[] = ['path' => $rel, 'mode' => ((int) @fileperms($abs)) & 0777, 'size' => $size, 'sha256' => $sha];
            $bytes += $size;
        }
        $manifest = self::encode($entries);
        if (@file_put_contents($snapDir . '/manifest.json', $manifest, LOCK_EX) !== strlen($manifest)) {
            throw new Refuse('E_ENV', 'manifest write failed');
        }
        $sha = hash('sha256', $manifest);
        // Verified before it is reported: stored bytes, and the component did not change while copying.
        if (self::load($snapDir, $sha) === null || ($wholeDir ? !self::sameAsDir($entries, $src) : self::manifestOfFiles($src, $files) !== $manifest)) {
            throw new Refuse('E_ENV', 'snapshot verification failed');
        }
        return ['manifest' => $manifest, 'sha256' => $sha, 'files' => count($entries), 'bytes' => $bytes];
    }

    /**
     * Manifest entries when the manifest hashes to $expectedHex and every blob is intact; else null.
     * @return array<int,array{path:string,mode:int,size:int,sha256:string}>|null
     */
    public static function load(string $snapDir, string $expectedHex, bool $checkBlobs = true): ?array
    {
        $raw = @file_get_contents($snapDir . '/manifest.json');
        if (!is_string($raw) || !hash_equals($expectedHex, hash('sha256', $raw))) {
            return null;
        }
        try {
            $list = Json::decode($raw, 4);
        } catch (ProtocolException $e) {
            return null;
        }
        if (!is_array($list)) {
            return null;
        }
        $out = [];
        foreach ($list as $e) {
            if (!($e instanceof \stdClass) || !isset($e->path, $e->mode, $e->size, $e->sha256) || !is_string($e->path)
                || !is_int($e->mode) || !is_int($e->size) || !is_string($e->sha256) || preg_match('/\A[0-9a-f]{64}\z/', $e->sha256) !== 1
                || !self::safePath($e->path)) {
                return null;
            }
            if ($checkBlobs) {
                $b = self::blobPath($snapDir, $e->sha256);
                if (!is_file($b) || filesize($b) !== $e->size || !hash_equals($e->sha256, (string) hash_file('sha256', $b))) {
                    return null;
                }
            }
            $out[] = ['path' => $e->path, 'mode' => $e->mode, 'size' => $e->size, 'sha256' => $e->sha256];
        }
        return self::encode($out) === $raw ? $out : null;
    }

    /** Manifest of a live directory (same encoding). */
    public static function manifestOf(string $dir): ?string
    {
        $files = Fs::files($dir);
        if ($files === null) {
            return null;
        }
        $entries = [];
        foreach ($files as $rel) {
            if (preg_match('//u', $rel) !== 1) {
                return null;
            }
            $abs = $dir . '/' . $rel;
            $entries[] = ['path' => $rel, 'mode' => ((int) @fileperms($abs)) & 0777, 'size' => (int) filesize($abs),
                'sha256' => (string) hash_file('sha256', $abs)];
        }
        return self::encode($entries);
    }

    /** Manifest of listed files below $dir (same encoding), or null when one is missing. @param string[] $files */
    public static function manifestOfFiles(string $dir, array $files): ?string
    {
        $entries = [];
        foreach ($files as $rel) {
            $abs = $dir . '/' . $rel;
            if (!is_file($abs) || is_link($abs) || preg_match('//u', $rel) !== 1) {
                return null;
            }
            $entries[] = ['path' => $rel, 'mode' => ((int) @fileperms($abs)) & 0777, 'size' => (int) filesize($abs),
                'sha256' => (string) hash_file('sha256', $abs)];
        }
        return self::encode($entries);
    }

    /**
     * Put the snapshot back at $target. The current directory goes to $quarantine (moved, never deleted).
     * @return array{files:int,manifest_ok:bool,quarantined:bool}
     */
    public static function restore(string $snapDir, string $expectedHex, string $target, string $quarantine, string $tag): array
    {
        $entries = self::load($snapDir, $expectedHex);
        if ($entries === null) {
            throw new Refuse('E_DRIFT', 'snapshot missing or changed');
        }
        $parent = dirname($target);
        $name = basename($target);
        $rand = bin2hex(random_bytes(4));
        $tmp = $parent . '/.' . $name . '.' . $tag . '-restore-' . $rand;
        if (!Fs::mkdir($tmp, 0755)) {
            throw new Refuse('E_ENV', 'cannot write next to the component');
        }
        foreach ($entries as $e) {
            $dst = $tmp . '/' . $e['path'];
            if (!Fs::mkdir(dirname($dst), 0755) || !@copy(self::blobPath($snapDir, $e['sha256']), $dst)
                || !hash_equals($e['sha256'], (string) hash_file('sha256', $dst))) {
                Fs::rmTree($tmp);
                throw new Refuse('E_ENV', 'restore copy failed');
            }
            @chmod($dst, $e['mode']);
        }
        $old = null;
        if (file_exists($target) || is_link($target)) {
            $old = $parent . '/.' . $name . '.' . $tag . '-old-' . $rand;
            if (!@rename($target, $old)) {
                Fs::rmTree($tmp);
                throw new Refuse('E_ENV', 'cannot move the current component aside');
            }
        }
        if (!@rename($tmp, $target)) {
            if ($old !== null) {
                @rename($old, $target);
            }
            Fs::rmTree($tmp);
            throw new Refuse('E_ENV', 'cannot put the snapshot in place');
        }
        $quarantined = false;
        if ($old !== null) {
            Fs::mkdir($quarantine);
            $q = $quarantine . '/' . $name;
            Fs::rmTree($q);
            $quarantined = @rename($old, $q);
            if (!$quarantined) {
                // Another file system: keep the old copy hidden next to the component instead of deleting it.
                $quarantined = false;
            }
            Fs::opcacheInvalidate($quarantined ? $q : $old);
        }
        Fs::opcacheInvalidate($target);
        $now = self::manifestOf($target);
        return ['files' => count($entries), 'manifest_ok' => $now !== null && $now === self::encode($entries), 'quarantined' => $quarantined];
    }

    public static function blobPath(string $snapDir, string $sha): string
    {
        return $snapDir . '/blobs/' . substr($sha, 0, 2) . '/' . $sha;
    }

    /** @param array<int,array{path:string,mode:int,size:int,sha256:string}> $entries */
    private static function encode(array $entries): string
    {
        usort($entries, static function (array $a, array $b): int {
            return strcmp($a['path'], $b['path']);
        });
        return Json::canonical($entries);
    }

    /** @param array<int,array{path:string,mode:int,size:int,sha256:string}> $entries */
    private static function sameAsDir(array $entries, string $dir): bool
    {
        $live = self::manifestOf($dir);
        return $live !== null && $live === self::encode($entries);
    }

    private static function safePath(string $p): bool
    {
        if ($p === '' || $p[0] === '/' || strpos($p, '\\') !== false || strpos($p, "\0") !== false) {
            return false;
        }
        foreach (explode('/', $p) as $seg) {
            if ($seg === '' || $seg === '.' || $seg === '..') {
                return false;
            }
        }
        return true;
    }
}
