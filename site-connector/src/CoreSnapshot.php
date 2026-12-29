<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Connector;

/**
 * Copy of WordPress core before a core update and its restore (SLICE-2B §1). Files: the core file set (CoreFiles) as a
 * verified Snapshot (manifest + blobs). Database: the core tables (CoreDb) under db/, unless the site's tables are larger
 * than CoreDb::limit() (then "skipped": a verified full backup, or no copy, is the person's choice in the panel).
 */
final class CoreSnapshot
{
    /**
     * @return array{snap:array{manifest:string,sha256:string,files:int,bytes:int},db:array<string,mixed>,db_version:?int}
     */
    public static function create(string $snapDir): array
    {
        $root = CoreFiles::root();
        $files = CoreFiles::present($root);
        if ($files === null) {
            throw new Refuse('E_ENV', 'WordPress core files unreadable or with symbolic links');
        }
        $db = new CoreDb();
        $dbBytes = $db->siteBytes();
        $size = 0;
        foreach ($files as $f) {
            $size += (int) @filesize($root . '/' . $f);
        }
        $dump = $dbBytes <= CoreDb::limit();
        $need = self::diskNeeded($size, $dump ? $dbBytes : 0);
        $free = self::diskFree(dirname($snapDir));
        if ($free !== null && $free < $need) {
            throw new Refuse('E_DISK', sprintf('not enough free disk for the copy before the WordPress update: %d MB free, %d MB needed',
                intdiv($free, 1048576), intdiv($need, 1048576)));
        }
        $snap = Snapshot::createFiles($root, $files, $snapDir);
        $info = $dump ? $db->dump($snapDir . '/db') + ['db_bytes' => $dbBytes] : ['skipped' => 'too_large', 'db_bytes' => $dbBytes, 'limit' => CoreDb::limit()];
        return ['snap' => $snap, 'db' => $info, 'db_version' => $db->dbVersion()];
    }

    /** Free disk the copy needs (SLICE-2B): twice the core files, the database copy estimate and 100 MB to spare. */
    public static function diskNeeded(int $coreBytes, int $dbBytes): int
    {
        return 2 * $coreBytes + $dbBytes + 100 * 1048576;
    }

    /** disk_free_space of $dir, or null when the host does not tell; a dev build may pretend a value ({KEY}_TEST_DISK_FREE). */
    public static function diskFree(string $dir): ?int
    {
        $c = strtoupper(Config::key('test_disk_free'));
        if (Config::profile() === 'dev' && defined($c) && is_int(constant($c))) {
            return (int) constant($c);
        }
        $free = function_exists('disk_free_space') && !Fs::disabled('disk_free_space') ? @disk_free_space($dir) : false;
        return $free === false ? null : (int) $free;
    }

    /**
     * Puts the core files of the snapshot back. Current files go to $quarantine/core (moved, never deleted), files the
     * update added in ABSPATH ($added) too. Every rename is undone when one fails.
     * @param string[] $added root files the update created
     * @return array{files:int,manifest_ok:bool}
     */
    public static function restoreFiles(PrivateArea $area, string $snapDir, string $sha256, array $added, string $quarantine, string $opId): array
    {
        $entries = Snapshot::load($snapDir, $sha256);
        $raw = @file_get_contents($snapDir . '/manifest.json');
        if ($entries === null || !is_string($raw)) {
            throw new Refuse('E_DRIFT', 'snapshot missing or changed');
        }
        $root = CoreFiles::root();
        $work = CoreFiles::workDir($area, 'restore-' . $opId);
        $tops = [];
        foreach ($entries as $e) {
            $dst = $work . '/new/' . $e['path'];
            if (!Fs::mkdir(dirname($dst), 0755) || !@copy(Snapshot::blobPath($snapDir, $e['sha256']), $dst)
                || !hash_equals($e['sha256'], (string) hash_file('sha256', $dst))) {
                Fs::rmTree($work);
                throw new Refuse('E_ENV', 'restore copy failed');
            }
            @chmod($dst, $e['mode']);
            $tops[(string) strstr($e['path'] . '/', '/', true)] = true;
        }
        foreach (CoreFiles::DIRS as $d) {
            if (!isset($tops[$d])) {
                Fs::rmTree($work);
                throw new Refuse('E_DRIFT', 'snapshot lacks ' . $d);
            }
        }
        $moves = [];
        foreach (array_keys($tops) as $top) {
            $moves[] = [$top, true];
        }
        foreach ($added as $f) {
            if (!isset($tops[$f]) && strpos($f, '/') === false && is_file($root . '/' . $f)) {
                $moves[] = [$f, false];
            }
        }
        Fs::mkdir($work . '/old', 0755);
        $journal = [];
        try {
            foreach ($moves as [$top, $in]) {
                if (file_exists($root . '/' . $top)) {
                    self::move($root . '/' . $top, $work . '/old/' . $top, $journal);
                }
                if ($in) {
                    self::move($work . '/new/' . $top, $root . '/' . $top, $journal);
                }
            }
        } catch (Refuse $e) {
            self::undo($journal);
            Fs::rmTree($work . '/new');
            throw $e;
        }
        CoreFiles::opcacheInvalidate($root);
        Fs::mkdir($quarantine);
        Fs::rmTree($quarantine . '/core');
        if (!@rename($work . '/old', $quarantine . '/core')) {
            self::copyTree($work . '/old', $quarantine . '/core');
        }
        Fs::rmTree($work);
        $paths = array_map(static fn ($e) => $e['path'], $entries);
        $now = Snapshot::manifestOfFiles($root, $paths);
        // wp-admin/ and wp-includes/ hold exactly the snapshot's files (root files of others are not judged here)
        $present = CoreFiles::present($root);
        $extra = $present === null ? ['?'] : array_filter(array_diff($present, $paths), static fn ($p) => strpos($p, '/') !== false);
        return ['files' => count($entries), 'manifest_ok' => $now !== null && hash_equals($raw, $now) && $extra === []];
    }

    /** @param array<int,array{0:string,1:string}> $journal */
    public static function move(string $from, string $to, array &$journal): void
    {
        if (!@rename($from, $to)) {
            throw new Refuse('E_ENV', 'cannot move ' . basename($from));
        }
        $journal[] = [$from, $to];
    }

    /** @param array<int,array{0:string,1:string}> $journal */
    public static function undo(array $journal): void
    {
        foreach (array_reverse($journal) as [$from, $to]) {
            @rename($to, $from);
        }
    }

    /** Copy a directory tree (quarantine on another file system), then remove the source. */
    private static function copyTree(string $src, string $dst): void
    {
        $files = Fs::files($src);
        if ($files === null) {
            return; // keep it where it is rather than lose it
        }
        foreach ($files as $rel) {
            if (!Fs::mkdir(dirname($dst . '/' . $rel)) || !@copy($src . '/' . $rel, $dst . '/' . $rel)) {
                return;
            }
        }
        Fs::rmTree($src);
    }
}
