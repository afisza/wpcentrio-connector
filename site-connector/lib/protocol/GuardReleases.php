<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Released guard must-use files (protocol/guard-releases.json, format guard-releases/1): the SHA-256 of
 * mu-plugins/<slug>-guard.php of every released connector package. The guard copy in mu-plugins is refreshed only when
 * the connector installs it (arming an update, quarantine, connector ≥ 0.7.2 also after its own update), so a site may
 * still carry the guard of an earlier release. Such a byte-identical copy is ours; any other content under that name is not
 * (it stays struct.mu_unknown). Used by the build tool (appends a release, ships the list in the build manifest), the
 * connector's scan (own files) and the App's verdicts.
 */
final class GuardReleases
{
    public const FORMAT = 'guard-releases/1';

    public const NOTE_PREFIX = 'Plik ochronny łącznika';

    /**
     * @return array{slug:string,releases:list<array{version:string,sha256:string}>}
     * @throws ProtocolException on any malformed part
     */
    public static function parse(string $json): array
    {
        $d = json_decode($json, true, 8);
        if (!is_array($d) || ($d['format'] ?? null) !== self::FORMAT || !is_string($d['slug'] ?? null)
            || preg_match('/\A[a-z0-9][a-z0-9-]{1,40}\z/', $d['slug']) !== 1 || !is_array($d['releases'] ?? null)) {
            throw new ProtocolException('guard-releases: bad document');
        }
        $out = [];
        foreach ($d['releases'] as $r) {
            if (!is_array($r) || !is_string($r['version'] ?? null) || preg_match('/\A[0-9][0-9A-Za-z.+-]{0,30}\z/', $r['version']) !== 1
                || !is_string($r['sha256'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $r['sha256']) !== 1) {
                throw new ProtocolException('guard-releases: bad release entry');
            }
            $out[] = ['version' => $r['version'], 'sha256' => $r['sha256']];
        }
        return ['slug' => $d['slug'], 'releases' => $out];
    }

    /**
     * sha256 => version of the released guards of $slug (empty when the list belongs to another slug: the guard bytes
     * carry the slug, so another brand's hashes never match).
     * @param array{slug:string,releases:list<array{version:string,sha256:string}>} $doc
     * @return array<string,string>
     */
    public static function bySha(array $doc, string $slug): array
    {
        if ($doc['slug'] !== $slug) {
            return [];
        }
        $out = [];
        foreach ($doc['releases'] as $r) {
            $out[$r['sha256']] = $r['version'];
        }
        return $out;
    }

    /** Polish note shown with a released guard copy that is not the current package's. */
    public static function note(string $version): string
    {
        return self::NOTE_PREFIX . ' (wersja ' . $version . ') — znany plik z wydanego pakietu; odświeży się przy najbliższej aktualizacji łącznika.';
    }

    public static function isNote(?string $note): bool
    {
        return is_string($note) && strncmp($note, self::NOTE_PREFIX . ' (wersja ', strlen(self::NOTE_PREFIX . ' (wersja ')) === 0;
    }
}
