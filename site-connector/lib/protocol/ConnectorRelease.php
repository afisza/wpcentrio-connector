<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * D86: the signed description of a released connector package, offered to WordPress's own update check.
 *
 * Document (JSON, public): {"format":"connector-release/1","release":{…},"sig":"<base64>"}
 * Signature: root over LP("NWP-RELEASE/1") || LP(canonical JSON of release). The place the files are downloaded from (GitHub)
 * is not trusted: without the root key nobody can make a site install anything, whatever is uploaded there.
 */
final class ConnectorRelease
{
    public const FORMAT = 'connector-release/1';
    public const TYPE = 'NWP-RELEASE/1';
    /** A document is a few KB. */
    public const MAX_BYTES = 65536;
    public const MAX_PACKAGE_BYTES = 20971520;

    private const KEYS = ['changes', 'package', 'profile', 'released_at', 'requires', 'requires_php', 'sha256', 'size', 'slug', 'tested', 'version'];

    /** @param array<string,mixed> $release */
    public static function create(array $release, string $rootSk): string
    {
        self::check($release);
        return Json::canonical(['format' => self::FORMAT, 'release' => $release, 'sig' => base64_encode(Crypto::sign(self::message($release), $rootSk))]) . "\n";
    }

    /**
     * @return array{changes:string[],package:string,profile:string,released_at:string,requires:string,requires_php:string,sha256:string,size:int,slug:string,tested:string,version:string}
     */
    public static function parse(string $doc, string $rootPub): array
    {
        if ($doc === '' || strlen($doc) > self::MAX_BYTES) {
            throw new ProtocolException('release: size');
        }
        $d = json_decode($doc, true, 8);
        if (!is_array($d) || ($d['format'] ?? null) !== self::FORMAT || !is_array($d['release'] ?? null) || !is_string($d['sig'] ?? null)) {
            throw new ProtocolException('release: format');
        }
        self::check($d['release']);
        $sig = base64_decode($d['sig'], true);
        if ($sig === false || !Crypto::verify($sig, self::message($d['release']), $rootPub)) {
            throw new ProtocolException('release: signature');
        }
        return $d['release'];
    }

    public static function isVersion(string $v): bool
    {
        return preg_match('/\A(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}\z/', $v) === 1;
    }

    /** @param array<string,mixed> $release */
    private static function message(array $release): string
    {
        return Bytes::lp(self::TYPE) . Bytes::lp(Json::canonical($release));
    }

    /** @param array<mixed> $r */
    private static function check(array $r): void
    {
        $keys = array_keys($r);
        sort($keys);
        if ($keys !== self::KEYS) {
            throw new ProtocolException('release: fields');
        }
        foreach (['package', 'profile', 'released_at', 'requires', 'requires_php', 'sha256', 'slug', 'tested', 'version'] as $k) {
            if (!is_string($r[$k])) {
                throw new ProtocolException('release: ' . $k);
            }
        }
        $wp = '/\A[1-9][0-9]?\.[0-9]{1,2}(?:\.[0-9]{1,2})?\z/';
        if (preg_match('/\A[a-z0-9][a-z0-9-]{1,40}\z/', $r['slug']) !== 1 || !in_array($r['profile'], ['dev', 'release'], true) || !self::isVersion($r['version'])
            || preg_match('#\Ahttps?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._-]+)+\z#', $r['package']) !== 1 || strlen($r['package']) > 300
            || strpos($r['package'], '/..') !== false || preg_match('/\A[0-9a-f]{64}\z/', $r['sha256']) !== 1
            || !is_int($r['size']) || $r['size'] < 1 || $r['size'] > self::MAX_PACKAGE_BYTES
            || preg_match($wp, $r['requires']) !== 1 || preg_match($wp, $r['requires_php']) !== 1 || preg_match($wp, $r['tested']) !== 1
            || preg_match('/\A20[0-9]{2}-[01][0-9]-[0-3][0-9]\z/', $r['released_at']) !== 1) {
            throw new ProtocolException('release: value');
        }
        if (!is_array($r['changes']) || $r['changes'] === [] || count($r['changes']) > 30 || array_keys($r['changes']) !== range(0, count($r['changes']) - 1)) {
            throw new ProtocolException('release: changes');
        }
        foreach ($r['changes'] as $c) {
            if (!is_string($c) || $c === '' || strlen($c) > 1000 || preg_match('/[\x00-\x1f\x7f]/', $c) === 1 || preg_match('//u', $c) !== 1) {
                throw new ProtocolException('release: changes');
            }
        }
    }
}
