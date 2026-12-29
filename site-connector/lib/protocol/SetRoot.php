<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Set root object `{prefix}sets/<n>.json` (SLICE-3 §2), canonical JSON, written by the site through an upload
 * like any object (If-None-Match: a retry after a crash produces the same bytes, so 412 means "already there"):
 *
 * {"created_at":"2026-12-04T10:00:00Z","dek_sets":[1,2],"format":"nwp-backup/1","manifest":["o/<hex>",…],
 *  "prev_set_no":1|null,"sealed_dek":"<b64u crypto_box_seal(DEK, org_pub)>","set_no":2,"set_root":"<hex>",
 *  "site_id":"<uuid>","stats":{"bytes":n,"files":n,"rows":n,"tables":n}}
 *
 * dek_sets (addition to the slice text): every set whose DEK encrypted a chunk of this set (the chunk index "s"),
 * so the broker knows which DEKs a restore ticket needs. sealed_dek is the DEK of this set (always in dek_sets).
 */
final class SetRoot
{
    public const FORMAT = 'nwp-backup/1';
    public const MAX_BYTES = 1048576;
    private const KEYS = ['created_at', 'dek_sets', 'format', 'manifest', 'prev_set_no', 'sealed_dek', 'set_no', 'set_root', 'site_id', 'stats'];

    /**
     * @param array<string,mixed> $f keys as in the JSON (format added)
     */
    public static function build(array $f): string
    {
        $f['format'] = self::FORMAT;
        ksort($f, SORT_STRING);
        $stats = (array) ($f['stats'] ?? []);
        ksort($stats, SORT_STRING);
        $f['stats'] = $stats;
        self::check($f);
        return Json::canonical($f);
    }

    /** @return array<string,mixed> */
    public static function parse(string $bytes): array
    {
        if (strlen($bytes) > self::MAX_BYTES) {
            throw new ProtocolException('set root too large');
        }
        $v = json_decode($bytes, true, 8);
        if (!is_array($v)) {
            throw new ProtocolException('set root: JSON object');
        }
        self::check($v);
        if (Json::canonical($v) !== $bytes) {
            throw new ProtocolException('set root: not canonical');
        }
        return $v;
    }

    /** @param array<string,mixed> $v */
    private static function check(array $v): void
    {
        $keys = array_keys($v);
        sort($keys);
        if ($keys !== self::KEYS) {
            throw new ProtocolException('set root: fields');
        }
        if ($v['format'] !== self::FORMAT || !is_string($v['site_id']) || !Uuid::isCanonical($v['site_id'])) {
            throw new ProtocolException('set root: format / site_id');
        }
        if (!is_int($v['set_no']) || $v['set_no'] < 1 || $v['set_no'] > Bytes::U32_MAX
            || !($v['prev_set_no'] === null || (is_int($v['prev_set_no']) && $v['prev_set_no'] >= 1 && $v['prev_set_no'] < $v['set_no']))) {
            throw new ProtocolException('set root: set numbers');
        }
        if (!is_string($v['created_at']) || preg_match('/\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z/', $v['created_at']) !== 1) {
            throw new ProtocolException('set root: created_at');
        }
        if (!is_string($v['sealed_dek']) || strlen(Bytes::fromB64u($v['sealed_dek'])) !== 32 + 48) {
            throw new ProtocolException('set root: sealed_dek');
        }
        if (!is_string($v['set_root']) || preg_match('/\A[0-9a-f]{64}\z/', $v['set_root']) !== 1) {
            throw new ProtocolException('set root: set_root');
        }
        if (!is_array($v['manifest']) || $v['manifest'] === [] || count($v['manifest']) > 100000) {
            throw new ProtocolException('set root: manifest');
        }
        foreach ($v['manifest'] as $n) {
            if (!is_string($n) || !Storage::isObjectName($n)) {
                throw new ProtocolException('set root: manifest entry');
            }
        }
        if (count(array_unique($v['manifest'])) !== count($v['manifest']) || array_keys($v['manifest']) !== range(0, count($v['manifest']) - 1)) {
            throw new ProtocolException('set root: manifest entries must be unique');
        }
        if (!is_array($v['dek_sets']) || $v['dek_sets'] === [] || !in_array($v['set_no'], $v['dek_sets'], true)) {
            throw new ProtocolException('set root: dek_sets');
        }
        $prev = 0;
        foreach ($v['dek_sets'] as $s) {
            if (!is_int($s) || $s <= $prev || $s > $v['set_no']) {
                throw new ProtocolException('set root: dek_sets ascending');
            }
            $prev = $s;
        }
        $st = $v['stats'];
        if (!is_array($st) || array_keys($st) !== ['bytes', 'files', 'rows', 'tables']) {
            throw new ProtocolException('set root: stats');
        }
        foreach ($st as $x) {
            if (!is_int($x) || $x < 0) {
                throw new ProtocolException('set root: stats');
            }
        }
    }
}
