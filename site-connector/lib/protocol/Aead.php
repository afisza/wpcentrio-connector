<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Encrypted chunk records of a backup set (SLICE-3 §2, SECURITY_ARCHITECTURE §5 "Backup DEK").
 *
 *   record    = nonce (12 B, random per record) ‖ ciphertext ‖ tag (16 B)          AES-256-GCM, key = DEK of set `set_no`
 *   plaintext = U8(flags) ‖ payload        flags bit 0: payload is raw DEFLATE (level 3) of the data; other bits 0
 *   AAD       = LP(site_id) ‖ U32(set_no) ‖ LP(name)
 *   name      = "c/<chunk id hex>" for a data chunk (file part, table schema, SQL range), "m/<index>" for a manifest part
 *   chunk id  = HMAC-SHA-256(site chunk key, data)  (dedup per site; storage never sees a plain hash)
 *
 * set_no in the AAD is the set whose DEK encrypted the record (a later incremental set reuses the record and
 * names that set as `s` in its chunk index). An object ("o/<hex>") is either a pack (records concatenated, found by
 * offset/length through the chunk index) or exactly one manifest record.
 * AES-GCM needs ext-openssl (the connector refuses backups without it: E_ENV).
 */
final class Aead
{
    public const NONCE_BYTES = 12;
    public const TAG_BYTES = 16;
    public const KEY_BYTES = 32;
    public const FLAG_DEFLATE = 1;
    /** Plain chunk size of file data (4 MiB). */
    public const CHUNK_BYTES = 4194304;
    /** Upper bound of one record (chunk + deflate overhead + header). */
    public const MAX_RECORD = 4194304 + 65536;

    public static function available(): bool
    {
        return function_exists('openssl_encrypt') && in_array('aes-256-gcm', openssl_get_cipher_methods(), true);
    }

    public static function aad(string $siteId, int $setNo, string $name): string
    {
        if (!Uuid::isCanonical($siteId) || !self::isRecordName($name)) {
            throw new ProtocolException('aad: bad site_id or record name');
        }
        return Bytes::lp($siteId) . Bytes::u32($setNo) . Bytes::lp($name);
    }

    public static function isRecordName(string $name): bool
    {
        return preg_match('#\A(?:c/[0-9a-f]{64}|m/(?:0|[1-9][0-9]{0,8}))\z#', $name) === 1;
    }

    public static function chunkName(string $chunkIdHex): string
    {
        return 'c/' . $chunkIdHex;
    }

    /**
     * Encrypt one chunk. $compress = try DEFLATE-3 (kept only when it saves ≥ 5 %).
     * $nonce is for test vectors only; production always passes null (random).
     */
    public static function seal(string $dek, string $siteId, int $setNo, string $name, string $data, bool $compress, ?string $nonce = null): string
    {
        if (strlen($dek) !== self::KEY_BYTES) {
            throw new ProtocolException('DEK must be 32 bytes');
        }
        if (!self::available()) {
            throw new ProtocolException('AES-256-GCM needs ext-openssl');
        }
        $flags = 0;
        $payload = $data;
        if ($compress && $data !== '') {
            // Probe 32 KiB first: deflating incompressible bytes costs ~10x the CPU of encrypting them (P1).
            $try = strlen($data) <= 65536 || strlen((string) gzdeflate(substr($data, 0, 32768), 1)) < 0.9 * 32768;
            if ($try) {
                $z = gzdeflate($data, 3);
                if (is_string($z) && strlen($z) < 0.95 * strlen($data)) {
                    $payload = $z;
                    $flags = self::FLAG_DEFLATE;
                }
                unset($z);
            }
        }
        $nonce = $nonce ?? random_bytes(self::NONCE_BYTES);
        if (strlen($nonce) !== self::NONCE_BYTES) {
            throw new ProtocolException('nonce must be 12 bytes');
        }
        $tag = '';
        $ct = openssl_encrypt(chr($flags) . $payload, 'aes-256-gcm', $dek, OPENSSL_RAW_DATA, $nonce, $tag, self::aad($siteId, $setNo, $name), self::TAG_BYTES);
        if (!is_string($ct) || strlen($tag) !== self::TAG_BYTES) {
            throw new ProtocolException('encryption failed');
        }
        return $nonce . $ct . $tag;
    }

    /** Decrypt and authenticate one record; returns the original data (inflated when flagged). */
    public static function open(string $dek, string $siteId, int $setNo, string $name, string $record, int $maxData = self::CHUNK_BYTES): string
    {
        if (strlen($dek) !== self::KEY_BYTES) {
            throw new ProtocolException('DEK must be 32 bytes');
        }
        if (!self::available()) {
            throw new ProtocolException('AES-256-GCM needs ext-openssl');
        }
        $len = strlen($record);
        if ($len < self::NONCE_BYTES + 1 + self::TAG_BYTES || $len > self::MAX_RECORD + 64) {
            throw new ProtocolException('record length');
        }
        $nonce = substr($record, 0, self::NONCE_BYTES);
        $tag = substr($record, -self::TAG_BYTES);
        $ct = substr($record, self::NONCE_BYTES, $len - self::NONCE_BYTES - self::TAG_BYTES);
        $plain = openssl_decrypt($ct, 'aes-256-gcm', $dek, OPENSSL_RAW_DATA, $nonce, $tag, self::aad($siteId, $setNo, $name));
        if (!is_string($plain) || $plain === '') {
            throw new ProtocolException('record authentication failed');
        }
        $flags = ord($plain[0]);
        $payload = (string) substr($plain, 1);
        unset($plain);
        if ($flags === 0) {
            return $payload;
        }
        if ($flags !== self::FLAG_DEFLATE) {
            throw new ProtocolException('record flags');
        }
        $data = @gzinflate($payload, $maxData);
        if (!is_string($data)) {
            throw new ProtocolException('record inflate failed');
        }
        return $data;
    }

    /** HMAC-SHA-256 through openssl_digest when present (25x faster than ext-hash on some builds, P1 §7.1). */
    public static function chunkId(string $chunkKey, string $data): string
    {
        if (strlen($chunkKey) !== 32) {
            throw new ProtocolException('chunk key must be 32 bytes');
        }
        if (!function_exists('openssl_digest')) {
            return hash_hmac('sha256', $data, $chunkKey, true);
        }
        $k = str_pad($chunkKey, 64, "\0");
        return (string) openssl_digest(($k ^ str_repeat("\x5c", 64)) . openssl_digest(($k ^ str_repeat("\x36", 64)) . $data, 'sha256', true), 'sha256', true);
    }

    /** SHA-256 (raw) through openssl_digest when present. */
    public static function sha256(string $data): string
    {
        return function_exists('openssl_digest') ? (string) openssl_digest($data, 'sha256', true) : hash('sha256', $data, true);
    }
}
