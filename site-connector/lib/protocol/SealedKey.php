<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Signer key file of the dev ceremony (SLICE-1 §3): the 64-byte Ed25519
 * secret key sealed with crypto_secretbox under a 32-byte KEK (hex in .env).
 *
 * {"format":"platform-signer-key/1","half":"A","generation":1,"public_key":"<hex>",
 *  "alg":"xsalsa20poly1305","nonce":"<hex 24 B>","ciphertext":"<hex>","created_at":"<RFC 3339>"}
 */
final class SealedKey
{
    public const FORMAT = 'platform-signer-key/1';

    public static function seal(string $sk, string $kekHex, string $half, int $generation, ?int $now = null): string
    {
        $kek = self::kek($kekHex);
        $pub = Crypto::publicFromSecret($sk);
        $nonce = random_bytes(24);
        $doc = [
            'format' => self::FORMAT,
            'half' => $half,
            'generation' => $generation,
            'public_key' => bin2hex($pub),
            'alg' => 'xsalsa20poly1305',
            'nonce' => bin2hex($nonce),
            'ciphertext' => bin2hex(Crypto::secretbox($sk, $nonce, $kek)),
            'created_at' => gmdate('Y-m-d\TH:i:s\Z', $now ?? time()),
        ];
        return json_encode($doc, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    }

    /**
     * @return array{sk:string,pub:string,half:string,generation:int}
     */
    public static function open(string $json, string $kekHex): array
    {
        $doc = json_decode($json, true);
        if (!is_array($doc) || ($doc['format'] ?? null) !== self::FORMAT || ($doc['alg'] ?? null) !== 'xsalsa20poly1305') {
            throw new ProtocolException('sealed key: unknown format');
        }
        foreach (['half', 'public_key', 'nonce', 'ciphertext'] as $k) {
            if (!isset($doc[$k]) || !is_string($doc[$k])) {
                throw new ProtocolException('sealed key: missing ' . $k);
            }
        }
        if (!isset($doc['generation']) || !is_int($doc['generation'])) {
            throw new ProtocolException('sealed key: missing generation');
        }
        $pub = Bytes::fromHex($doc['public_key'], 32);
        $sk = Crypto::secretboxOpen(Bytes::fromHex($doc['ciphertext']), Bytes::fromHex($doc['nonce'], 24), self::kek($kekHex));
        if (strlen($sk) !== 64 || !hash_equals($pub, Crypto::publicFromSecret($sk))) {
            throw new ProtocolException('sealed key: public key does not match');
        }
        return ['sk' => $sk, 'pub' => $pub, 'half' => $doc['half'], 'generation' => $doc['generation']];
    }

    private static function kek(string $hex): string
    {
        $hex = strtolower(trim($hex));
        return Bytes::fromHex($hex, 32);
    }
}
