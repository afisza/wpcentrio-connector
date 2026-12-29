<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Ed25519 / X25519 / HMAC / secretbox.
 *
 * Backend "ext": the sodium extension, called through fully qualified global
 * functions (a leading backslash, so a function planted in this namespace by
 * another plugin is never picked up).
 * Backend "compat": WordPress's bundled sodium_compat, called by class
 * (\ParagonIE_Sodium_Compat::...), never through global functions that
 * another plugin could have defined. The caller (the connector) loads the
 * library by absolute path and then calls Crypto::useCompat().
 *
 * Both backends reject non-canonical S (libsodium >= 1.0.16 and
 * sodium_compat check S < L) and small-order public keys.
 */
final class Crypto
{
    public const SIG_BYTES = 64;
    public const PUB_BYTES = 32;
    public const SK_BYTES = 64;
    public const SEED_BYTES = 32;

    /** @var string|null null = auto (ext when loaded, else error) */
    private static ?string $backend = null;

    public static function backend(): string
    {
        if (self::$backend !== null) {
            return self::$backend;
        }
        if (extension_loaded('sodium')) {
            return 'ext';
        }
        throw new ProtocolException('no Ed25519 backend: ext-sodium missing and Crypto::useCompat() not called');
    }

    /**
     * Use sodium_compat by class. The class must already be loaded (by
     * absolute path) by the caller; this method does not autoload anything.
     */
    public static function useCompat(): void
    {
        if (!class_exists('ParagonIE_Sodium_Compat', false)) {
            throw new ProtocolException('ParagonIE_Sodium_Compat is not loaded');
        }
        self::$backend = 'compat';
    }

    public static function useExtension(): void
    {
        if (!extension_loaded('sodium')) {
            throw new ProtocolException('ext-sodium is not loaded');
        }
        self::$backend = 'ext';
    }

    /** Back to automatic selection (tests). */
    public static function resetBackend(): void
    {
        self::$backend = null;
    }

    public static function verify(string $sig, string $msg, string $pub): bool
    {
        if (strlen($sig) !== self::SIG_BYTES || strlen($pub) !== self::PUB_BYTES) {
            return false;
        }
        try {
            if (self::backend() === 'ext') {
                return \sodium_crypto_sign_verify_detached($sig, $msg, $pub);
            }
            return (bool) \ParagonIE_Sodium_Compat::crypto_sign_verify_detached($sig, $msg, $pub);
        } catch (ProtocolException $e) {
            throw $e;
        } catch (\Throwable $e) {
            // Malformed keys (e.g. small order) end here: not valid.
            return false;
        }
    }

    public static function sign(string $msg, string $sk): string
    {
        if (strlen($sk) !== self::SK_BYTES) {
            throw new ProtocolException('Ed25519 secret key must be 64 bytes');
        }
        if (self::backend() === 'ext') {
            return \sodium_crypto_sign_detached($msg, $sk);
        }
        return \ParagonIE_Sodium_Compat::crypto_sign_detached($msg, $sk);
    }

    /** @return array{0:string,1:string} [secret key 64 B, public key 32 B] */
    public static function keypair(): array
    {
        return self::keypairFromSeed(random_bytes(self::SEED_BYTES));
    }

    /** Deterministic Ed25519 key pair from a 32-byte seed (test vectors, ceremony). */
    public static function keypairFromSeed(string $seed): array
    {
        if (strlen($seed) !== self::SEED_BYTES) {
            throw new ProtocolException('seed must be 32 bytes');
        }
        if (self::backend() === 'ext') {
            $kp = \sodium_crypto_sign_seed_keypair($seed);
            return [\sodium_crypto_sign_secretkey($kp), \sodium_crypto_sign_publickey($kp)];
        }
        $kp = \ParagonIE_Sodium_Compat::crypto_sign_seed_keypair($seed);
        return [
            \ParagonIE_Sodium_Compat::crypto_sign_secretkey($kp),
            \ParagonIE_Sodium_Compat::crypto_sign_publickey($kp),
        ];
    }

    /** Public key of an Ed25519 secret key. */
    public static function publicFromSecret(string $sk): string
    {
        if (strlen($sk) !== self::SK_BYTES) {
            throw new ProtocolException('Ed25519 secret key must be 64 bytes');
        }
        if (self::backend() === 'ext') {
            return \sodium_crypto_sign_publickey_from_secretkey($sk);
        }
        return \ParagonIE_Sodium_Compat::crypto_sign_publickey_from_secretkey($sk);
    }

    /** @return array{0:string,1:string} X25519 [secret key 32 B, public key 32 B] */
    public static function boxKeypair(): array
    {
        return self::boxKeypairFromSeed(random_bytes(self::SEED_BYTES));
    }

    public static function boxKeypairFromSeed(string $seed): array
    {
        if (strlen($seed) !== self::SEED_BYTES) {
            throw new ProtocolException('seed must be 32 bytes');
        }
        if (self::backend() === 'ext') {
            $kp = \sodium_crypto_box_seed_keypair($seed);
            return [\sodium_crypto_box_secretkey($kp), \sodium_crypto_box_publickey($kp)];
        }
        $kp = \ParagonIE_Sodium_Compat::crypto_box_seed_keypair($seed);
        return [
            \ParagonIE_Sodium_Compat::crypto_box_secretkey($kp),
            \ParagonIE_Sodium_Compat::crypto_box_publickey($kp),
        ];
    }

    public static function hmac(string $key, string $msg): string
    {
        return hash_hmac('sha256', $msg, $key, true);
    }

    /** Constant-time comparison. */
    public static function equals(string $known, string $user): bool
    {
        return hash_equals($known, $user);
    }

    /**
     * Sealed box (crypto_box_seal, X25519 + XSalsa20-Poly1305, anonymous sender) to a 32-byte X25519
     * public key. Slice 3: set DEKs to the organization key; DEK bundles to a site.
     */
    public static function boxSeal(string $plain, string $recipientPub): string
    {
        if (strlen($recipientPub) !== self::PUB_BYTES) {
            throw new ProtocolException('box seal: public key must be 32 bytes');
        }
        if (self::backend() === 'ext') {
            return \sodium_crypto_box_seal($plain, $recipientPub);
        }
        return \ParagonIE_Sodium_Compat::crypto_box_seal($plain, $recipientPub);
    }

    /** Open a sealed box with the recipient's X25519 [secret 32 B, public 32 B]. */
    public static function boxSealOpen(string $sealed, string $recipientSk, string $recipientPub): string
    {
        if (strlen($recipientSk) !== 32 || strlen($recipientPub) !== self::PUB_BYTES) {
            throw new ProtocolException('box seal: X25519 keys must be 32 bytes');
        }
        if (strlen($sealed) < 48) {
            throw new ProtocolException('box seal: too short');
        }
        try {
            if (self::backend() === 'ext') {
                $out = \sodium_crypto_box_seal_open($sealed, \sodium_crypto_box_keypair_from_secretkey_and_publickey($recipientSk, $recipientPub));
            } else {
                $out = \ParagonIE_Sodium_Compat::crypto_box_seal_open($sealed,
                    \ParagonIE_Sodium_Compat::crypto_box_keypair_from_secretkey_and_publickey($recipientSk, $recipientPub));
            }
        } catch (ProtocolException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new ProtocolException('box seal: cannot open');
        }
        if (!is_string($out)) {
            throw new ProtocolException('box seal: cannot open');
        }
        return $out;
    }

    /** X25519 public key of an Ed25519 public key (the site's box key derived from S_pub, SLICE-3 §3). */
    public static function edPkToCurve(string $edPub): string
    {
        if (strlen($edPub) !== self::PUB_BYTES) {
            throw new ProtocolException('Ed25519 public key must be 32 bytes');
        }
        try {
            if (self::backend() === 'ext') {
                return \sodium_crypto_sign_ed25519_pk_to_curve25519($edPub);
            }
            return \ParagonIE_Sodium_Compat::crypto_sign_ed25519_pk_to_curve25519($edPub);
        } catch (\Throwable $e) {
            throw new ProtocolException('Ed25519 public key cannot be converted');
        }
    }

    /** X25519 secret key of an Ed25519 secret key (64 B). */
    public static function edSkToCurve(string $edSk): string
    {
        if (strlen($edSk) !== self::SK_BYTES) {
            throw new ProtocolException('Ed25519 secret key must be 64 bytes');
        }
        if (self::backend() === 'ext') {
            return \sodium_crypto_sign_ed25519_sk_to_curve25519($edSk);
        }
        return \ParagonIE_Sodium_Compat::crypto_sign_ed25519_sk_to_curve25519($edSk);
    }

    /** XSalsa20-Poly1305 (crypto_secretbox); key 32 B, nonce 24 B. */
    public static function secretbox(string $plain, string $nonce, string $key): string
    {
        if (strlen($key) !== 32 || strlen($nonce) !== 24) {
            throw new ProtocolException('secretbox: key 32 B, nonce 24 B');
        }
        if (self::backend() === 'ext') {
            return \sodium_crypto_secretbox($plain, $nonce, $key);
        }
        return \ParagonIE_Sodium_Compat::crypto_secretbox($plain, $nonce, $key);
    }

    public static function secretboxOpen(string $cipher, string $nonce, string $key): string
    {
        if (strlen($key) !== 32 || strlen($nonce) !== 24) {
            throw new ProtocolException('secretbox: key 32 B, nonce 24 B');
        }
        if (self::backend() === 'ext') {
            $out = \sodium_crypto_secretbox_open($cipher, $nonce, $key);
        } else {
            $out = \ParagonIE_Sodium_Compat::crypto_secretbox_open($cipher, $nonce, $key);
        }
        if (!is_string($out)) {
            throw new ProtocolException('secretbox: authentication failed');
        }
        return $out;
    }
}
