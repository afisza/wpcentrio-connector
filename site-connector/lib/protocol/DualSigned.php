<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Messages signed by key A and countersigned by key B:
 * sigA = Ed25519(A, X) ; sigB = Ed25519(B, X || LP(sigA)).
 */
trait DualSigned
{
    abstract public function encode(): string;

    public function signA(string $skA): string
    {
        return Crypto::sign($this->encode(), $skA);
    }

    public function signB(string $sigA, string $skB): string
    {
        Text::len($sigA, Crypto::SIG_BYTES, 'sigA');
        return Crypto::sign($this->encode() . Bytes::lp($sigA), $skB);
    }

    public function verifyA(string $sigA, string $pubA): bool
    {
        return Crypto::verify($sigA, $this->encode(), $pubA);
    }

    public function verifyB(string $sigB, string $sigA, string $pubB): bool
    {
        if (strlen($sigA) !== Crypto::SIG_BYTES) {
            return false;
        }
        return Crypto::verify($sigB, $this->encode() . Bytes::lp($sigA), $pubB);
    }

    /** Raw SHA-256 of the encoded message. */
    public function hash(): string
    {
        return Bytes::sha256($this->encode());
    }
}
