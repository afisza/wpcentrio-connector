<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * CERT = LP("NWP-CERT/1") || LP(half "A"|"B") || U32(generation) || LP(pub 32B)
 *        || U64(not_before) || U64(not_after) ; signature: root over CERT
 */
final class Cert
{
    public const TYPE = 'NWP-CERT/1';

    public string $half = '';
    public int $generation = 0;
    public string $pub = '';
    public int $notBefore = 0;
    public int $notAfter = 0;

    public static function create(string $half, int $generation, string $pub, int $notBefore, int $notAfter): self
    {
        $c = new self();
        $c->half = $half;
        $c->generation = $generation;
        $c->pub = $pub;
        $c->notBefore = $notBefore;
        $c->notAfter = $notAfter;
        $c->validate();
        return $c;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->half) . Bytes::u32($this->generation)
            . Bytes::lp($this->pub) . Bytes::u64($this->notBefore) . Bytes::u64($this->notAfter);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $c = new self();
        $c->half = $r->lp(1);
        $c->generation = $r->u32();
        $c->pub = $r->lpExact(32);
        $c->notBefore = $r->u64();
        $c->notAfter = $r->u64();
        $r->end();
        $c->validate();
        return $c;
    }

    /** Root signature over the encoded certificate. */
    public function verify(string $sig, string $rootPub): bool
    {
        return Crypto::verify($sig, $this->encode(), $rootPub);
    }

    public function sign(string $rootSk): string
    {
        return Crypto::sign($this->encode(), $rootSk);
    }

    public function isValidAt(int $now): bool
    {
        return $now >= $this->notBefore && $now <= $this->notAfter;
    }

    private function validate(): void
    {
        if ($this->half !== 'A' && $this->half !== 'B') {
            throw new ProtocolException('cert: half must be A or B');
        }
        if ($this->generation < 1 || $this->generation > Bytes::U32_MAX) {
            throw new ProtocolException('cert: generation must be >= 1');
        }
        Text::len($this->pub, 32, 'cert pub');
        if ($this->notBefore < 0 || $this->notAfter < $this->notBefore) {
            throw new ProtocolException('cert: bad validity window');
        }
    }
}
