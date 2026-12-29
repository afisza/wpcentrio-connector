<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * REFUSE = LP("NWP-REFUSE/1") || LP(SHA-256(M) raw) || LP(SHA-256(body) raw) || LP(op_id)
 *          || LP(code "E_…") || U64(counter) || U64(ts) ; sigS over REFUSE
 */
final class Refusal
{
    public const TYPE = 'NWP-REFUSE/1';
    /** Connector codes of CONTRACT.md "Error codes". */
    public const CODES = ['E_SIG', 'E_REPLAY', 'E_CLOCK', 'E_GEN', 'E_ORG', 'E_HOST', 'E_SCHEMA', 'E_CLASS',
        'E_POLICY', 'E_PAUSED', 'E_UNPAIRED', 'E_DRIFT', 'E_HASH', 'E_RATE', 'E_BUSY', 'E_CONFLICT',
        'E_REWOUND', 'E_MULTISITE', 'E_ENV', 'E_DISK'];

    public string $mHash = '';
    public string $bodyHash = '';
    public string $opId = '';
    public string $code = '';
    public int $counter = 0;
    public int $ts = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $x = new self();
        foreach (['mHash', 'bodyHash', 'opId', 'code'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('refusal: missing ' . $k);
            }
            $x->$k = $f[$k];
        }
        foreach (['counter', 'ts'] as $k) {
            if (!isset($f[$k]) || !is_int($f[$k])) {
                throw new ProtocolException('refusal: missing ' . $k);
            }
            $x->$k = $f[$k];
        }
        $x->validate();
        return $x;
    }

    public function encode(): string
    {
        $this->validate();
        return Bytes::lp(self::TYPE) . Bytes::lp($this->mHash) . Bytes::lp($this->bodyHash)
            . Bytes::lp($this->opId) . Bytes::lp($this->code) . Bytes::u64($this->counter) . Bytes::u64($this->ts);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $x = new self();
        $x->mHash = $r->lpExact(32);
        $x->bodyHash = $r->lpExact(32);
        $x->opId = $r->lp(36);
        $x->code = $r->lp(16);
        $x->counter = $r->u64();
        $x->ts = $r->u64();
        $r->end();
        $x->validate();
        return $x;
    }

    public function sign(string $skS): string
    {
        return Crypto::sign($this->encode(), $skS);
    }

    public function verify(string $sigS, string $sPub): bool
    {
        return Crypto::verify($sigS, $this->encode(), $sPub);
    }

    private function validate(): void
    {
        Text::len($this->mHash, 32, 'M hash');
        Text::len($this->bodyHash, 32, 'body hash');
        Text::uuid($this->opId, 'op_id');
        if (!in_array($this->code, self::CODES, true)) {
            throw new ProtocolException('refusal: unknown code');
        }
        Text::uint($this->counter, PHP_INT_MAX, 'counter');
        Text::uint($this->ts, PHP_INT_MAX, 'ts');
    }
}
