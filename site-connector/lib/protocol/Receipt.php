<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * RCPT = LP("NWP-RCPT/1") || LP(SHA-256(M) raw) || LP(SHA-256(body) raw) || LP(op_id)
 *        || LP(status "done"|"accepted") || LP(SHA-256(result bytes) raw) || U64(counter) || U64(ts)
 * sigS over RCPT. "result bytes" = Json::canonical(result).
 */
final class Receipt
{
    public const TYPE = 'NWP-RCPT/1';
    public const STATUSES = ['done', 'accepted'];

    public string $mHash = '';
    public string $bodyHash = '';
    public string $opId = '';
    public string $status = '';
    public string $resultHash = '';
    public int $counter = 0;
    public int $ts = 0;

    /** @param array<string,mixed> $f keyed by property name */
    public static function fromArray(array $f): self
    {
        $x = new self();
        foreach (['mHash', 'bodyHash', 'opId', 'status', 'resultHash'] as $k) {
            if (!isset($f[$k]) || !is_string($f[$k])) {
                throw new ProtocolException('receipt: missing ' . $k);
            }
            $x->$k = $f[$k];
        }
        foreach (['counter', 'ts'] as $k) {
            if (!isset($f[$k]) || !is_int($f[$k])) {
                throw new ProtocolException('receipt: missing ' . $k);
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
            . Bytes::lp($this->opId) . Bytes::lp($this->status) . Bytes::lp($this->resultHash)
            . Bytes::u64($this->counter) . Bytes::u64($this->ts);
    }

    public static function decode(string $bytes): self
    {
        $r = new Reader($bytes);
        $r->expect(self::TYPE);
        $x = new self();
        $x->mHash = $r->lpExact(32);
        $x->bodyHash = $r->lpExact(32);
        $x->opId = $r->lp(36);
        $x->status = $r->lp(8);
        $x->resultHash = $r->lpExact(32);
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

    /** Raw SHA-256 of the canonical JSON of a result. */
    public static function resultHash($result): string
    {
        return Bytes::sha256(Json::canonical($result));
    }

    private function validate(): void
    {
        Text::len($this->mHash, 32, 'M hash');
        Text::len($this->bodyHash, 32, 'body hash');
        Text::uuid($this->opId, 'op_id');
        if (!in_array($this->status, self::STATUSES, true)) {
            throw new ProtocolException('receipt: bad status');
        }
        Text::len($this->resultHash, 32, 'result hash');
        Text::uint($this->counter, PHP_INT_MAX, 'counter');
        Text::uint($this->ts, PHP_INT_MAX, 'ts');
    }
}
