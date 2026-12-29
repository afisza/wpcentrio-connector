<?php

declare(strict_types=1);

namespace Platform\X5f273c5d8f\Protocol;

/**
 * Strict cursor over a byte string. Every short read, oversize field or
 * trailing byte is a ProtocolException.
 */
final class Reader
{
    private string $b;
    private int $pos = 0;
    private int $len;

    public function __construct(string $b)
    {
        $this->b = $b;
        $this->len = strlen($b);
    }

    public function u32(): int
    {
        $raw = $this->take(4);
        $v = unpack('N', $raw);
        return (int) $v[1];
    }

    public function u64(): int
    {
        Bytes::require64bit();
        $raw = $this->take(8);
        if ((ord($raw[0]) & 0x80) !== 0) {
            throw new ProtocolException('U64 above 2^63-1');
        }
        $v = unpack('J', $raw);
        return (int) $v[1];
    }

    public function lp(int $max = Bytes::LP_MAX): string
    {
        $n = $this->u32();
        if ($n > Bytes::LP_MAX || $n > $max) {
            throw new ProtocolException('LP field too long');
        }
        return $this->take($n);
    }

    /** LP field whose content must be exactly $n bytes. */
    public function lpExact(int $n): string
    {
        $x = $this->lp($n);
        if (strlen($x) !== $n) {
            throw new ProtocolException('LP field has wrong length');
        }
        return $x;
    }

    /** LP field that must equal the given literal (message type, route). */
    public function expect(string $literal): void
    {
        $x = $this->lp(strlen($literal));
        if ($x !== $literal) {
            throw new ProtocolException('unexpected literal');
        }
    }

    public function end(): void
    {
        if ($this->pos !== $this->len) {
            throw new ProtocolException('trailing bytes');
        }
    }

    private function take(int $n): string
    {
        if ($n < 0 || $this->len - $this->pos < $n) {
            throw new ProtocolException('short read');
        }
        $out = (string) substr($this->b, $this->pos, $n);
        $this->pos += $n;
        return $out;
    }
}
